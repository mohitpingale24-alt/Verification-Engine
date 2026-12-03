from copy import deepcopy
import json

import pytest
from sqlalchemy import select

from backend.app.engine.local_recovery import compare_prediction
from backend.app.lab.adapter import SQLitePayments
from backend.app.lab.checker import digest, verify_bundle
from backend.app.lab.workflow import run_exercise, run_lab
from backend.app.database import LabRun, Job, User
from backend.app.worker import Worker, Cancelled
from backend.tests.test_application import workspace, sign_in


@pytest.mark.parametrize('prediction,observed,valid,expected', [
    ('recoverable', True, True, 'observed_agreement'),
    ('recoverable', False, True, 'critical_prediction_discrepancy'),
    ('unrecoverable', True, True, 'model_may_be_overly_restrictive'),
    ('unrecoverable', False, True, 'observed_agreement'),
    ('unknown', True, True, 'inconclusive'),
    ('unknown', False, True, 'inconclusive'),
    ('recoverable', True, False, 'inconclusive'),
    ('recoverable', None, True, 'inconclusive'),
])
def test_comparison_table(prediction, observed, valid, expected):
    assert compare_prediction(prediction, observed, valid=valid) == expected


def test_real_paired_execution_and_independent_replay():
    bundle = run_lab(True)
    assert verify_bundle(json.loads(json.dumps(bundle)))['status'] == 'verified'
    baseline, hardened = bundle['report']['runs']
    assert not baseline['validation']['passed']
    assert hardened['validation']['passed']
    assert baseline['lost_order_ids'] == [1, 2]
    assert hardened['lost_order_ids'] == []
    assert all(r['disposable_resources_removed'] and r['containment']['passed'] for r in [baseline, hardened])


@pytest.mark.parametrize('mutate', [
    lambda r: r['runs'][0]['prediction'].update(verdict='recoverable'),
    lambda r: r['runs'][0]['validation'].update(passed=True),
    lambda r: r['runs'][1]['validation']['records']['payments'][0].__setitem__(1, 1),
    lambda r: r['runs'][1]['events'].pop(8),
    lambda r: r['runs'][1]['containment'].update(revoked_handles=0),
    lambda r: r['runs'][1]['discovery']['resources'][0].update(binding='/existing/database.db'),
    lambda r: r['runs'][1].update(comparison='critical_prediction_discrepancy'),
    lambda r: r['runs'][1]['prediction']['policy'].append('arbitrary_shell'),
    lambda r: r['runs'][0].update(lost_order_ids=[]),
])
def test_replay_rejects_semantic_corruption_even_with_recomputed_hash(mutate):
    bundle = run_lab(True)
    mutate(bundle['report'])
    bundle['sha256'] = digest(bundle['report'])
    assert verify_bundle(bundle)['status'] == 'invalid'


@pytest.mark.parametrize('stop_at', range(1, 13))
def test_cancellation_cleans_owned_resources_at_every_phase(monkeypatch, stop_at):
    roots = []
    enter = SQLitePayments.__enter__
    def capture(self):
        value = enter(self)
        roots.append(self.root)
        return value
    monkeypatch.setattr(SQLitePayments, '__enter__', capture)
    count = 0
    def cancel(p, m):
        nonlocal count
        count += 1
        if count == stop_at:
            raise Cancelled()
    with pytest.raises(Cancelled):
        run_exercise(True, cancel)
    assert roots and all(not root.exists() for root in roots)


def test_adapter_rejects_unlisted_actions_and_restore_before_containment():
    with SQLitePayments(True) as adapter:
        adapter.backup()
        with pytest.raises(ValueError):
            adapter.inject('DROP DATABASE existing')
        with pytest.raises(ValueError):
            adapter.restore()
        adapter.contain()
        with pytest.raises(ValueError):
            adapter.inject('delete_workload')


def test_dashboard_api_job_export_and_verify(workspace):
    client, app, settings = workspace
    assert client.post('/api/jobs/local-lab', json={'authorize_disposable_failure': True}).status_code == 401
    sign_in(client)
    for body in ({}, {'authorize_disposable_failure': False}, {'authorize_disposable_failure': True, 'path': '/tmp/external.db'}):
        assert client.post('/api/jobs/local-lab', json=body).status_code == 422
    # Client-supplied lab internals are never accepted: the job body may
    # only carry the authorization flag, hardening, adapter and scenario.
    for field in ('artifact', 'image_id', 'approved_manifest', 'advisories', 'command', 'mounts', 'network'):
        assert client.post('/api/jobs/local-lab',
                           json={'authorize_disposable_failure': True, field: 'x'}).status_code == 422
    queued = client.post('/api/jobs/local-lab', json={'authorize_disposable_failure': True, 'harden': True})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get('/api/jobs/' + queued.json()['id']).json()
    assert job['status'] == 'succeeded', job
    result = client.get('/api/lab/runs/' + job['result_id']).json()
    assert result['result']['independent_check']['status'] == 'verified'
    exported = client.get('/api/lab/runs/' + job['result_id'] + '/export')
    assert 'attachment' in exported.headers['content-disposition']
    assert client.post('/api/lab/verify', json=exported.json()).json()['status'] == 'verified'
    assert client.get('/api/lab/runs').json()['items'][0]['id'] == result['id']
    with app.state.session_factory() as db:
        assert db.scalar(select(LabRun)).id == result['id']


def test_queued_cancel_and_reviewer_write_denial(workspace):
    client, app, settings = workspace
    sign_in(client)
    body = {'authorize_disposable_failure': True}
    queued = client.post('/api/jobs/local-lab', json=body).json()
    assert client.post('/api/jobs/' + queued['id'] + '/cancel').json()['status'] == 'cancelled'
    assert not Worker(app.state.session_factory, settings).run_once()
    with app.state.session_factory() as db:
        assert db.scalar(select(LabRun)) is None
        db.scalar(select(User)).role = 'reviewer'
        db.commit()
    assert client.post('/api/jobs/local-lab', json=body).status_code == 403
    assert client.get('/api/lab/runs').status_code == 200


def test_worker_running_cancellation_cleans_up_and_publishes_no_result(workspace, monkeypatch):
    client, app, settings = workspace
    sign_in(client)
    job_id = client.post('/api/jobs/local-lab', json={'authorize_disposable_failure': True}).json()['id']
    original = SQLitePayments.inject
    roots = []
    def cancel_during_failure(self, action):
        roots.append(self.root)
        result = original(self, action)
        assert client.post('/api/jobs/' + job_id + '/cancel').status_code == 200
        return result
    monkeypatch.setattr(SQLitePayments, 'inject', cancel_during_failure)
    assert Worker(app.state.session_factory, settings).run_once()
    assert client.get('/api/jobs/' + job_id).json()['status'] == 'cancelled'
    saved = client.get('/api/lab/runs').json()['items']
    assert saved[0]['status'] == 'incomplete'
    exported = client.get('/api/lab/runs/' + saved[0]['id'] + '/export').json()
    assert exported['independent_check']['status'] == 'inconclusive'
    assert exported['report']['runs'][0]['events']
    assert roots and not roots[0].exists()


def test_migration_0006_preserves_existing_workspace(tmp_path):
    from alembic.config import Config
    from alembic import command
    import sqlite3
    database = tmp_path / 'migration.db'
    config = Config('alembic.ini')
    config.attributes['database_url'] = f'sqlite:///{database}'
    command.upgrade(config, '0005')
    with sqlite3.connect(database) as db:
        db.execute("INSERT INTO users(id,email,name,password_hash,created_at,role) VALUES('owner','owner@example.test','Owner','test-only',1,'collaborator')")
    command.upgrade(config, 'head')
    command.check(config)
    with sqlite3.connect(database) as db:
        assert db.execute('SELECT name FROM users').fetchone() == ('Owner',)
        assert db.execute('SELECT count(*) FROM lab_runs').fetchone() == (0,)


def test_missing_model_transitions_are_not_a_complete_certificate():
    bundle = run_lab(True)
    bundle['report']['runs'][0]['prediction']['transitions'].pop()
    bundle['sha256'] = digest(bundle['report'])
    assert verify_bundle(bundle)['status'] == 'invalid'


def test_incomplete_final_observation_is_inconclusive(monkeypatch):
    monkeypatch.setattr(SQLitePayments, 'validate', lambda self: {'passed': False, 'checks': {}, 'error': 'Unavailable'})
    result = run_exercise(True)
    assert result['comparison'] == 'inconclusive'
