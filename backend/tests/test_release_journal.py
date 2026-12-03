"""Kill an actual worker process after committed checkpoints and reopen its workspace."""
import multiprocessing
import os

import pytest

from backend.app.database import make_database
from backend.app.worker import Worker
from backend.tests.test_application import workspace, sign_in


def _terminate_after(settings, stage):
    engine, factory = make_database(settings.database_url)
    worker = Worker(factory, settings)
    progress = worker._progress

    def interrupt(job_id, percent, message):
        progress(job_id, percent, message)
        if message.endswith(': ' + stage):
            os._exit(23)
    worker._progress = interrupt
    worker.run_once()


@pytest.mark.parametrize('stage', ['predict', 'restore_backup'])
def test_committed_journal_survives_process_exit(workspace, stage, tmp_path, monkeypatch):
    # Keep abruptly abandoned disposable resources inside pytest's owned directory.
    monkeypatch.setenv('TMPDIR', str(tmp_path))
    client, app, settings = workspace
    sign_in(client)
    queued = client.post('/api/jobs/local-lab', json={'authorize_disposable_failure': True}).json()
    child = multiprocessing.get_context('spawn').Process(target=_terminate_after, args=(settings, stage))
    child.start()
    child.join(15)
    if child.is_alive():
        child.kill()
        child.join()
    assert child.exitcode == 23
    response = client.get('/api/lab/runs/' + queued['id'] + '/export')
    assert response.status_code == 200
    bundle = response.json()
    assert bundle['report']['runs'][0]['events'][-1]['operation'] == stage
    assert bundle['independent_check']['status'] == 'inconclusive'


def test_manifest_approval_bound_to_revision_and_frozen_at_submission(workspace):
    from sqlalchemy import select
    from backend.app.database import Job, Audit
    client, app, _ = workspace
    sign_in(client)
    digest = client.get('/api/lab/releases').json()['manifest_sha256']
    endpoint = '/api/lab/manifest/approve'
    assert client.post(endpoint, json={'sha256':'arbitrary'}).status_code == 409
    before = client.post('/api/jobs/local-lab', json={'authorize_disposable_failure':True}).json()
    assert client.post(endpoint, json={'sha256':digest}).status_code == 200
    after = client.post('/api/jobs/local-lab', json={'authorize_disposable_failure':True}).json()
    assert client.post('/api/jobs/local-lab', json={'authorize_disposable_failure':True, 'approved_manifest':digest}).status_code == 422
    with app.state.session_factory() as db:
        assert db.get(Job,before['id']).params['approved_manifest'] is None
        assert db.get(Job,after['id']).params['approved_manifest'] == digest
        assert db.scalar(select(Audit).where(Audit.action=='lab.manifest.approved')).details['sha256'] == digest
