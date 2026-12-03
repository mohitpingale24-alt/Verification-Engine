import json
from pathlib import Path

import pytest

from backend.app.lab.adapter import SQLitePayments
from backend.app.lab.software import ROOT, read_offline_advisory, release_inventory, validate_release_http


@pytest.fixture(autouse=True)
def approve_packaged_revision():
    from backend.app.lab.software import approved_manifest, manifest_digest
    token = approved_manifest.set(manifest_digest())
    yield
    approved_manifest.reset(token)


def test_modified_candidate_blocked_before_service_start():
    rows = {r['version']: r for r in release_inventory()['releases']}
    row = rows['3.0']
    assert row['expected'] != row['observed']
    for supplied in (row['expected'], row['observed']):
        with pytest.raises(ValueError):
            validate_release_http('3.0', Path('never-opened.db'), supplied)


def test_packaged_service_http_contract():
    pins = json.loads((ROOT / 'trust/payments-v1.json').read_bytes())
    with SQLitePayments(True) as owned:
        owned.backup()
        owned.contain()
        owned.restore()
        outcome = validate_release_http('2.0', owned.restored, pins['2.0']['sha256'])
        assert outcome['passed'] and outcome['unauthenticated_denied']
        assert outcome['observed']['cents'] == 4000


def test_offline_selection_uses_only_configured_assessment_store(tmp_path, monkeypatch):
    """Synthetic advisory records exercise admission semantics, not real CVE clearance."""
    from datetime import datetime, timezone
    from hashlib import sha256
    from backend.app.lab.workflow import run_lab
    from backend.app.lab.checker import verify_bundle, digest

    row = next(r for r in release_inventory()['releases'] if r['version'] == '2.0')
    scan = json.dumps({'descriptor': {'name': 'grype'}, 'matches': []}).encode()
    (tmp_path / (row['observed'] + '.grype.json')).write_bytes(scan)
    index = {row['observed']: {'report_sha256': sha256(scan).hexdigest(), 'db_version': 'synthetic-test',
             'db_built_at': datetime.now(timezone.utc).isoformat(), 'covered_components': ['cpython', 'sqlite'],
             'qualification_control': True}}
    (tmp_path / 'index.json').write_text(json.dumps(index))
    monkeypatch.setenv('CSX_APPROVED_ADVISORY_DIR', str(tmp_path))
    # Outside the qualification-control path a clean scan is not usable evidence.
    assert read_offline_advisory(row['observed'], tmp_path) == {}
    monkeypatch.setenv('CSX_LAB_QUALIFICATION_CONTROLS', '1')
    bundle = run_lab(True)
    baseline, protected = [r['software_selection'] for r in bundle['report']['runs']]
    assert protected['selected']['release'] == '2.0'
    assert protected['selected']['point'] == 'backup'
    assert {pair['point'] for pair in protected['pairs'] if pair['decision'] == 'eligible'} == {'archive', 'backup'}
    assert protected['service_validation']['passed']
    assert protected['service_validation']['transaction']['receipt'] == ['qualification', 125]
    assert not baseline['service_validation']['passed']
    assert verify_bundle(bundle)['status'] == 'verified'
    protected['pairs'][0]['decision'] = 'eligible'
    bundle['sha256'] = digest(bundle['report'])
    assert verify_bundle(bundle)['status'] == 'invalid'


def test_artifact_changed_after_selection_is_never_launched(tmp_path, monkeypatch):
    import shutil
    from backend.app.lab import software
    for name in ('releases','trust'):
        shutil.copytree(ROOT / name, tmp_path / name)
    monkeypatch.setattr(software,'ROOT',tmp_path)
    row = next(r for r in release_inventory()['releases'] if r['version']=='2.0')
    assert row['observed'] == row['expected']
    path = tmp_path/'releases'/row['file']
    path.write_bytes(path.read_bytes()+b'\n# post-selection edit\n')
    with pytest.raises(ValueError,match='digest changed'):
        validate_release_http('2.0',tmp_path/'unopened.db',row['expected'])
