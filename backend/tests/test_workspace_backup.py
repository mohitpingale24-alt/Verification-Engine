from pathlib import Path
import json
import sqlite3
import pytest
from sqlalchemy import select
from backend.tests.test_evidence_monitoring_core import store, saved_inputs, submit
from backend.app.database import Job, EvidenceMonitor
from backend.app.evidence_monitoring import queue_due_monitors
from scripts.workspace_backup import backup, restore


def source_workspace(store):
    engine, _, _ = store
    path = Path(engine.url.database).parent / 'source'
    path.mkdir()
    # Keep original fixture intact; prepare a separate real workspace layout.
    with sqlite3.connect(engine.url.database) as source, sqlite3.connect(path / 'cloudsentinel.db') as target:
        source.backup(target)
    (path / 'session.key').write_text('test-only-secret-material')
    return path


def test_backup_restore_preserves_evidence_and_stops_pending_work(store, tmp_path):
    submit(store)
    _, factory, origin = store
    queue_due_monitors(factory, now=origin.timestamp())
    source = source_workspace(store)
    with sqlite3.connect(source / 'cloudsentinel.db') as db:
        db.execute("INSERT INTO login_sessions VALUES ('token','user',9999999999,1)")
        original_analysis = db.execute('SELECT * FROM analyses').fetchall()
    archive, target = tmp_path / 'backup', tmp_path / 'restored'
    manifest = backup(source, archive)
    assert manifest['migration_revision'] == '0028'
    report = restore(archive, target)
    assert report['monitors_paused']
    with sqlite3.connect(target / 'cloudsentinel.db') as db:
        assert db.execute('SELECT * FROM analyses').fetchall() == original_analysis
        assert db.execute('SELECT count(*) FROM login_sessions').fetchone()[0] == 0
        assert db.execute('SELECT status FROM jobs').fetchone()[0] == 'cancelled'
        assert db.execute('SELECT enabled,active_job_id FROM evidence_monitors').fetchone() == (0, None)
        assert db.execute('SELECT status FROM evidence_monitor_runs').fetchone()[0] == 'cancelled'
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
    with sqlite3.connect(source / 'cloudsentinel.db') as db:
        assert db.execute('SELECT status FROM jobs').fetchone()[0] == 'queued'
        assert db.execute('SELECT count(*) FROM login_sessions').fetchone()[0] == 1
    assert (target / 'session.key').read_bytes() == (source / 'session.key').read_bytes()
    assert target.stat().st_mode & 0o777 == 0o700
    assert (target / 'cloudsentinel.db').stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('name', ['cloudsentinel.db', 'session.key'])
def test_restore_rejects_modified_payload_without_publishing(store, tmp_path, name):
    source = source_workspace(store)
    archive, target = tmp_path / 'backup', tmp_path / 'restored'
    backup(source, archive)
    with (archive / name).open('ab') as out:
        out.write(b'corruption')
    with pytest.raises(ValueError, match='checksum'):
        restore(archive, target)
    assert not target.exists()


def test_existing_destination_never_overwritten(store, tmp_path):
    source = source_workspace(store)
    archive = tmp_path / 'backup'
    backup(source, archive)
    with pytest.raises(ValueError, match='already exist'):
        backup(source, archive)
    with pytest.raises(ValueError, match='already exist'):
        restore(archive, source)


def test_backup_includes_committed_wal_data(store, tmp_path):
    source = source_workspace(store)
    with sqlite3.connect(source / 'cloudsentinel.db') as writer:
        writer.execute('PRAGMA journal_mode=WAL')
        writer.execute("UPDATE users SET name='Committed in WAL' WHERE id='user'")
        writer.commit()
        backup(source, tmp_path / 'backup')
    with sqlite3.connect(tmp_path / 'backup/cloudsentinel.db') as db:
        assert db.execute('SELECT name FROM users').fetchone()[0] == 'Committed in WAL'


def test_restore_rejects_links_and_unexpected_manifest_members(store, tmp_path):
    source = source_workspace(store)
    archive = tmp_path / 'backup'
    backup(source, archive)
    key = archive / 'session.key'
    key.unlink()
    key.symlink_to(source / 'session.key')
    with pytest.raises(ValueError, match='regular files'):
        restore(archive, tmp_path / 'linked')
    manifest = json.loads((archive / 'manifest.json').read_text())
    manifest['files']['../outside'] = 'invalid'
    (archive / 'manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='file set'):
        restore(archive, tmp_path / 'traversal')
