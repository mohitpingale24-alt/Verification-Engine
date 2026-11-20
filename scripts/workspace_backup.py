"""Offline-verifiable SQLite workspace backup and restore into a new directory.

Run from the repository root. Backups contain private account/evidence data and
session encryption material; keep them private. PostgreSQL uses native tools.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
from datetime import datetime, timezone

FILES = ('cloudsentinel.db', 'session.key')


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def check_database(path):
    with sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True) as db:
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('Database integrity check failed')
        if db.execute('PRAGMA foreign_key_check').fetchone():
            raise ValueError('Database has broken references')
        revision = db.execute('SELECT version_num FROM alembic_version').fetchone()
        if not revision:
            raise ValueError('Database migration revision is missing')
        return revision[0]


def stage(destination):
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise ValueError('Destination must not already exist')
    destination.parent.mkdir(parents=True, exist_ok=True)
    return destination, Path(tempfile.mkdtemp(prefix='.csx-backup-', dir=destination.parent))


def publish(temp, destination):
    # mkdir is an exclusive reservation: never overwrite a destination created
    # by another process between validation and publication.
    destination.mkdir(mode=0o700)
    try:
        for item in temp.iterdir():
            os.replace(item, destination / item.name)
    except BaseException:
        # Leave a partial directory visible on disk failure; never claim success.
        raise
    finally:
        temp.rmdir()


def backup(source, destination):
    source = Path(source).resolve()
    if not (source / 'cloudsentinel.db').is_file() or not (source / 'session.key').is_file():
        raise ValueError('Select a local SQLite workspace containing cloudsentinel.db and session.key')
    destination, temp = stage(destination)
    try:
        # SQLite online backup includes committed WAL records consistently even
        # while the application is open; copying the main database file does not.
        with sqlite3.connect((source / 'cloudsentinel.db').as_uri() + '?mode=ro', uri=True) as original:
            with sqlite3.connect(temp / 'cloudsentinel.db') as copied:
                original.backup(copied, pages=256, sleep=0.01)
        shutil.copyfile(source / 'session.key', temp / 'session.key')
        revision = check_database(temp / 'cloudsentinel.db')
        for name in FILES:
            (temp / name).chmod(0o600)
        manifest = {'format': 'cloudsentinel-sqlite-workspace', 'version': 1,
                    'created_at': datetime.now(timezone.utc).isoformat(), 'migration_revision': revision,
                    'files': {name: digest(temp / name) for name in FILES},
                    'scope': 'Local workspace data; not cloud-resource restore evidence'}
        (temp / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        (temp / 'manifest.json').chmod(0o600)
        publish(temp, destination)
        return manifest
    finally:
        if temp.exists():
            shutil.rmtree(temp)


def restore(source, destination):
    source = Path(source).resolve()
    manifest = json.loads((source / 'manifest.json').read_text())
    if manifest.get('format') != 'cloudsentinel-sqlite-workspace' or manifest.get('version') != 1:
        raise ValueError('Unsupported backup format')
    if set(manifest.get('files', {})) != set(FILES):
        raise ValueError('Backup file set does not match the format')
    destination, temp = stage(destination)
    try:
        for name in FILES:
            path = source / name
            if path.is_symlink() or not path.is_file():
                raise ValueError('Backup must contain regular files')
            shutil.copyfile(path, temp / name)
            if digest(temp / name) != manifest['files'][name]:
                raise ValueError('Backup checksum mismatch: ' + name)
            (temp / name).chmod(0o600)
        revision = check_database(temp / 'cloudsentinel.db')
        if revision != manifest.get('migration_revision'):
            raise ValueError('Backup migration revision mismatch')
        # Saved accounts and attribution survive; old login cookies do not.
        with sqlite3.connect(temp / 'cloudsentinel.db') as db:
            db.execute('DELETE FROM login_sessions')
            # Never replay a captured queued cloud job or start schedules merely
            # because an operator is checking a restored workspace.
            db.execute("UPDATE jobs SET status='cancelled', cancel_requested=1, lease_until=NULL, "
                       "finished_at=?, message='Stopped during workspace restore' WHERE status IN ('queued','running')", (time.time(),))
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'evidence_monitors' in tables:
                db.execute('UPDATE evidence_monitors SET enabled=0, active_job_id=NULL')
            if 'evidence_monitor_runs' in tables:
                db.execute("UPDATE evidence_monitor_runs SET status='cancelled', finished_at=? WHERE status IN ('queued','running')", (time.time(),))
        report = {'restored_at': datetime.now(timezone.utc).isoformat(), 'migration_revision': revision,
                  'sessions_cleared': True, 'pending_jobs_cancelled': True, 'monitors_paused': True,
                  'source_manifest_sha256': digest(source / 'manifest.json')}
        (temp / 'restore-report.json').write_text(json.dumps(report, indent=2) + '\n')
        (temp / 'restore-report.json').chmod(0o600)
        check_database(temp / 'cloudsentinel.db')
        publish(temp, destination)
        return report
    finally:
        if temp.exists():
            shutil.rmtree(temp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('backup', 'restore'))
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--destination', required=True, type=Path)
    args = parser.parse_args()
    try:
        result = (backup if args.action == 'backup' else restore)(args.source, args.destination)
    except (ValueError, OSError, sqlite3.Error, KeyError) as error:
        parser.exit(1, f'Workspace operation failed: {error}\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
