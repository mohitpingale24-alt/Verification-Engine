"""Fixed SQLite recovery exercise. No caller-supplied target, SQL or commands.

All mutations target databases created inside one fresh mode-0700 temporary
folder. No existing workspace database, Docker socket or cloud API is used.
This is cooperative local isolation, not a hostile-code sandbox.
"""
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic

from .validation import validate_payments


def _backup(source: Path, target: Path):
    # Caller owns both paths; exclusive creation refuses accidental overwrites.
    with target.open('xb'):
        pass
    with sqlite3.connect(source.as_uri() + '?mode=ro', uri=True) as src:
        with sqlite3.connect(target) as dst:
            src.backup(dst)


def run_disposable_recovery() -> dict:
    events = []
    started_at = datetime.now(timezone.utc).isoformat()
    started = monotonic()

    def record(operation, **evidence):
        events.append({'operation': operation, 'elapsed_seconds': monotonic() - started, **evidence})

    with tempfile.TemporaryDirectory(prefix='csx-owned-recovery-') as owned:
        root = Path(owned)
        workload, backup, restored = (root / name for name in ('workload.db', 'backup.db', 'restored.db'))
        with sqlite3.connect(workload) as db:
            db.executescript('''
                CREATE TABLE orders(id INTEGER PRIMARY KEY, customer TEXT NOT NULL, amount_cents INTEGER NOT NULL);
                CREATE TABLE payments(order_id INTEGER PRIMARY KEY REFERENCES orders(id), amount_cents INTEGER NOT NULL);
                INSERT INTO orders VALUES (1, 'customer-a', 1250), (2, 'customer-b', 2750);
                INSERT INTO payments VALUES (1, 1250), (2, 2750);
            ''')
        baseline = validate_payments(workload)
        record('create_workload', validation=baseline)
        if not baseline['passed']:
            raise RuntimeError('Lab baseline failed its business contract')
        _backup(workload, backup)
        digest = hashlib.sha256(backup.read_bytes()).hexdigest()
        record('sqlite_online_backup', sha256=digest)
        failure_started = monotonic()
        with sqlite3.connect(workload) as db:
            db.execute('DELETE FROM payments')
            db.execute('DELETE FROM orders')
        damaged = validate_payments(workload)
        record('delete_owned_workload_records', validation=damaged)
        if damaged['passed']:
            raise RuntimeError('Failure injection was not observed')
        _backup(backup, restored)
        record('restore_to_separate_database')
        recovered = validate_payments(restored)
        recovery_seconds = monotonic() - failure_started
        record('independent_business_validation', validation=recovered)
        result = {
            'schema_version': 1, 'adapter': 'local_sqlite',
            'started_at': started_at,
            'status': 'passed' if recovered['passed'] else 'failed',
            'prediction': {'source': 'fixed lab contract, not AWS verifier', 'restore_expected': True},
            'observation_agrees': recovered['passed'],
            'backup_sha256': digest, 'events': events,
            'measured_recovery_seconds': recovery_seconds,
            'rpo': {'lost_committed_orders': 0 if recovered['passed'] else None,
                    'scope': 'quiescent fixture; no writes after backup; not a production RPO measurement'},
            'live_cloud_verified': False,
            'scope': 'Actual SQLite backup/restore and fixed payments validation in owned disposable files',
        }
    result['disposable_resources_removed'] = not root.exists()
    return result
