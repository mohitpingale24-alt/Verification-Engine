"""Owned capability adapters: no external paths, arbitrary SQL or commands.

The RuntimeAdapter protocol is the whole surface a workload must provide:
resource discovery, state observation, backup creation, controlled failure
execution, containment, recovery, business validation, evidence collection
and cleanup, plus the scenario hooks the workflow drives for the mandatory
failure scenarios. A scenario an adapter cannot perform reports
``supported: False`` instead of pretending to run it.
"""
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import sqlite3
import tempfile
from time import monotonic
from typing import Protocol

from .execution import _backup
from .validation import validate_payments


class RuntimeAdapter(Protocol):
    def discover(self) -> dict: ...
    def observe(self) -> dict: ...
    def backup(self) -> None: ...
    def inject(self, action: str) -> str: ...
    def contain(self) -> dict: ...
    def restore(self) -> None: ...
    def restore_from_point(self, point_id: str) -> dict: ...
    def validate(self) -> dict: ...
    def verify_backup_integrity(self) -> dict: ...
    def collect_evidence(self) -> dict: ...
    def cleanup(self) -> dict: ...
    # Scenario hooks. Each returns a dict with at least 'supported'.
    def stop_app(self) -> dict: ...
    def remove_backup(self) -> dict: ...
    def corrupt_backup(self) -> dict: ...
    def tamper_backup_data(self) -> dict: ...
    def revoke_recovery(self) -> dict: ...
    def kill_shared_dependency(self) -> dict: ...
    def probe_app_privilege(self) -> dict: ...


def adapter_class(name: str):
    """Registry lookup by name. Adding a workload means adding one entry
    here; the workflow, checker and evidence bundle never branch on it."""
    if name == "sqlite":
        return SQLitePayments
    if name == "postgres":
        from .postgres_adapter import PostgresPayments
        return PostgresPayments
    raise ValueError("Unknown lab adapter")


def make_adapter(name: str, protect_backup: bool, backend=None):
    """Construct an adapter by registry name. The backend argument only
    applies to adapters that define one; the workflow passes it through
    without knowing which adapter it is."""
    cls = adapter_class(name)
    if name == "postgres":
        return cls(protect_backup, backend=backend or "docker")
    return cls(protect_backup)


class SQLitePayments:
    """An exercise actor receives connections, never a filesystem capability.

    Closing those handles is actual containment of this cooperative actor,
    not OS-user isolation from a hostile process with filesystem access.
    """
    DEFAULT_DEADLINE_SECONDS = 30

    def __init__(self, protect_backup: bool):
        self.protect_backup = protect_backup
        self.stack = ExitStack()
        self.writers = {}
        self.contained = False
        self.cleanup_record = None
        # M11 (Mac merge): recovery-point timing. The archive is the older
        # copy (taken when the workload is created); the backup is the
        # fresh copy taken by backup(). assess_payments_backups() selects
        # the freshest eligible point, so the archive is the fallback when
        # the backup point is rejected.
        self.point_creation: dict[str, datetime] = {}
        self.point_estimates: dict[str, float] = {}
        # Final-gaps (worker A): the restore source. 'backup' is the
        # primary point; the archive fallback (workflow.py) selects
        # 'archive' only after it is proven eligible.
        self._restore_point = "backup"

    @property
    def recovery_points(self) -> dict[str, tuple[Path, float]]:
        """Recovery points as (database path, restore-seconds estimate).

        Only points whose file exists and whose creation was recorded are
        offered; a point removed or corrupted after creation still appears
        (its observation records the damage) unless its file is gone."""
        points = {}
        for name, path in (("archive", getattr(self, "archive_path", None)),
                           ("backup", getattr(self, "backup_path", None))):
            if path is not None and name in self.point_creation and path.exists():
                points[name] = (path, self.point_estimates.get(name, 0.0))
        return points

    def __enter__(self):
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='csx-exercise-')))
        self.workload = self.root / 'workload.db'
        self.backup_path = self.root / 'backup.db'
        self.archive_path = self.root / 'archive.db'
        self.restored = self.root / 'restored.db'
        try:
            with closing(sqlite3.connect(self.workload)) as db:
                db.executescript('''PRAGMA user_version=2;
                CREATE TABLE orders(id INTEGER PRIMARY KEY, customer TEXT NOT NULL, amount_cents INTEGER NOT NULL);
                CREATE TABLE payments(order_id INTEGER PRIMARY KEY REFERENCES orders(id), amount_cents INTEGER NOT NULL);
                INSERT INTO orders VALUES(1,'customer-a',1250),(2,'customer-b',2750);
                INSERT INTO payments VALUES(1,1250),(2,2750);''')
            # M11: the archive point is the older copy of the pristine
            # workload, taken now so its creation time strictly precedes
            # the backup point's; both hold the same two orders.
            started = monotonic()
            _backup(self.workload, self.archive_path)
            self.point_estimates['archive'] = monotonic() - started
            self.point_creation['archive'] = datetime.now(timezone.utc)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *args):
        self.cleanup()
        return False

    def cleanup(self):
        self.stack.close()
        self.cleanup_record = {'removed': not self.root.exists(),
                               'scope': 'Owned temporary directory only'}
        return self.cleanup_record

    def backup(self):
        started = monotonic()
        _backup(self.workload, self.backup_path)
        # M11: the backup point's creation time and restore estimate, for
        # the multi-point selection (freshest eligible point wins).
        self.point_estimates['backup'] = monotonic() - started
        self.point_creation['backup'] = datetime.now(timezone.utc)
        for name, path in [('workload', self.workload), ('backup', self.backup_path)]:
            mode = 'ro' if name == 'backup' and self.protect_backup else 'rw'
            self.writers[name] = self.stack.enter_context(closing(sqlite3.connect(path.as_uri() + '?mode=' + mode, uri=True)))

    def discover(self):
        # Probe the acquired capability without changing any rows.
        try:
            with self.writers['backup'] as actor:
                actor.execute('UPDATE payments SET amount_cents=amount_cents WHERE 0')
            blocked = False
        except sqlite3.OperationalError as exc:
            if 'readonly' not in str(exc).lower():
                raise
            blocked = True
        return {'adapter': 'sqlite_payments_v1', 'backup_write_blocked': blocked,
                'backup_valid': validate_payments(self.backup_path)['passed'],
                'resources': [{'id': 'workload', 'kind': 'sqlite_database', 'binding': 'workload.db'},
                              {'id': 'backup', 'kind': 'sqlite_backup', 'binding': 'backup.db'},
                              {'id': 'restore', 'kind': 'sqlite_destination', 'binding': 'restored.db'},
                              {'id': 'validator', 'kind': 'payments_business_contract', 'binding': 'payments-v1'}],
                'dependencies': [['workload', 'backup'], ['backup', 'restore'], ['restore', 'validator']],
                'actions': {'delete_workload': 'workload', 'delete_backup': 'backup',
                            'revoke_exercise_writers': ['workload', 'backup'], 'restore_backup': 'restore',
                            'validate_business': 'validator'},
                'scope': 'Owned SQLite files and cooperative exercise handles; local model, not AWS verification'}

    def observe(self):
        return {'workload': validate_payments(self.workload), 'backup': validate_payments(self.backup_path)}

    def inject(self, action):
        targets = {'delete_workload': 'workload', 'delete_backup': 'backup'}
        if action not in targets or self.contained:
            raise ValueError('Operation is not allowed in this phase')
        try:
            with self.writers[targets[action]] as db:
                db.execute('DELETE FROM payments')
                db.execute('DELETE FROM orders')
            return 'executed'
        except sqlite3.OperationalError as exc:
            if 'readonly' not in str(exc).lower():
                raise
            return 'denied'

    def contain(self):
        for db in self.writers.values():
            db.close()
        self.contained = True
        rejected = 0
        for db in self.writers.values():
            try:
                db.execute('DELETE FROM payments')
            except sqlite3.ProgrammingError:
                rejected += 1
        return {'revoked_handles': rejected, 'passed': rejected == 2,
                'scope': 'Exercise actor connections only; no hostile OS process isolation'}

    def restore_from_point(self, point_id: str) -> dict:
        """Select the recovery point restore() draws from. Only a point
        this adapter actually offers (see recovery_points) can be
        selected; anything else is refused, never silently replaced
        with another point."""
        if point_id not in self.recovery_points:
            raise ValueError("Unknown recovery point: " + point_id)
        self._restore_point = point_id
        return {"point": point_id}

    def restore(self):
        if not self.contained:
            raise ValueError('Containment is required before restore')
        source, _estimate = self.recovery_points.get(self._restore_point, (None, None))
        if source is None:
            raise ValueError('Selected recovery point is unavailable')
        _backup(source, self.restored)

    def validate(self):
        return validate_payments(self.restored)

    def verify_backup_integrity(self):
        """Structural check, separate from business validation: the backup
        file must open as SQLite with the expected tables. It deliberately
        does not check row counts or amounts: a backup emptied by the
        modeled delete action is still structurally restorable, and the
        business validator is what rejects it. Only unmodeled damage
        (missing file, corruption, missing tables) fails this check."""
        if not self.backup_path.exists():
            return {'passed': False, 'error': 'backup_missing'}
        try:
            with closing(sqlite3.connect(self.backup_path.as_uri() + '?mode=ro', uri=True)) as db:
                integrity = db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
                tables = {row[0] for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('orders','payments')")}
            checks = {'restore_succeeded': integrity,
                      'tables_present': tables == {'orders', 'payments'}}
            return {'passed': all(checks.values()), 'checks': checks,
                    'sha256': sha256(self.backup_path.read_bytes()).hexdigest()}
        except sqlite3.Error as exc:
            return {'passed': False, 'error': type(exc).__name__}

    def collect_evidence(self):
        evidence = {'adapter': 'sqlite_payments_v1'}
        if self.backup_path.exists():
            evidence['backup_sha256'] = sha256(self.backup_path.read_bytes()).hexdigest()
        return evidence

    # Scenario hooks. The SQLite fixture has no app service, app role,
    # recovery role or shared instance, so those scenarios report
    # unsupported instead of pretending to run.
    def stop_app(self):
        return {'supported': False, 'reason': 'no app service in the SQLite fixture'}

    def remove_backup(self):
        self.backup_path.unlink(missing_ok=True)
        return {'supported': True, 'removed': 'backup.db'}

    def corrupt_backup(self):
        self.backup_path.write_bytes(b'not a sqlite database')
        return {'supported': True, 'corrupted': 'backup.db'}

    def tamper_backup_data(self):
        with closing(sqlite3.connect(self.backup_path)) as db:
            db.execute('UPDATE payments SET amount_cents=9999 WHERE order_id=1')
            db.commit()
        return {'supported': True, 'tampered': 'backup.db',
                'backup_data_tampered': True}

    def revoke_recovery(self):
        return {'supported': False, 'reason': 'no recovery role in the SQLite fixture'}

    def kill_shared_dependency(self):
        return {'supported': False,
                'reason': 'workload and backup are separate files; no shared instance'}

    def probe_app_privilege(self):
        return {'supported': False, 'reason': 'no app role in the SQLite fixture'}
