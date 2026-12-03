"""Persistent local payments reference environment.

Real SQLite operations with synthetic business records: every tick inserts a
genuine order, a matching payment, an authentication event and a health check
into a durable database under the workspace data directory. Nothing here is
seeded as evidence for a recovery assessment; it is a live workload that the
collection adapters can discover, back up and restore.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from ..database import DataSource, LiveEnvironment, TelemetryEvent, audit, iso
from ..gaps_notify import notify, record_live_env_tick_failure
from .redact import redact_obj, redact_text

logger = logging.getLogger(__name__)

CUSTOMERS = ["customer-a", "customer-b", "customer-c", "customer-d", "customer-e"]
OPERATORS = ["ops-1", "ops-2"]
TICK_SECONDS = 10
_runners = {}
_lock = threading.Lock()


def root_dir(data_dir: Path) -> Path:
    return Path(data_dir) / "live-env"


def _connect(db_path: Path):
    connection = sqlite3.connect(str(db_path), timeout=10)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def init_db(db_path: Path):
    db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _connect(db_path) as db:
        db.executescript("""CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer TEXT NOT NULL, amount_cents INTEGER NOT NULL, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS payments(order_id INTEGER PRIMARY KEY REFERENCES orders(id), amount_cents INTEGER NOT NULL, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS auth_events(id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, outcome TEXT NOT NULL, reason TEXT, created_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS health_checks(id INTEGER PRIMARY KEY, status TEXT NOT NULL, detail TEXT NOT NULL, created_at REAL NOT NULL);
        INSERT OR IGNORE INTO users VALUES('customer-a', 'Demo customer A', 'customer'),
        ('customer-b', 'Demo customer B', 'customer'), ('customer-c', 'Demo customer C', 'customer'),
        ('customer-d', 'Demo customer D', 'customer'), ('customer-e', 'Demo customer E', 'customer'),
        ('ops-1', 'Demo operator 1', 'operator'), ('ops-2', 'Demo operator 2', 'operator');""")


def _tick_once(factory, settings):
    root = root_dir(settings.data_dir)
    db_path = root / "live.db"
    log_path = root / "live.jsonl"
    with factory() as db:
        env = db.scalar(select(LiveEnvironment).order_by(LiveEnvironment.created_at.desc()).limit(1))
        if env is None or env.status != "running":
            return None
        count = env.transaction_count
        customer = CUSTOMERS[count % len(CUSTOMERS)]
        operator = OPERATORS[count % len(OPERATORS)]
        amount = 1000 + ((count * 137) % 9000)
        failed_auth = (count + 1) % 7 == 0
        now = time.time()
        # M8 (Mac merge): storage cap. When the transaction count or the
        # on-disk size is reached, the environment stops instead of
        # growing without bound; the health record says why. Redaction
        # below is unchanged (dev's redact_text/redact_obj calls stay).
        max_transactions = int(os.getenv("CSX_LIVE_MAX_TRANSACTIONS", "100000"))
        max_bytes = int(os.getenv("CSX_LIVE_MAX_BYTES", str(256 * 1024 * 1024)))
        stored_bytes = 0
        for stored in (db_path, log_path):
            try:
                stored_bytes += stored.stat().st_size
            except OSError:
                pass
        if count >= max_transactions or stored_bytes >= max_bytes:
            env.status = "stopped"
            env.stopped_at = now
            env.updated_at = now
            env.health = {"status": "storage_limit", "last_check": iso(now),
                          "detail": "Live environment storage limit reached"}
            # Final-gaps (worker C): a storage-cap stop is an unhealthy
            # live environment — audit it (previously the stop was
            # silent in the DB) and notify alongside, once per env.
            audit(db, env.created_by, "live_environment.storage_limit", env.id,
                  {"transaction_count": count, "stored_bytes": stored_bytes})
            notify(db, kind="live_env_unhealthy",
                   title="Live environment stopped: storage limit reached",
                   body=("The reference payments environment stopped itself "
                         "at its storage cap. Restart it after clearing "
                         "space if live data is needed again."),
                   link="#/data-sources", record_id=env.id,
                   dedupe_key=f"live_env_storage_limit:{env.id}",
                   user_id=env.created_by)
            db.commit()
            return None
        with _connect(db_path) as live:
            cursor = live.execute("INSERT INTO orders(customer, amount_cents, created_at) VALUES(?, ?, ?)",
                                  (customer, amount, now))
            order_id = cursor.lastrowid
            live.execute("INSERT INTO payments(order_id, amount_cents, created_at) VALUES(?, ?, ?)",
                         (order_id, amount, now))
            live.execute("INSERT INTO auth_events(user_id, outcome, reason, created_at) VALUES(?, ?, ?, ?)",
                         (operator, "failed" if failed_auth else "success",
                          "invalid_password" if failed_auth else None, now))
            live.execute("INSERT INTO health_checks(status, detail, created_at) VALUES(?, ?, ?)",
                         ("ok", "payments database reachable", now))
            live.commit()
        env.transaction_count = count + 1
        env.order_count += 1
        env.payment_count += 1
        env.auth_event_count += 1
        env.last_tick_at = now
        env.updated_at = now
        env.health = {"status": "ok", "last_check": iso(now), "detail": "payments database reachable"}
        db.add(TelemetryEvent(source_id=None, kind="db_observation",
                              message=redact_text(f"Live payment recorded: order {order_id} for {customer}, {amount} cents"),
                              details=redact_obj({"order_id": order_id, "customer": customer, "amount_cents": amount})))
        db.add(TelemetryEvent(source_id=None, kind="auth",
                              message=redact_text(f"Live authentication {'failed' if failed_auth else 'succeeded'} for {operator}"),
                              details=redact_obj({"user_id": operator, "outcome": "failed" if failed_auth else "success",
                                       "synthetic_demo_event": True})))
        db.add(TelemetryEvent(source_id=None, kind="health",
                              message="Live environment health check ok",
                              details={"status": "ok", "order_id": order_id}))
        db.commit()
        record = {"event": "tick", "order_id": order_id, "customer": customer, "amount_cents": amount,
                  "operator": operator, "auth_outcome": "failed" if failed_auth else "success",
                  "created_at": datetime.fromtimestamp(now, timezone.utc).isoformat()}
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")
        return {"transaction_count": env.transaction_count, "order_id": order_id}


class _Runner:
    def __init__(self, factory, settings):
        self.factory = factory
        self.settings = settings
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._loop, name="cloudsentinel-live-env", daemon=True)

    def _loop(self):
        while not self.stop_event.wait(TICK_SECONDS):
            try:
                _tick_once(self.factory, self.settings)
            except Exception as exc:
                # V2 (Step 1): the tick loop is a daemon thread with no
                # other observer — a persistently failing tick used to spin
                # forever with no log line, no metric, no alert. Log every
                # failure (with traceback) so a dead monitor is visible;
                # the loop must still survive transient tick failures.
                logger.exception("live-env tick failed")
                # Final-gaps (worker C): a failed tick is an unhealthy
                # live environment — record it (audit + notification,
                # deduped daily) in its own session; never raise here.
                record_live_env_tick_failure(self.factory, exc)
                continue

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        self.thread.join(timeout=3)


def _runner_key(settings) -> str:
    return str(Path(settings.data_dir).resolve())


def _start_runner(factory, settings):
    key = _runner_key(settings)
    with _lock:
        existing = _runners.get(key)
        if existing and existing.thread.is_alive():
            return existing
        runner = _Runner(factory, settings)
        _runners[key] = runner
    runner.start()
    return runner


def _stop_runner(settings):
    key = _runner_key(settings)
    with _lock:
        runner = _runners.pop(key, None)
    if runner is not None:
        runner.stop()


def live_env_view(record):
    if record is None:
        return {"id": None, "status": "stopped", "started_at": None, "stopped_at": None,
                "transaction_count": 0, "order_count": 0, "payment_count": 0, "auth_event_count": 0,
                "last_tick_at": None, "health": {"status": "unknown", "last_check": None},
                "db_path": None, "log_path": None}
    return {"id": record.id, "status": record.status, "started_at": iso(record.started_at),
            "stopped_at": iso(record.stopped_at), "transaction_count": record.transaction_count,
            "order_count": record.order_count, "payment_count": record.payment_count,
            "auth_event_count": record.auth_event_count, "last_tick_at": iso(record.last_tick_at),
            "health": record.health, "db_path": record.db_path, "log_path": record.log_path}


def get_live_env(factory):
    with factory() as db:
        return db.scalar(select(LiveEnvironment).order_by(LiveEnvironment.created_at.desc()).limit(1))


def ensure_live_source(factory, settings, user_id):
    root = root_dir(settings.data_dir)
    db_path = str(root / "live.db")
    with factory() as db:
        source = db.scalar(select(DataSource).where(
            DataSource.kind == "sqlite_db", DataSource.name == "Reference payments environment").limit(1))
        if source is None:
            source = DataSource(name="Reference payments environment", kind="sqlite_db",
                                config={"path": db_path}, config_sealed=None, status="never_synced",
                                enabled=True, schedule_seconds=0, next_due_at=None, coverage={},
                                created_by=user_id)
            db.add(source)
            db.commit()
        return source.id


def start_live_environment(factory, settings, user_id):
    root = root_dir(settings.data_dir)
    db_path = root / "live.db"
    log_path = root / "live.jsonl"
    init_db(db_path)
    now = time.time()
    with factory() as db:
        env = db.scalar(select(LiveEnvironment).order_by(LiveEnvironment.created_at.desc()).limit(1))
        if env is None:
            env = LiveEnvironment(status="running", started_at=now, db_path=str(db_path),
                                  log_path=str(log_path), created_by=user_id)
            db.add(env)
        else:
            env.status = "running"
            env.started_at = now
            env.stopped_at = None
            env.db_path = str(db_path)
            env.log_path = str(log_path)
            env.updated_at = now
        db.commit()
        env_id = env.id
    ensure_live_source(factory, settings, user_id)
    _start_runner(factory, settings)
    with factory() as db:
        audit(db, user_id, "live_environment.started", env_id)
        db.add(TelemetryEvent(source_id=None, kind="health",
                              message="Reference payments environment started",
                              details={"db_path": str(db_path)}))
        db.commit()
    with factory() as db:
        return live_env_view(db.get(LiveEnvironment, env_id))


def stop_live_environment(factory, settings, user_id):
    _stop_runner(settings)
    now = time.time()
    with factory() as db:
        env = db.scalar(select(LiveEnvironment).order_by(LiveEnvironment.created_at.desc()).limit(1))
        if env is None or env.status != "running":
            return live_env_view(env)
        env.status = "stopped"
        env.stopped_at = now
        env.updated_at = now
        env.health = {"status": "stopped", "last_check": iso(now), "detail": "Reference environment stopped by operator"}
        audit(db, user_id, "live_environment.stopped", env.id)
        db.add(TelemetryEvent(source_id=None, kind="health",
                              message="Reference payments environment stopped", details={}))
        db.commit()
        return live_env_view(db.get(LiveEnvironment, env.id))


def resume_live_environment(factory, settings):
    with factory() as db:
        env = db.scalar(select(LiveEnvironment).order_by(LiveEnvironment.created_at.desc()).limit(1))
        running = env is not None and env.status == "running"
    if running:
        init_db(root_dir(settings.data_dir) / "live.db")
        _start_runner(factory, settings)


def tick_now(factory, settings):
    return _tick_once(factory, settings)


def stop_all_runners(settings):
    _stop_runner(settings)
