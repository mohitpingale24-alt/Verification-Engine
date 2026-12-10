"""Opt-in integration checks against an explicitly supplied PostgreSQL test DB.

Set CSX_TEST_POSTGRES_URL to a disposable test database whose role may create
schemas. Every test migrates a random, private schema and removes only that
schema. These tests never use CSX_DATABASE_URL or the application workspace.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import timedelta
import os
from threading import Barrier, Event, Lock, get_ident
import time
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, func, inspect, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.app import auth, aws_collector, evidence_monitoring, main, worker as worker_module
from backend.app.config import Settings
from backend.app.database import (
    Base, EvidenceMonitor, EvidenceMonitorRun, EvidenceReview, Job, LoginSession,
    make_database, migrate_database,
)
from backend.app.evidence_monitoring import queue_due_monitors
from backend.app.job_admission import reserve_job_admission
from backend.app.worker import Worker
from backend.tests.test_evidence_monitoring_core import saved_inputs, store, submit


pytestmark = pytest.mark.skipif(
    not os.environ.get("CSX_TEST_POSTGRES_URL"),
    reason="Set CSX_TEST_POSTGRES_URL to an explicit disposable PostgreSQL test database",
)


@dataclass
class PostgresStore:
    engine: object
    factory: object
    origin: object
    url: str
    schema: str

    def as_store(self):
        return self.engine, self.factory, self.origin


@pytest.fixture
def postgres_store(store):
    supplied = make_url(os.environ["CSX_TEST_POSTGRES_URL"])
    assert supplied.get_backend_name() == "postgresql", "The integration URL must select PostgreSQL"
    assert supplied.database and supplied.database not in {"postgres", "template0", "template1"}, (
        "Use an explicitly named test database, not PostgreSQL's maintenance databases"
    )
    schema = "csx_admission_" + uuid4().hex
    # In addition to isolating all relations, bound failures rather than leaving
    # a blocked CI worker. A stronger server default exercises the API's
    # pre-admission contract/analysis read and the production isolation override.
    options = (
        f"-c search_path={schema} -c lock_timeout=8000 -c statement_timeout=15000 "
        "-c idle_in_transaction_session_timeout=20000 "
        "-c default_transaction_isolation=repeatable\\ read"
    )
    scoped = supplied.update_query_dict({"options": options})
    url = scoped.render_as_string(hide_password=False)
    owner = create_engine(supplied, pool_pre_ping=True)
    engine = None
    created = False
    try:
        with owner.begin() as connection:
            connection.execute(CreateSchema(schema))
        created = True
        migrate_database(url)
        engine, factory = make_database(url)
        sqlite_engine, _, origin = store
        # Reuse complete generated test evidence, including the real policy
        # certificate. No application data or manually invented result is used.
        with sqlite_engine.connect() as source, engine.begin() as target:
            for table in Base.metadata.sorted_tables:
                rows = [dict(row) for row in source.execute(select(table)).mappings()]
                if rows:
                    target.execute(table.insert(), rows)
        yield PostgresStore(engine, factory, origin, url, schema)
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            with owner.begin() as connection:
                connection.execute(DropSchema(schema, cascade=True))
        owner.dispose()


@pytest.fixture
def postgres_client(postgres_store, tmp_path):
    settings = Settings(
        data_dir=tmp_path, database_url=postgres_store.url,
        secret="postgres-integration-test-secret-only",
        allowed_origins=("http://testserver",), frontend_dist=tmp_path / "frontend",
        auto_create_schema=False, embedded_worker=False, cloud_access_enabled=False,
    )
    app = main.create_app(settings, worker_enabled=False)
    token = uuid4().hex
    with app.state.session_factory() as db:
        db.add(LoginSession(token_hash=auth.token_hash(token), user_id="user",
                            expires_at=time.time() + 300))
        db.commit()
    with TestClient(app) as client:
        client.cookies.set(auth.COOKIE, token)
        client.headers["X-CSRF-Token"] = auth.csrf(token, settings.secret)
        yield client, app


def active_count(db):
    return db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(("queued", "running"))))


def fill_jobs(pg, count):
    with pg.factory() as db:
        for index in range(count):
            db.add(Job(id=f"existing-job-{index:02}", kind="analysis",
                       status="queued" if index % 2 == 0 else "running",
                       params={}, created_by="user", created_at=pg.origin.timestamp() - 1))
        # Terminal history must not consume active admission capacity.
        db.add(Job(id="terminal-history", kind="analysis", status="succeeded",
                   params={}, created_by="user"))
        db.commit()


def gate_admission(monkeypatch, parties=2):
    """Synchronize producers before any lock; never wait for peers while locked."""
    rendezvous = Barrier(parties)

    def synchronized(db):
        rendezvous.wait(timeout=10)
        reserve_job_admission(db)

    monkeypatch.setattr(main, "reserve_job_admission", synchronized)
    monkeypatch.setattr(evidence_monitoring, "reserve_job_admission", synchronized)


def test_postgres_migration_and_read_committed_override(postgres_store):
    pg = postgres_store
    raw = create_engine(pg.url)
    try:
        with raw.connect() as connection:
            assert connection.exec_driver_sql("SHOW transaction_isolation").scalar() == "repeatable read"
    finally:
        raw.dispose()
    with pg.engine.connect() as connection:
        assert connection.exec_driver_sql("SELECT current_schema()").scalar() == pg.schema
        assert connection.exec_driver_sql("SHOW transaction_isolation").scalar() == "read committed"
        assert connection.exec_driver_sql("SELECT version_num FROM alembic_version").scalar() == "0028"
        assert set(Base.metadata.tables).issubset(inspect(connection).get_table_names(schema=pg.schema))


@pytest.mark.parametrize("first_route,first_body,second_route,second_body", [
    ("/api/jobs/analyze", {"contract_id": "contract"},
     "/api/jobs/analyze", {"contract_id": "contract"}),
    ("/api/jobs/analyze", {"contract_id": "contract"},
     "/api/jobs/harden", {"analysis_id": "analysis"}),
])
@pytest.mark.parametrize("existing", [49, 50])
def test_public_manual_producers_share_capacity_after_prereads(
        postgres_store, postgres_client, monkeypatch,
        first_route, first_body, second_route, second_body, existing):
    pg, (client, _) = postgres_store, postgres_client
    fill_jobs(pg, existing)
    # Both API transactions have already read their contract or analysis when
    # they reach this barrier. REPEATABLE READ would preserve that old snapshot
    # after waiting on the other producer; READ COMMITTED must see its commit.
    gate_admission(monkeypatch)
    with ThreadPoolExecutor(max_workers=2) as threads:
        first = threads.submit(client.post, first_route, json=first_body)
        second = threads.submit(client.post, second_route, json=second_body)
        responses = [first.result(timeout=20), second.result(timeout=20)]
    assert sorted(response.status_code for response in responses) == (
        [202, 429] if existing == 49 else [429, 429]
    ), [response.text for response in responses]
    with pg.factory() as db:
        assert active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(Job)) == 51


@pytest.mark.parametrize("existing", [49, 50])
def test_scheduler_and_public_manual_producer_share_one_reservation(
        postgres_store, postgres_client, monkeypatch, existing):
    pg, (client, _) = postgres_store, postgres_client
    submit(pg.as_store())
    fill_jobs(pg, existing)
    gate_admission(monkeypatch)
    with ThreadPoolExecutor(max_workers=2) as threads:
        scheduled = threads.submit(queue_due_monitors, pg.factory, now=pg.origin.timestamp(), limit=1)
        manual = threads.submit(client.post, "/api/jobs/analyze", json={"contract_id": "contract"})
        identities, response = scheduled.result(timeout=20), manual.result(timeout=20)
    assert response.status_code in (202, 429), response.text
    assert len(identities) + (response.status_code == 202) == 50 - existing
    with pg.factory() as db:
        assert active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == len(identities)
        monitor = db.get(EvidenceMonitor, "monitor")
        if identities:
            assert monitor.active_job_id == identities[0] and monitor.last_error is None
        else:
            assert monitor.active_job_id is None and "queue is full" in monitor.last_error
        assert monitor.next_due_at == pg.origin.timestamp() + 10


def test_same_monitor_cannot_be_queued_twice_by_competing_postgres_schedulers(postgres_store, monkeypatch):
    pg = postgres_store
    submit(pg.as_store())
    gate_admission(monkeypatch)
    with ThreadPoolExecutor(max_workers=2) as threads:
        futures = [threads.submit(queue_due_monitors, pg.factory, now=pg.origin.timestamp(), limit=1)
                   for _ in range(2)]
        results = [future.result(timeout=20) for future in futures]
    assert sum(map(len, results)) == 1
    with pg.factory() as db:
        assert active_count(db) == 1
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 1


def test_different_monitor_schedulers_cannot_both_take_last_postgres_slot(postgres_store):
    pg = postgres_store
    submit(pg.as_store())
    fill_jobs(pg, 49)
    counted, second_at_gate = Event(), Event()
    guard, first_reader = Lock(), []

    def before_execute(connection, cursor, statement, parameters, context, executemany):
        normalized = " ".join(statement.upper().split())
        if normalized.startswith("LOCK TABLE JOBS") and counted.is_set():
            second_at_gate.set()

    def after_execute(connection, cursor, statement, parameters, context, executemany):
        normalized = " ".join(statement.lower().split())
        if not normalized.startswith("select count(*)") or "from jobs" not in normalized:
            return
        with guard:
            first = not first_reader
            if first:
                first_reader.append(get_ident())
        if first:
            counted.set()
            # The second producer only signals before acquiring the lock. It
            # does not have to acquire a lock held by this transaction.
            assert second_at_gate.wait(timeout=10), "Second scheduler did not reach admission"
        elif get_ident() != first_reader[0]:
            # A missing reservation reaches this path. It releases the first
            # reader only after both unsafe counts have observed 49.
            second_at_gate.set()

    event.listen(pg.engine, "before_cursor_execute", before_execute)
    event.listen(pg.engine, "after_cursor_execute", after_execute)
    try:
        with ThreadPoolExecutor(max_workers=2) as threads:
            first = threads.submit(queue_due_monitors, pg.factory, now=pg.origin.timestamp(), limit=1)
            assert counted.wait(timeout=10), "First scheduler did not reach its capacity count"
            # This earlier-due monitor did not exist in the first scheduler's
            # candidate snapshot. The other scheduler must select a different
            # row, so a per-monitor row lock cannot make this test pass.
            with pg.factory() as db:
                db.add(EvidenceMonitor(id="other-monitor", analysis_id="analysis", source_id="source",
                    interval_seconds=10, max_snapshot_age_seconds=60, enabled=True, revision=1,
                    next_due_at=pg.origin.timestamp() - 1, created_by="user"))
                db.commit()
            second = threads.submit(queue_due_monitors, pg.factory, now=pg.origin.timestamp(), limit=1)
            results = [first.result(timeout=20), second.result(timeout=20)]
    finally:
        second_at_gate.set()
        event.remove(pg.engine, "before_cursor_execute", before_execute)
        event.remove(pg.engine, "after_cursor_execute", after_execute)
    assert list(map(len, results)) == [1, 0]
    with pg.factory() as db:
        assert active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 1
        assert db.get(EvidenceMonitor, "monitor").active_job_id == results[0][0]
        assert db.get(EvidenceMonitor, "other-monitor").active_job_id is None
        assert "queue is full" in db.get(EvidenceMonitor, "other-monitor").last_error


def test_postgres_rollback_releases_reservation_and_uncommitted_capacity(postgres_store):
    pg = postgres_store
    fill_jobs(pg, 49)
    entered = Event()
    waiter_pid = []

    def waiting_producer():
        with pg.factory() as db:
            waiter_pid.append(db.scalar(text("SELECT pg_backend_pid()")))
            entered.set()
            reserve_job_admission(db)
            assert active_count(db) == 49
            db.add(Job(id="after-rollback", kind="analysis", params={}, created_by="user"))
            db.commit()

    with pg.factory() as abandoned:
        reserve_job_admission(abandoned)
        abandoned.add(Job(id="never-committed", kind="analysis", params={}, created_by="user"))
        abandoned.flush()
        with ThreadPoolExecutor(max_workers=1) as threads:
            pending = threads.submit(waiting_producer)
            try:
                assert entered.wait(timeout=5)
                deadline = time.monotonic() + 5
                waiting = False
                while time.monotonic() < deadline:
                    with pg.engine.connect() as observer:
                        waiting = observer.execute(text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks "
                            "WHERE pid = :pid AND NOT granted AND relation = 'jobs'::regclass)"
                        ), {"pid": waiter_pid[0]}).scalar()
                    if waiting:
                        break
                    time.sleep(0.01)
                assert waiting, "The second transaction never waited on the actual PostgreSQL jobs lock"
                assert not pending.done()
            finally:
                abandoned.rollback()
            pending.result(timeout=15)
    with pg.factory() as db:
        assert db.get(Job, "never-committed") is None
        assert db.get(Job, "after-rollback") is not None
        assert active_count(db) == 50


def test_postgres_worker_persists_a_real_local_evidence_review(postgres_store, tmp_path, monkeypatch):
    pg = postgres_store
    submit(pg.as_store())
    instant = pg.origin + timedelta(seconds=1)
    forbidden_calls = []

    def forbidden(*args, **kwargs):
        forbidden_calls.append(True)
        raise AssertionError("A local submitted-evidence review must not contact AWS or synthesize a policy")

    monkeypatch.setattr(aws_collector, "collect_inventory", forbidden)
    monkeypatch.setattr(aws_collector.boto3, "Session", forbidden)
    monkeypatch.setattr(aws_collector.BotocoreSession, "create_client", forbidden)
    monkeypatch.setattr(Worker, "_analyze", forbidden)
    monkeypatch.setattr(worker_module, "evidence_monitor_time", lambda: instant)
    settings = Settings(
        data_dir=tmp_path, database_url=pg.url, secret="postgres-worker-test-only",
        allowed_origins=(), embedded_worker=False, cloud_access_enabled=True,
    )
    assert Worker(pg.factory, settings).run_once() is True
    assert forbidden_calls == []
    with pg.factory() as db:
        review = db.scalar(select(EvidenceReview))
        run = db.scalar(select(EvidenceMonitorRun))
        job = db.get(Job, run.job_id)
        assert review.status == "evidence_matches"
        assert review.report["independent_verification"]["status"] == "verified"
        assert review.report["checked_at"] == instant.isoformat()
        assert run.review_id == review.id == job.result_id
        assert run.status == job.status == "succeeded"
        assert db.get(EvidenceMonitor, "monitor").active_job_id is None
        assert active_count(db) == 0
        for field in ("execution_authorized", "live_cloud_verified", "provider_conformance_verified",
                      "certificate_authenticity_verified"):
            assert review.report[field] is False
