"""Local SQLite scheduling capacity, fairness, and cloud-free execution."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier, Event, Lock, get_ident

import pytest
from sqlalchemy import event, func, select

from backend.app import aws_collector, worker as worker_module
from backend.app.config import Settings
from backend.app.database import EvidenceMonitor, EvidenceMonitorRun, EvidenceReview, Job
from backend.app.evidence_monitoring import queue_due_monitors
from backend.app.worker import Worker
from backend.tests.test_evidence_monitoring_core import saved_inputs, store, submit
from backend.tests.test_application import import_and_contract, sign_in, workspace


def _monitors(store, count, *, first_due_offset=0):
    _, factory, origin = store
    with factory() as db:
        for index in range(count):
            db.add(EvidenceMonitor(id=f"additional-monitor-{index:02}", analysis_id="analysis",
                source_id="source", interval_seconds=10, max_snapshot_age_seconds=60,
                enabled=True, revision=1, next_due_at=origin.timestamp() + first_due_offset,
                created_by="user"))
        db.commit()


def _fill_jobs(store, count, *, terminal=0):
    _, factory, origin = store
    with factory() as db:
        for index in range(count + terminal):
            status = ("queued" if index % 2 == 0 else "running") if index < count else "succeeded"
            db.add(Job(id=f"existing-job-{index:02}", kind="analysis", status=status,
                params={}, created_by="user", created_at=origin.timestamp() - 1))
        db.commit()


def _active_count(db):
    return db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(("queued", "running"))))


@pytest.mark.parametrize("existing,expected", [(48, 2), (49, 1), (50, 0)])
def test_many_due_monitors_share_remaining_capacity_with_manual_jobs(store, existing, expected):
    submit(store)
    _monitors(store, 3)
    _fill_jobs(store, existing, terminal=4)
    _, factory, origin = store

    queued = queue_due_monitors(factory, now=origin.timestamp())

    assert len(queued) == expected
    with factory() as db:
        assert _active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == expected
        monitors = list(db.scalars(select(EvidenceMonitor)))
        assert sum(monitor.active_job_id is not None for monitor in monitors) == expected
        blocked = [monitor for monitor in monitors if monitor.active_job_id is None]
        assert len(blocked) == 4 - expected
        assert all("queue is full" in monitor.last_error for monitor in blocked)
        assert all(monitor.next_due_at == origin.timestamp() + 10 for monitor in blocked)


def test_full_queue_retries_after_space_frees_without_backfill_or_extra_reviews(store):
    submit(store)
    _fill_jobs(store, 50)
    _, factory, origin = store
    assert queue_due_monitors(factory, now=origin.timestamp()) == []
    with factory() as db:
        completed = db.get(Job, "existing-job-00")
        completed.status, completed.finished_at = "succeeded", origin.timestamp() + 1
        db.commit()

    assert queue_due_monitors(factory, now=origin.timestamp() + 9) == []
    [identity] = queue_due_monitors(factory, now=origin.timestamp() + 10)
    assert queue_due_monitors(factory, now=origin.timestamp() + 1000) == []
    with factory() as db:
        monitor = db.get(EvidenceMonitor, "monitor")
        assert monitor.active_job_id == identity and monitor.last_error is None
        assert monitor.next_due_at == origin.timestamp() + 20
        assert _active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 1
        assert db.scalar(select(func.count()).select_from(EvidenceReview)) == 0


@pytest.mark.parametrize("active_status", ["queued", "running"])
def test_active_older_monitor_cannot_starve_later_due_monitor_with_limit_one(store, active_status):
    submit(store)
    _, factory, origin = store
    with factory() as db:
        db.add(Job(id="old-active-job", kind="evidence_review", status=active_status,
            params={}, created_by="user", created_at=origin.timestamp() - 100))
        db.flush()
        db.get(EvidenceMonitor, "monitor").active_job_id = "old-active-job"
        db.commit()
    _monitors(store, 1, first_due_offset=1)

    [identity] = queue_due_monitors(factory, now=origin.timestamp() + 100, limit=1)

    with factory() as db:
        assert db.get(EvidenceMonitor, "monitor").active_job_id == "old-active-job"
        assert db.get(EvidenceMonitor, "monitor").next_due_at == origin.timestamp()
        assert db.get(EvidenceMonitor, "additional-monitor-00").active_job_id == identity
        run = db.scalar(select(EvidenceMonitorRun))
        assert run.monitor_id == "additional-monitor-00" and run.job_id == identity


def test_concurrent_sqlite_schedulers_cannot_overfill_last_slot_across_due_monitors(store):
    submit(store)
    _monitors(store, 2)
    _fill_jobs(store, 49)
    _, factory, origin = store
    barrier = Barrier(2)

    def schedule():
        barrier.wait(timeout=5)
        return queue_due_monitors(factory, now=origin.timestamp())

    with ThreadPoolExecutor(max_workers=2) as threads:
        results = list(threads.map(lambda _: schedule(), range(2)))

    assert sum(len(identities) for identities in results) == 1
    with factory() as db:
        assert _active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 1
        assert sum(monitor.active_job_id is not None for monitor in db.scalars(select(EvidenceMonitor))) == 1


def test_public_manual_producers_reserve_the_last_sqlite_slot_before_counting(workspace):
    client, app, _ = workspace
    actor = sign_in(client)["user"]["id"]
    _, contract, _ = import_and_contract(client)
    factory, engine = app.state.session_factory, app.state.engine
    with factory() as db:
        for index in range(49):
            db.add(Job(id=f"manual-capacity-existing-{index:02}", kind="analysis", status="queued",
                params={}, created_by=actor))
        db.commit()

    first_counted, other_producer_at_gate = Event(), Event()
    lock, first_reader = Lock(), []

    def before_execute(connection, cursor, statement, parameters, context, executemany):
        # The second producer reaches its reservation while the first producer
        # is paused after reading 49. It must wait for the first commit before
        # it may count. Without a reservation it reaches the count hook below.
        if statement.strip().upper() == "BEGIN IMMEDIATE" and first_counted.is_set():
            other_producer_at_gate.set()

    def after_execute(connection, cursor, statement, parameters, context, executemany):
        normalized = " ".join(statement.lower().split())
        if not normalized.startswith("select count(*)") or "from jobs" not in normalized:
            return
        with lock:
            if not first_reader:
                first_reader.append(get_ident())
                first = True
            else:
                first = False
        if first:
            first_counted.set()
            assert other_producer_at_gate.wait(timeout=10), "Second producer did not reach the queue gate"
        elif get_ident() != first_reader[0]:
            # This also makes the old unsafe implementation deterministic:
            # both SELECT results contain 49 before either INSERT may proceed.
            other_producer_at_gate.set()

    event.listen(engine, "before_cursor_execute", before_execute)
    event.listen(engine, "after_cursor_execute", after_execute)
    try:
        with ThreadPoolExecutor(max_workers=2) as threads:
            first = threads.submit(client.post, "/api/jobs/analyze", json={"contract_id": contract["id"]})
            assert first_counted.wait(timeout=10), "First producer did not count the existing jobs"
            second = threads.submit(client.post, "/api/jobs/analyze", json={"contract_id": contract["id"]})
            responses = [first.result(timeout=15), second.result(timeout=15)]
    finally:
        other_producer_at_gate.set()
        event.remove(engine, "before_cursor_execute", before_execute)
        event.remove(engine, "after_cursor_execute", after_execute)

    assert sorted(response.status_code for response in responses) == [202, 429]
    with factory() as db:
        assert _active_count(db) == 50
        assert db.scalar(select(func.count()).select_from(Job)) == 50


def test_local_monitor_worker_never_collects_or_contacts_aws_even_when_cloud_access_is_enabled(
        store, tmp_path, monkeypatch):
    submit(store)
    _, factory, origin = store
    instant = origin + timedelta(seconds=1)
    forbidden_calls = []

    def forbidden(*args, **kwargs):
        forbidden_calls.append(True)
        raise AssertionError("Local monitoring must not contact AWS or synthesize a new policy")

    monkeypatch.setattr(aws_collector, "collect_inventory", forbidden)
    monkeypatch.setattr(aws_collector.boto3, "Session", forbidden)
    monkeypatch.setattr(aws_collector.BotocoreSession, "create_client", forbidden)
    monkeypatch.setattr(Worker, "_analyze", forbidden)
    monkeypatch.setattr(worker_module, "evidence_monitor_time", lambda: instant)
    settings = Settings(data_dir=tmp_path, database_url=str(factory.kw["bind"].url),
        secret="local-monitor-test-only", allowed_origins=(), embedded_worker=False,
        cloud_access_enabled=True)

    assert Worker(factory, settings).run_once() is True

    assert forbidden_calls == []
    with factory() as db:
        review = db.scalar(select(EvidenceReview))
        run = db.scalar(select(EvidenceMonitorRun))
        job = db.get(Job, run.job_id)
        assert review.status == "evidence_matches"
        assert review.report["independent_verification"]["status"] == "verified"
        assert review.report["checked_at"] == instant.isoformat()
        assert run.review_id == review.id == job.result_id
        assert job.status == run.status == "succeeded"
        assert db.get(EvidenceMonitor, "monitor").active_job_id is None
        for field in ("execution_authorized", "live_cloud_verified", "provider_conformance_verified",
                      "certificate_authenticity_verified"):
            assert review.report[field] is False
