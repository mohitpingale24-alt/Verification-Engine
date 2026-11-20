"""Durable scheduling preserves original evidence and explicit source scope."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from threading import Barrier

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
import pytest
from sqlalchemy import func, inspect, select, update
from sqlalchemy.exc import IntegrityError

from backend.app import evidence_monitoring as monitoring
from backend.app.database import (Analysis, Base, EvidenceMonitor, EvidenceMonitorRun, EvidenceReview,
    EvidenceSource, EvidenceSubmission, Inventory, Job, RecoveryContract, User,
    make_database, migrate_database)
from backend.app.evidence_monitoring import (MonitoringError, complete_monitor_run, execute_monitor_review,
    prepare_monitor_job, queue_due_monitors, submit_source_inventory, validate_monitor_binding,
    validate_monitor_policy)
from backend.tests.test_evidence_reviews import saved_inputs
from backend.validation.certificates import canonical_sha256


@pytest.fixture
def store(tmp_path, saved_inputs):
    url = f"sqlite:///{tmp_path / 'local-monitoring.db'}"
    migrate_database(url)
    engine, factory = make_database(url)
    certificate, snapshot, contract, bounds = deepcopy(saved_inputs)
    origin = datetime.fromisoformat(snapshot["collected_at"])
    with factory() as db:
        db.add(User(id="user", email="local@example.test", name="Local test", password_hash="test only"))
        db.flush()
        db.add(Inventory(id="original", name="Explicit local inventory", account_id=snapshot["account_id"],
            regions=snapshot["regions"], source=snapshot["source"], payload=snapshot, created_by="user"))
        db.flush()
        db.add(RecoveryContract(id="contract", name="Explicit recovery contract", snapshot_id="original",
            body=contract, version=1, created_by="user"))
        db.flush()
        db.add(Analysis(id="analysis", contract_id="contract", snapshot_id="original", contract_version=1,
            contract_snapshot=contract, bounds=bounds, status="holds_within_bounds", created_by="user",
            result={"strategy": {"timed_model": {"strategy_certificate": {
                "status": "available", "certificate": certificate}}}}))
        db.add(EvidenceSource(id="source", name="Explicit source", account_id=snapshot["account_id"],
            regions=snapshot["regions"], created_by="user"))
        db.flush()
        db.add(EvidenceMonitor(id="monitor", analysis_id="analysis", source_id="source", interval_seconds=10,
            max_snapshot_age_seconds=60, enabled=True, revision=1, next_due_at=origin.timestamp(), created_by="user"))
        db.commit()
    yield engine, factory, origin
    engine.dispose()


def submit(store, inventory_id="original", key="first", now=None):
    _, factory, origin = store
    with factory() as db:
        record, replayed = submit_source_inventory(db, "source", inventory_id, key, "user",
            now=origin.timestamp() if now is None else now)
        db.commit()
        return record, replayed


def comparison(store, *, identity="comparison", seconds=0, change=None, account=None, regions=None):
    _, factory, origin = store
    with factory() as db:
        original = db.get(Inventory, "original")
        payload = deepcopy(original.payload)
        payload["collected_at"] = (origin + timedelta(seconds=seconds)).isoformat()
        if change:
            change(payload)
        db.add(Inventory(id=identity, name="Explicit second inventory", account_id=account or original.account_id,
            regions=regions or original.regions, source=original.source, payload=payload, created_by="user"))
        db.commit()
    return identity


def test_fresh_head_replays_actual_policy_at_execution_time_and_is_review_only(store):
    submit(store)
    _, factory, origin = store
    jobs = queue_due_monitors(factory, now=origin.timestamp())
    assert len(jobs) == 1
    with factory() as db:
        params = deepcopy(db.get(Job, jobs[0]).params)
    record = execute_monitor_review(params, checked_at=origin + timedelta(seconds=1))
    assert record.status == "evidence_matches"
    assert record.report["independent_verification"]["status"] == "verified"
    assert record.report["checked_at"] == (origin + timedelta(seconds=1)).isoformat()
    assert record.report["anchors"]["source_sequence"] == 1
    assert record.report["monitor_policy"]["revision"] == 1
    for flag in ("execution_authorized", "live_cloud_verified", "provider_conformance_verified",
                 "certificate_authenticity_verified"):
        assert record.report[flag] is False


def test_source_head_follows_acceptance_sequence_even_when_declared_collection_moves_backwards(store):
    older = comparison(store, seconds=-10)
    first, _ = submit(store)
    second, _ = submit(store, older, "second")
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        job = db.get(Job, job_id)
        assert (first.sequence, second.sequence) == (1, 2)
        assert job.params["comparison_snapshot_id"] == older
        assert job.params["source_sequence"] == 2
        assert job.params["facts"]["comparison_snapshot"]["collected_at"] == (origin - timedelta(seconds=10)).isoformat()
        report = execute_monitor_review(job.params, checked_at=origin).report
        assert report["status"] == "reanalysis_required"
        assert report["freshness"]["status"] == "older_than_baseline"


def test_idempotent_replay_returns_old_submission_without_resetting_head_or_times(store):
    first, replayed = submit(store)
    other = comparison(store, seconds=1)
    second, _ = submit(store, other, "second")
    repeated, replayed = submit(store, key="first", now=first.created_at + 999)
    assert replayed is True and repeated.id == first.id and repeated.created_at == first.created_at
    _, factory, _ = store
    with factory() as db:
        assert db.get(EvidenceSource, "source").latest_sequence == second.sequence == 2
        assert db.scalar(select(func.count()).select_from(EvidenceSubmission)) == 2


def test_idempotency_key_rebinding_conflicts_and_does_not_advance_head(store):
    submit(store)
    second = comparison(store, seconds=1)
    with pytest.raises(MonitoringError, match="already bound"):
        submit(store, second)
    _, factory, _ = store
    with factory() as db:
        assert db.get(EvidenceSource, "source").latest_sequence == 1


@pytest.mark.parametrize("key", [None, "", " ", 12, "x" * 129])
def test_submission_requires_explicit_bounded_idempotency_key(store, key):
    with pytest.raises(MonitoringError) as rejected:
        submit(store, key=key)
    assert rejected.value.status_code == 422


@pytest.mark.parametrize("mismatch", ["account_column", "account_payload", "regions_column", "regions_payload"])
def test_submission_checks_column_and_full_payload_scope_exactly(store, mismatch):
    _, factory, _ = store
    identity = comparison(store)
    with factory() as db:
        item = db.get(Inventory, identity)
        if mismatch == "account_column":
            item.account_id = "other-account"
        elif mismatch == "regions_column":
            item.regions = ["other-region"]
        else:
            payload = deepcopy(item.payload)
            payload["account_id" if mismatch == "account_payload" else "regions"] = \
                "other-account" if mismatch == "account_payload" else ["other-region"]
            item.payload = payload
        db.commit()
    with pytest.raises(MonitoringError, match="exactly match"):
        submit(store, identity)


def test_same_key_is_scoped_to_source(store):
    _, factory, _ = store
    first, _ = submit(store)
    with factory() as db:
        source = db.get(EvidenceSource, "source")
        db.add(EvidenceSource(id="other-source", name="Separate explicit source", account_id=source.account_id,
            regions=source.regions, created_by="user"))
        db.commit()
        other, replayed = submit_source_inventory(db, "other-source", "original", "first", "user")
        db.commit()
        assert other.id != first.id and other.sequence == 1 and replayed is False


def test_monitor_binding_requires_matching_baseline_scope_and_complete_certificate(store):
    _, factory, _ = store
    with factory() as db:
        source = db.get(EvidenceSource, "source")
        source.account_id = "other-account"
        with pytest.raises(MonitoringError, match="exactly match"):
            validate_monitor_binding(db, "analysis", "source")
        db.rollback()
        analysis = db.get(Analysis, "analysis")
        analysis.result = {}
        with pytest.raises(MonitoringError, match="complete strategy certificate"):
            validate_monitor_binding(db, "analysis", "source")


@pytest.mark.parametrize("interval,age,enabled", [(9, 60, True), (True, 60, True), (31536001, 60, True),
    (10, 0, True), (10, True, True), (10, 31536001, True), (10, 60, 1), (10, 60, None)])
def test_monitor_policy_rejects_implicit_or_out_of_range_settings(interval, age, enabled):
    with pytest.raises(MonitoringError) as rejected:
        validate_monitor_policy(interval, age, enabled)
    assert rejected.value.status_code == 422


def test_missing_submission_waits_without_fabricating_jobs_or_reviews(store):
    _, factory, origin = store
    assert queue_due_monitors(factory, now=origin.timestamp()) == []
    with factory() as db:
        monitor = db.get(EvidenceMonitor, "monitor")
        assert "Waiting" in monitor.last_error
        assert monitor.next_due_at == origin.timestamp() + 10
        for model in (Job, EvidenceMonitorRun, EvidenceReview):
            assert db.scalar(select(func.count()).select_from(model)) == 0


def test_missed_intervals_coalesce_and_active_job_blocks_parallel_review(store):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp() + 1000)
    assert queue_due_monitors(factory, now=origin.timestamp() + 10000) == []
    with factory() as db:
        monitor = db.get(EvidenceMonitor, "monitor")
        assert monitor.active_job_id == job_id
        assert monitor.next_due_at == origin.timestamp() + 1010
        assert db.scalar(select(func.count()).select_from(Job)) == 1
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 1


def test_pause_stops_future_scheduling_but_does_not_rewrite_frozen_queued_policy(store):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        params = deepcopy(db.get(Job, job_id).params)
        monitor = db.get(EvidenceMonitor, "monitor")
        monitor.enabled, monitor.revision = False, 2
        db.commit()
    assert queue_due_monitors(factory, now=origin.timestamp() + 100) == []
    with factory() as db:
        assert db.get(Job, job_id).params == params
    assert execute_monitor_review(params, checked_at=origin).report["monitor_policy"]["enabled"] is True


def test_contract_head_and_policy_are_frozen_before_execution(store):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    comparison_id = comparison(store, seconds=1)
    submit(store, comparison_id, "later")
    with factory() as db:
        params = deepcopy(db.get(Job, job_id).params)
        contract = db.get(RecoveryContract, "contract")
        changed = deepcopy(contract.body)
        changed["rpo_minutes"] = 999
        contract.body, contract.version = changed, 2
        monitor = db.get(EvidenceMonitor, "monitor")
        monitor.max_snapshot_age_seconds, monitor.revision = 1, 2
        db.commit()
    record = execute_monitor_review(params, checked_at=origin + timedelta(seconds=2))
    assert record.status == "evidence_matches"
    assert record.contract_version == 1
    assert record.comparison_snapshot_id == "original"
    assert record.report["monitor_policy"]["revision"] == 1
    assert record.report["max_snapshot_age_seconds"] == 60


def test_execution_time_expiry_cannot_be_hidden_by_earlier_queue_time(store):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        params = db.get(Job, job_id).params
    record = execute_monitor_review(params, checked_at=origin + timedelta(seconds=1000))
    assert record.status == "reanalysis_required"
    assert "original_deadline_elapsed" in record.report["reason_codes"]
    assert "comparison_stale" in record.report["reason_codes"]
    assert record.report["independent_verification"]["status"] == "verified"


def test_newer_submission_requires_reanalysis_without_resetting_original_window(store):
    later = comparison(store, seconds=1)
    submit(store, later)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp() + 2)
    with factory() as db:
        record = execute_monitor_review(db.get(Job, job_id).params, checked_at=origin + timedelta(seconds=2))
    assert record.status == "reanalysis_required"
    assert "inventory_changed" in record.report["reason_codes"]
    assert record.report["original_timing"]["origin"] == origin.isoformat()


@pytest.mark.parametrize("field", ["facts", "source_sequence", "monitor_revision", "created_by"])
def test_unbound_frozen_job_tampering_is_rejected_before_replay(store, field):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        params = deepcopy(db.get(Job, job_id).params)
    params[field] = {} if field == "facts" else "changed"
    with pytest.raises(MonitoringError, match="content binding"):
        execute_monitor_review(params, checked_at=origin)


def test_rehashed_reference_tampering_remains_inconsistent(store):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        params = deepcopy(db.get(Job, job_id).params)
    params["source_sequence"] += 1
    params["inputs_sha256"] = canonical_sha256({key: value for key, value in params.items() if key != "inputs_sha256"})
    with pytest.raises(MonitoringError, match="references are inconsistent"):
        execute_monitor_review(params, checked_at=origin)


@pytest.mark.parametrize("status", ["succeeded", "failed", "cancelled"])
def test_terminal_run_link_and_active_pointer_clear_share_commit_or_rollback(store, status):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        job = db.get(Job, job_id)
        job.status, job.finished_at = status, origin.timestamp() + 1
        complete_monitor_run(db, job)
        db.rollback()
    with factory() as db:
        assert db.get(EvidenceMonitor, "monitor").active_job_id == job_id
        assert db.scalar(select(EvidenceMonitorRun)).status == "queued"
        job = db.get(Job, job_id)
        job.status, job.finished_at = status, origin.timestamp() + 1
        complete_monitor_run(db, job)
        db.commit()
    with factory() as db:
        run = db.scalar(select(EvidenceMonitorRun))
        assert db.get(EvidenceMonitor, "monitor").active_job_id is None
        assert run.status == status and run.finished_at == origin.timestamp() + 1


def test_successful_review_job_and_run_references_persist_together(store):
    submit(store)
    _, factory, origin = store
    [job_id] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        job = db.get(Job, job_id)
        record = execute_monitor_review(job.params, checked_at=origin)
        db.add(record)
        db.flush()
        job.status, job.result_id, job.finished_at = "succeeded", record.id, origin.timestamp()
        complete_monitor_run(db, job, review_id=record.id)
        db.commit()
    with factory() as db:
        run = db.scalar(select(EvidenceMonitorRun))
        assert run.review_id == db.get(Job, job_id).result_id
        assert db.get(EvidenceReview, run.review_id).status == "evidence_matches"
        assert db.get(EvidenceMonitor, "monitor").active_job_id is None


def test_scheduler_reconciles_preexisting_terminal_job_before_next_due_run(store):
    submit(store)
    _, factory, origin = store
    [first] = queue_due_monitors(factory, now=origin.timestamp())
    with factory() as db:
        job = db.get(Job, first)
        job.status, job.finished_at = "failed", origin.timestamp() + 1
        db.commit()
    [second] = queue_due_monitors(factory, now=origin.timestamp() + 10)
    assert second != first
    with factory() as db:
        old = db.scalar(select(EvidenceMonitorRun).where(EvidenceMonitorRun.job_id == first))
        assert old.status == "failed"
        assert db.get(EvidenceMonitor, "monitor").active_job_id == second


def test_concurrent_schedulers_queue_one_durable_run(store):
    submit(store)
    _, factory, origin = store
    barrier = Barrier(2)
    def schedule():
        barrier.wait(timeout=5)
        return queue_due_monitors(factory, now=origin.timestamp())
    with ThreadPoolExecutor(max_workers=2) as threads:
        results = list(threads.map(lambda _: schedule(), range(2)))
    assert sum(len(result) for result in results) == 1
    with factory() as db:
        assert db.scalar(select(func.count()).select_from(Job)) == 1
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 1


def test_concurrent_submission_sequences_are_monotonic_without_lost_updates(store):
    _, factory, origin = store
    barrier = Barrier(2)
    def accept(index):
        with factory() as db:
            barrier.wait(timeout=5)
            try:
                row, replayed = submit_source_inventory(db, "source", "original", f"key-{index}", "user",
                    now=origin.timestamp())
                db.commit()
                return row.sequence
            except MonitoringError:
                db.rollback()
        with factory() as db:
            row, _ = submit_source_inventory(db, "source", "original", f"key-{index}", "user",
                now=origin.timestamp())
            db.commit()
            return row.sequence
    with ThreadPoolExecutor(max_workers=2) as threads:
        sequences = list(threads.map(accept, range(2)))
    assert sorted(sequences) == [1, 2]
    with factory() as db:
        assert db.get(EvidenceSource, "source").latest_sequence == 2


def test_replaced_immutable_submission_payload_blocks_without_claiming_a_review(store):
    submit(store)
    _, factory, origin = store
    with factory() as db:
        original = db.get(Inventory, "original")
        changed = deepcopy(original.payload)
        changed["unexpected_change"] = True
        original.payload = changed
        db.commit()
    assert queue_due_monitors(factory, now=origin.timestamp()) == []
    with factory() as db:
        assert "fingerprint" in db.get(EvidenceMonitor, "monitor").last_error
        assert db.scalar(select(func.count()).select_from(EvidenceMonitorRun)) == 0


def test_new_migration_matches_metadata_and_preserves_all_existing_data(store):
    engine, factory, _ = store
    with engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection, opts={"compare_type": True}), Base.metadata) == []
    with factory() as db:
        assert db.get(Analysis, "analysis").result["strategy"]["timed_model"]["strategy_certificate"]["status"] == "available"
        assert db.get(Inventory, "original") is not None
        assert db.get(RecoveryContract, "contract").version == 1
    foreign_keys = inspect(engine).get_foreign_keys("evidence_monitor_runs")
    assert {tuple(item["constrained_columns"]) for item in foreign_keys} == {
        ("monitor_id",), ("job_id",), ("submission_id",), ("review_id",)}


def test_submission_reference_prevents_deleting_evidence_inventory(store):
    submit(store)
    _, factory, _ = store
    with factory() as db:
        db.delete(db.get(Inventory, "original"))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        assert db.get(Inventory, "original") is not None
