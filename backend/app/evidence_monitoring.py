"""Durable local reviews of explicitly submitted, immutable inventories.

A source identifies an administrator-declared account/region scope. It neither
collects cloud facts nor authenticates their origin. Each review freezes the
accepted source head and original assessment facts; scheduling never refreshes
the original model clock, synthesizes a policy or authorizes execution.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from math import isfinite
import time

from sqlalchemy import exists, func, or_, select, update

from .database import (Analysis, EvidenceMonitor, EvidenceMonitorRun, EvidenceReview,
                       EvidenceSource, EvidenceSubmission, Inventory, Job,
                       RecoveryContract, audit, uid)
from .evidence_reviews import qualify_evidence
from .gaps_notify import notify
from .job_admission import reserve_job_admission
from backend.validation.certificates import canonical_sha256


MIN_INTERVAL_SECONDS = 10
MAX_POLICY_SECONDS = 31536000
MONITOR_PARAMS_VERSION = 1
_TERMINAL = frozenset(("succeeded", "failed", "cancelled"))


class MonitoringError(ValueError):
    def __init__(self, message, status_code=409):
        super().__init__(message)
        self.status_code = status_code


def _now(value):
    value = time.time() if value is None else value
    if type(value) not in (int, float) or not isfinite(value) or value < 0:
        raise MonitoringError("The server scheduling clock is unavailable", 409)
    return value


def _regions(value):
    if type(value) is not list or not value or any(type(item) is not str or not item for item in value):
        raise MonitoringError("Evidence source regions must be explicit nonempty strings", 422)
    if len(set(value)) != len(value):
        raise MonitoringError("Evidence source regions must be unique", 422)
    return frozenset(value)


def validate_monitor_policy(interval_seconds, max_snapshot_age_seconds, enabled):
    if type(interval_seconds) is not int or not MIN_INTERVAL_SECONDS <= interval_seconds <= MAX_POLICY_SECONDS:
        raise MonitoringError("Review interval must be an integer from 10 to 31536000 seconds", 422)
    if type(max_snapshot_age_seconds) is not int or not 1 <= max_snapshot_age_seconds <= MAX_POLICY_SECONDS:
        raise MonitoringError("Maximum snapshot age must be an integer from 1 to 31536000 seconds", 422)
    if type(enabled) is not bool:
        raise MonitoringError("Monitoring enabled must be an explicit boolean", 422)


def validate_source_inventory(source, inventory):
    """Match full declared scope without modifying inventory ordering or dates."""
    if not inventory:
        raise MonitoringError("Inventory not found", 404)
    payload = inventory.payload
    if type(payload) is not dict or inventory.account_id != source.account_id \
            or payload.get("account_id") != source.account_id \
            or _regions(inventory.regions) != _regions(source.regions) \
            or _regions(payload.get("regions")) != _regions(source.regions):
        raise MonitoringError("Inventory account and regions must exactly match the evidence source scope")


def validate_monitor_binding(db, analysis_id, source_id):
    analysis, source = db.get(Analysis, analysis_id), db.get(EvidenceSource, source_id)
    if not analysis:
        raise MonitoringError("Analysis not found", 404)
    if not source:
        raise MonitoringError("Evidence source not found", 404)
    original = db.get(Inventory, analysis.snapshot_id)
    validate_source_inventory(source, original)
    envelope = analysis.result.get("strategy", {}).get("timed_model", {}).get("strategy_certificate", {})
    if envelope.get("status") != "available" or type(envelope.get("certificate")) is not dict:
        raise MonitoringError("Run an assessment with a complete strategy certificate before monitoring its evidence")
    if not db.get(RecoveryContract, analysis.contract_id):
        raise MonitoringError("The saved assessment contract is unavailable")
    return analysis, source


def submit_source_inventory(db, source_id, inventory_id, idempotency_key, created_by, *, now=None):
    """Accept one source-scoped sequence using a compare-and-swap write.

    The caller commits or rolls back the whole request. A concurrent CAS loser
    receives a retryable conflict; no accepted submission loses its sequence.
    Reusing a key for an identical immutable inventory returns the old row and
    never moves the source head backwards.
    """
    if type(idempotency_key) is not str or not idempotency_key.strip() or len(idempotency_key) > 128:
        raise MonitoringError("A nonempty idempotency key of at most 128 characters is required", 422)
    source = db.get(EvidenceSource, source_id)
    if not source:
        raise MonitoringError("Evidence source not found", 404)
    inventory = db.get(Inventory, inventory_id)
    validate_source_inventory(source, inventory)
    digest = canonical_sha256(inventory.payload)
    previous = db.scalar(select(EvidenceSubmission).where(
        EvidenceSubmission.source_id == source_id, EvidenceSubmission.idempotency_key == idempotency_key))
    if previous:
        if previous.inventory_id != inventory_id or previous.payload_sha256 != digest:
            raise MonitoringError("The idempotency key is already bound to different inventory facts")
        return previous, True
    accepted = _now(now)
    old_sequence = source.latest_sequence
    changed = db.execute(update(EvidenceSource).where(
        EvidenceSource.id == source_id, EvidenceSource.latest_sequence == old_sequence).values(
        latest_sequence=old_sequence + 1, updated_at=accepted))
    if changed.rowcount != 1:
        previous = db.scalar(select(EvidenceSubmission).where(
            EvidenceSubmission.source_id == source_id, EvidenceSubmission.idempotency_key == idempotency_key))
        if previous and previous.inventory_id == inventory_id and previous.payload_sha256 == digest:
            return previous, True
        raise MonitoringError("The evidence source changed concurrently; retry this submission with the same key")
    record = EvidenceSubmission(source_id=source_id, sequence=old_sequence + 1, inventory_id=inventory_id,
                                idempotency_key=idempotency_key, payload_sha256=digest,
                                created_by=created_by, created_at=accepted)
    db.add(record)
    db.flush()
    audit(db, created_by, "evidence.source.submitted", record.id,
          {"source_id": source_id, "inventory_id": inventory_id, "sequence": record.sequence})
    return record, False


def prepare_monitor_job(db, monitor, submission):
    """Copy all review facts before a job is queued; no later lookup substitutes them."""
    validate_monitor_policy(monitor.interval_seconds, monitor.max_snapshot_age_seconds, monitor.enabled)
    analysis, source = validate_monitor_binding(db, monitor.analysis_id, monitor.source_id)
    if not submission or submission.source_id != source.id:
        raise MonitoringError("The selected source submission is unavailable")
    comparison = db.get(Inventory, submission.inventory_id)
    validate_source_inventory(source, comparison)
    if canonical_sha256(comparison.payload) != submission.payload_sha256:
        raise MonitoringError("Submitted immutable inventory facts no longer match their accepted fingerprint")
    original = db.get(Inventory, analysis.snapshot_id)
    contract = db.get(RecoveryContract, analysis.contract_id)
    envelope = analysis.result["strategy"]["timed_model"]["strategy_certificate"]
    policy = {"revision": monitor.revision, "interval_seconds": monitor.interval_seconds,
              "max_snapshot_age_seconds": monitor.max_snapshot_age_seconds, "enabled": monitor.enabled,
              "analysis_id": analysis.id, "source_id": source.id, "source_submission_id": submission.id,
              "source_sequence": submission.sequence, "source_payload_sha256": submission.payload_sha256}
    anchors = {"analysis_id": analysis.id, "baseline_snapshot_id": original.id,
               "comparison_snapshot_id": comparison.id, "comparison_inventory_name": comparison.name,
               "contract_id": contract.id, "frozen_contract_version": analysis.contract_version,
               "current_contract_version": contract.version, "monitor_id": monitor.id,
               "monitor_revision": monitor.revision, "source_id": source.id,
               "source_submission_id": submission.id, "source_sequence": submission.sequence,
               "source_payload_sha256": submission.payload_sha256}
    params = deepcopy({"schema_version": MONITOR_PARAMS_VERSION, "monitor_id": monitor.id,
        "monitor_revision": monitor.revision, "source_id": source.id, "submission_id": submission.id,
        "source_sequence": submission.sequence, "analysis_id": analysis.id,
        "snapshot_id": comparison.id, "comparison_snapshot_id": comparison.id,
        "contract_id": contract.id, "contract_version": contract.version,
        "saved_contract_version": analysis.contract_version, "created_by": monitor.created_by,
        "monitor_policy": policy, "anchors": anchors,
        "facts": {"certificate": envelope["certificate"], "original_snapshot": original.payload,
                  "frozen_contract": analysis.contract_snapshot, "bounds": analysis.bounds,
                  "comparison_snapshot": comparison.payload, "current_contract": contract.body}})
    params["inputs_sha256"] = canonical_sha256(params)
    return params


def execute_monitor_review(params, *, checked_at):
    """Replay only frozen inputs, using the worker's execution-time UTC clock."""
    if type(params) is not dict or params.get("schema_version") != MONITOR_PARAMS_VERSION:
        raise MonitoringError("The saved monitor job schema is unsupported")
    try:
        unsigned = {key: value for key, value in params.items() if key != "inputs_sha256"}
        if canonical_sha256(unsigned) != params["inputs_sha256"]:
            raise MonitoringError("The saved monitor job inputs failed their content binding")
        policy, facts, anchors = params["monitor_policy"], params["facts"], params["anchors"]
        validate_monitor_policy(policy["interval_seconds"], policy["max_snapshot_age_seconds"], policy["enabled"])
        if set(facts) != {"certificate", "original_snapshot", "frozen_contract", "bounds", "comparison_snapshot", "current_contract"}:
            raise MonitoringError("The saved monitor job facts are incomplete")
        for field, anchor in (("analysis_id", "analysis_id"), ("monitor_id", "monitor_id"),
                              ("monitor_revision", "monitor_revision"), ("source_id", "source_id"),
                              ("submission_id", "source_submission_id"), ("source_sequence", "source_sequence"),
                              ("comparison_snapshot_id", "comparison_snapshot_id"),
                              ("contract_version", "current_contract_version"),
                              ("saved_contract_version", "frozen_contract_version")):
            if params[field] != anchors[anchor]:
                raise MonitoringError("The saved monitor job references are inconsistent")
        if policy["revision"] != params["monitor_revision"] or policy["analysis_id"] != params["analysis_id"] \
                or policy["source_id"] != params["source_id"] \
                or policy["source_submission_id"] != params["submission_id"] \
                or policy["source_sequence"] != params["source_sequence"] \
                or policy["source_payload_sha256"] != anchors["source_payload_sha256"] \
                or canonical_sha256(facts["comparison_snapshot"]) != anchors["source_payload_sha256"]:
            raise MonitoringError("The saved monitor source or policy binding is inconsistent")
        if not isinstance(checked_at, datetime) or checked_at.tzinfo is None or checked_at.utcoffset() is None:
            raise MonitoringError("The monitor execution clock must be timezone-aware")
    except (KeyError, TypeError, ValueError, OverflowError) as exc:
        if isinstance(exc, MonitoringError):
            raise
        raise MonitoringError("The saved monitor job inputs are malformed") from None
    instant = checked_at.astimezone(timezone.utc)
    report = qualify_evidence(**deepcopy(facts), saved_contract_version=params["saved_contract_version"],
        current_contract_version=params["contract_version"], checked_at=instant,
        max_snapshot_age_seconds=policy["max_snapshot_age_seconds"], timeout_seconds=2.0, max_states=20000)
    report["anchors"] = deepcopy(anchors)
    report["comparison_contract_snapshot"] = deepcopy(facts["current_contract"])
    report["monitor_policy"] = deepcopy(policy)
    report["monitor_inputs_sha256"] = params["inputs_sha256"]
    return EvidenceReview(analysis_id=params["analysis_id"], comparison_snapshot_id=params["comparison_snapshot_id"],
        contract_version=params["contract_version"], created_at=instant.timestamp(), status=report["status"],
        report=report, created_by=params["created_by"])


def complete_monitor_run(db, job, *, review_id=None, status=None, finished_at=None):
    """Update a run inside the same owned job-completion transaction."""
    if job.kind != "evidence_review":
        return
    run = db.scalar(select(EvidenceMonitorRun).where(EvidenceMonitorRun.job_id == job.id))
    if not run:
        return
    terminal = status or job.status
    if terminal not in _TERMINAL:
        return
    run.status, run.finished_at = terminal, _now(finished_at if finished_at is not None else job.finished_at)
    if review_id is not None:
        run.review_id = review_id
    db.execute(update(EvidenceMonitor).where(
        EvidenceMonitor.id == run.monitor_id, EvidenceMonitor.active_job_id == job.id).values(active_job_id=None))


def queue_due_monitors(session_factory, *, now=None, limit=100):
    """Queue at most one frozen local review per due monitor across schedulers.

    A missed period is coalesced to one job, with the next due time measured
    from this scheduling pass. Pausing does not cancel already queued work.
    Empty sources wait without fabricating a review or selecting another source.
    """
    instant = _now(now)
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise MonitoringError("The scheduling batch size must be from 1 to 1000", 422)
    with session_factory() as db:
        ids = list(db.scalars(select(EvidenceMonitor.id).where(
            EvidenceMonitor.enabled.is_(True), EvidenceMonitor.next_due_at <= instant,
            or_(EvidenceMonitor.active_job_id.is_(None), ~exists(select(Job.id).where(
                Job.id == EvidenceMonitor.active_job_id, Job.status.in_(("queued", "running")))))).order_by(
            EvidenceMonitor.next_due_at, EvidenceMonitor.id).limit(limit)))
    queued = []
    for monitor_id in ids:
        with session_factory() as db:
            reserve_job_admission(db)
            monitor = db.get(EvidenceMonitor, monitor_id)
            if not monitor or not monitor.enabled or monitor.next_due_at > instant:
                continue
            previous_active = monitor.active_job_id
            if previous_active:
                active = db.get(Job, previous_active)
                if active and active.status in ("queued", "running"):
                    continue
                if active:
                    complete_monitor_run(db, active)
                # The CAS below still binds the originally observed active id;
                # avoid the helper's eager pointer update changing its predicate.
                db.flush()
                db.refresh(monitor)
                previous_active = monitor.active_job_id
            due, revision = monitor.next_due_at, monitor.revision
            # Acquire the monitor revision before reading its source head. A
            # second scheduler cannot create a duplicate job from this due slot.
            owned = db.execute(update(EvidenceMonitor).where(
                EvidenceMonitor.id == monitor_id, EvidenceMonitor.enabled.is_(True),
                EvidenceMonitor.revision == revision, EvidenceMonitor.next_due_at == due,
                EvidenceMonitor.active_job_id == previous_active).values(
                next_due_at=instant + monitor.interval_seconds, updated_at=instant))
            if owned.rowcount != 1:
                db.rollback()
                continue
            active_count = db.scalar(select(func.count()).select_from(Job).where(Job.status.in_(("queued", "running"))))
            if active_count >= 50:
                monitor.last_error = "The local job queue is full; this monitor will retry after its configured interval"
                db.commit()
                continue
            try:
                source = db.get(EvidenceSource, monitor.source_id)
                submission = db.scalar(select(EvidenceSubmission).where(
                    EvidenceSubmission.source_id == monitor.source_id,
                    EvidenceSubmission.sequence == source.latest_sequence)) if source else None
                if not submission:
                    monitor.last_error = "Waiting for an explicitly submitted inventory in this evidence source"
                    db.commit()
                    continue
                params = prepare_monitor_job(db, monitor, submission)
            except MonitoringError as exc:
                monitor.last_error = str(exc)[:500]
                audit(db, monitor.created_by, "evidence.monitor.blocked", monitor.id,
                      {"revision": revision, "reason": monitor.last_error})
                # Final-gaps (worker C): a blocked monitor is the
                # evidence-monitoring staleness signal — the evidence
                # is stale or missing, so the collector cannot be
                # relied on. Notify alongside the audit row, once per
                # monitor per day.
                notify(db, kind="collector_stale",
                       title="Evidence monitor blocked — evidence is stale",
                       body=(f"Monitoring for assessment {monitor.analysis_id} "
                             f"is blocked: {monitor.last_error}"),
                       link=f"#/assessments/{monitor.analysis_id}",
                       record_id=monitor.id,
                       dedupe_key=(f"collector_stale:{monitor.id}:"
                                   f"{datetime.now(timezone.utc).date().isoformat()}"),
                       user_id=monitor.created_by)
                db.commit()
                continue
            job_id = uid()
            db.add(Job(id=job_id, kind="evidence_review", params=params, created_by=monitor.created_by,
                       created_at=instant, status="queued", message="Waiting for local evidence review"))
            db.flush()
            monitor.active_job_id, monitor.last_error = job_id, None
            db.add(EvidenceMonitorRun(monitor_id=monitor.id, job_id=job_id, submission_id=submission.id,
                status="queued", monitor_revision=revision, policy=deepcopy(params["monitor_policy"]),
                created_at=instant))
            audit(db, monitor.created_by, "evidence.monitor.queued", monitor.id,
                  {"job_id": job_id, "source_submission_id": submission.id,
                   "source_sequence": submission.sequence, "revision": revision})
            db.commit()
            queued.append(job_id)
    return queued
