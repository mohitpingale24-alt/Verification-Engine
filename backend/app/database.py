from __future__ import annotations

import time
import uuid
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import JSON, CheckConstraint, Float, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint, create_engine, event, case, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, column_property


def uid() -> str:
    return str(uuid.uuid4())


def iso(value: float | None) -> str | None:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value else None


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    __table_args__ = (CheckConstraint("role IN ('collaborator', 'reviewer')", name="ck_user_role"),)
    role: Mapped[str] = mapped_column(String(20), default="collaborator", server_default="collaborator")
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class LoginSession(Base):
    __tablename__ = "login_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[float] = mapped_column(Float, index=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class Workspace(Base):
    __tablename__ = "workspace"
    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    admin_id: Mapped[str] = mapped_column(ForeignKey("users.id"))


class Inventory(Base):
    __tablename__ = "inventories"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(160))
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    regions: Mapped[list] = mapped_column(JSON)
    source: Mapped[str] = mapped_column(String(32))
    collector_kind: Mapped[str | None] = mapped_column(String(32), nullable=True)
    payload: Mapped[dict] = mapped_column(JSON, deferred=True)
    resource_count: Mapped[int] = mapped_column(Integer, default=0)
    gap_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class RecoveryContract(Base):
    __tablename__ = "recovery_contracts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(160), index=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("inventories.id"), index=True)
    body: Mapped[dict] = mapped_column(JSON)
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    __mapper_args__ = {"version_id_col": version, "version_id_generator": False}


class Analysis(Base):
    __tablename__ = "analyses"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    contract_id: Mapped[str] = mapped_column(ForeignKey("recovery_contracts.id"), index=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("inventories.id"), index=True)
    contract_version: Mapped[int] = mapped_column(Integer)
    contract_snapshot: Mapped[dict] = mapped_column(JSON, deferred=True)
    bounds: Mapped[dict] = mapped_column(JSON, deferred=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    result: Mapped[dict] = mapped_column(JSON, deferred=True)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    coverage: Mapped[list] = mapped_column(JSON, default=list, deferred=True)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class LabRun(Base):
    __tablename__ = "lab_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    status: Mapped[str] = mapped_column(String(40))
    result: Mapped[dict] = mapped_column(JSON, deferred=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class EvidenceReview(Base):
    __tablename__ = "evidence_reviews"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    comparison_snapshot_id: Mapped[str] = mapped_column(ForeignKey("inventories.id"), index=True)
    contract_version: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(40), index=True)
    report: Mapped[dict] = mapped_column(JSON, deferred=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str] = mapped_column(String(500), default="Waiting for worker")
    params: Mapped[dict] = mapped_column(JSON, deferred=True)
    # Task 5B: stable dedupe key for a reassessment triple
    # ("reassessment:<analysis_id>:<advisory_id>:<version>"), set only
    # on reassessment jobs. The partial unique index below (migration
    # 0016) arbitrates concurrent inserts across processes; NULL for
    # every other job kind and for pre-migration rows (no backfill —
    # those rows are still covered by the SELECT-based pre-check).
    dedupe_key: Mapped[str | None] = mapped_column(String(500), nullable=True)
    evidence_analysis_id = column_property(case(
        (kind == "evidence_review", params["analysis_id"].as_string()), else_=None))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    started_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    result_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(default=False)
    worker_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    lease_until: Mapped[float | None] = mapped_column(Float, nullable=True)


class Audit(Base):
    __tablename__ = "audit_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    actor_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    action: Mapped[str] = mapped_column(String(80), index=True)
    target_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class EvidenceSource(Base):
    __tablename__ = "evidence_sources"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(160))
    account_id: Mapped[str] = mapped_column(String(32), index=True)
    regions: Mapped[list] = mapped_column(JSON)
    latest_sequence: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    __table_args__ = (CheckConstraint("latest_sequence >= 0", name="ck_evidence_source_sequence"),)


class EvidenceSubmission(Base):
    __tablename__ = "evidence_submissions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source_id: Mapped[str] = mapped_column(ForeignKey("evidence_sources.id"), index=True)
    sequence: Mapped[int] = mapped_column(Integer)
    inventory_id: Mapped[str] = mapped_column(ForeignKey("inventories.id"), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    payload_sha256: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        UniqueConstraint("source_id", "sequence", name="uq_evidence_submission_sequence"),
        UniqueConstraint("source_id", "idempotency_key", name="uq_evidence_submission_key"),
        CheckConstraint("sequence > 0", name="ck_evidence_submission_sequence"),
    )


class EvidenceMonitor(Base):
    __tablename__ = "evidence_monitors"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("evidence_sources.id"), index=True)
    interval_seconds: Mapped[int] = mapped_column(Integer)
    max_snapshot_age_seconds: Mapped[int] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(default=False)
    revision: Mapped[int] = mapped_column(Integer, default=1)
    next_due_at: Mapped[float] = mapped_column(Float, index=True)
    active_job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id"), nullable=True, index=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    __table_args__ = (
        CheckConstraint("interval_seconds >= 10 AND interval_seconds <= 31536000", name="ck_evidence_monitor_interval"),
        CheckConstraint("max_snapshot_age_seconds >= 1 AND max_snapshot_age_seconds <= 31536000", name="ck_evidence_monitor_age"),
        CheckConstraint("revision > 0", name="ck_evidence_monitor_revision"),
    )


class EvidenceMonitorRun(Base):
    __tablename__ = "evidence_monitor_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    monitor_id: Mapped[str] = mapped_column(ForeignKey("evidence_monitors.id"), index=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("jobs.id"), unique=True)
    submission_id: Mapped[str] = mapped_column(ForeignKey("evidence_submissions.id"), index=True)
    review_id: Mapped[str | None] = mapped_column(ForeignKey("evidence_reviews.id"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    monitor_revision: Mapped[int] = mapped_column(Integer)
    policy: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)


class P8RequalificationRun(Base):
    # P8 (design §7.1): one row per requalified result. History is
    # append-only -- a row is never edited after it is written, and
    # the current state of a result is the latest row's state_after.
    # trigger is the first (sorted) trigger that hit this result;
    # the full trigger list rides in re_run_output.
    __tablename__ = "p8_requalification_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    trigger: Mapped[str] = mapped_column(String(20), index=True)
    result_id: Mapped[str] = mapped_column(String(200), index=True)
    result_kind: Mapped[str] = mapped_column(String(40), index=True)
    state_before: Mapped[str] = mapped_column(String(20))
    state_after: Mapped[str] = mapped_column(String(20))
    re_run_inputs_sha256: Mapped[str] = mapped_column(String(64))
    re_run_output: Mapped[dict] = mapped_column(JSON)
    verdict_changed: Mapped[bool] = mapped_column(default=False)
    actor: Mapped[str] = mapped_column(ForeignKey("users.id"))
    job_id: Mapped[str] = mapped_column(ForeignKey("jobs.id"), index=True)
    duration_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    __table_args__ = (
        CheckConstraint("trigger IN ('M1','M2','M3','M4','M5','M6','M7','M8','M9','M10')",
                        name="ck_p8_run_trigger"),
        CheckConstraint("state_before IN ('current','stale','requalified','withdrawn','unknown')",
                        name="ck_p8_run_state_before"),
        CheckConstraint("state_after IN ('current','stale','requalified','withdrawn','unknown')",
                        name="ck_p8_run_state_after"),
    )


class P9LabRun(Base):
    __tablename__ = "p9_lab_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    scenario: Mapped[str] = mapped_column(String(40))
    chain_id: Mapped[str] = mapped_column(String(40))
    chain_sha256: Mapped[str] = mapped_column(String(64))
    inputs_sha256: Mapped[str] = mapped_column(String(64))
    steps: Mapped[list] = mapped_column(JSON)
    verdict: Mapped[str] = mapped_column(String(24))
    measured_recovery_seconds: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    rows_lost: Mapped[int | None] = mapped_column(Integer, nullable=True)
    manifest: Mapped[dict] = mapped_column(JSON)
    state_before: Mapped[str | None] = mapped_column(String(24))
    state_after: Mapped[str | None] = mapped_column(String(24))
    verdict_changed: Mapped[bool] = mapped_column(default=False)
    actor: Mapped[str] = mapped_column(ForeignKey("users.id"))
    job_id: Mapped[str | None] = mapped_column(ForeignKey("jobs.id"), unique=True)
    export_id: Mapped[str | None] = mapped_column(String(36), unique=True)
    export_content: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    duration_seconds: Mapped[float] = mapped_column(Float)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    finished_at: Mapped[float | None] = mapped_column(Float)


class DataSource(Base):
    __tablename__ = "data_sources"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(160), index=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    config: Mapped[dict] = mapped_column(JSON, default=dict)
    config_sealed: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Migration 0014: True while this source's postgres destination is
    # not authorized by the allowlist (revoked after creation, or never
    # allowlisted). Surfaced in data_source_view so a revoked
    # destination is visible without attempting a connection.
    destination_revoked: Mapped[bool] = mapped_column(default=False)
    status: Mapped[str] = mapped_column(String(20), default="never_synced", index=True)
    enabled: Mapped[bool] = mapped_column(default=True)
    schedule_seconds: Mapped[int] = mapped_column(Integer, default=0)
    next_due_at: Mapped[float | None] = mapped_column(Float, nullable=True, index=True)
    last_success_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    coverage: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    __table_args__ = (CheckConstraint(
        "schedule_seconds = 0 OR schedule_seconds >= 60", name="ck_data_source_schedule"),)


class CollectionRoot(Base):
    __tablename__ = "collection_roots"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    path: Mapped[str] = mapped_column(String(4096))
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class PgDestination(Base):
    """One owner-approved PostgreSQL destination (migration 0014).

    POLICY CHANGE (2026-12-01, user decision Option 2): the r4
    public-only policy is REPLACED by this allowlist for postgres
    destinations. A DSN is authorized only when every effective
    (host, port) matches an active row exactly — no wildcards, no
    unrestricted private-network access. ``host``/``port``/``kind``
    are authorization data, stored in plaintext by design; no DSN or
    password is ever stored here. ``resolved_addresses`` is the
    address set the host resolved to at approval time; connect-time
    re-resolution must stay within that set (DNS-rebinding
    protection). A row is active while ``revoked_at`` is NULL;
    revocation is a status change, never a delete, so the audit trail
    and any denial attribution survive.
    """
    __tablename__ = "pg_destinations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(20))
    resolved_addresses: Mapped[list] = mapped_column(JSON, default=list)
    label: Mapped[str | None] = mapped_column(String(160), nullable=True)
    approved_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    approved_at: Mapped[float] = mapped_column(Float, default=time.time)
    revoked_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        CheckConstraint("kind IN ('localhost', 'private', 'public')",
                        name="ck_pg_destination_kind"),
        CheckConstraint("port >= 1 AND port <= 65535",
                        name="ck_pg_destination_port"),
    )


class PgDestinationAudit(Base):
    """One audit row per allowlist approval, revocation, use and denial.

    ``detail`` holds counts and kinds only — never a DSN, host
    password, or any credential material. ``destination_id`` is NULL
    for a denial that matched no entry at all (revoked or active).
    """
    __tablename__ = "pg_destination_audit"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    destination_id: Mapped[str | None] = mapped_column(
        ForeignKey("pg_destinations.id"), nullable=True, index=True)
    actor: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(20))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        CheckConstraint("action IN ('approve', 'revoke', 'use', 'deny')",
                        name="ck_pg_destination_audit_action"),
    )


class CollectionRun(Base):
    __tablename__ = "collection_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source_id: Mapped[str] = mapped_column(ForeignKey("data_sources.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), index=True)
    started_at: Mapped[float] = mapped_column(Float, default=time.time)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    discovered: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    changed_count: Mapped[int] = mapped_column(Integer, default=0)
    removed_count: Mapped[int] = mapped_column(Integer, default=0)
    inventory_id: Mapped[str | None] = mapped_column(ForeignKey("inventories.id"), nullable=True, index=True)
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class CollectedResource(Base):
    __tablename__ = "collected_resources"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("data_sources.id"), index=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    external_id: Mapped[str] = mapped_column(String(2048))
    name: Mapped[str] = mapped_column(String(500), index=True)
    content_sha256: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[float] = mapped_column(Float, default=time.time)
    last_seen_at: Mapped[float] = mapped_column(Float, default=time.time)
    last_change: Mapped[str] = mapped_column(String(20), default="new", index=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (UniqueConstraint("source_id", "kind", "external_id",
                                       name="uq_collected_resource_identity"),)


class ResourceObservation(Base):
    __tablename__ = "resource_observations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    resource_id: Mapped[str] = mapped_column(ForeignKey("collected_resources.id"), index=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("collection_runs.id"), index=True)
    change_kind: Mapped[str] = mapped_column(String(20), index=True)
    content_sha256: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    observed_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time)


class TelemetryEvent(Base):
    __tablename__ = "telemetry_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source_id: Mapped[str | None] = mapped_column(ForeignKey("data_sources.id"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    resource_id: Mapped[str | None] = mapped_column(String(2048), nullable=True, index=True)
    message: Mapped[str] = mapped_column(String(500))
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


@event.listens_for(TelemetryEvent, "before_insert")
@event.listens_for(TelemetryEvent, "before_update")
def sanitize_telemetry(mapper, connection, target):
    """Redact credential material at write time, never only at read time."""
    from .data_collection.redact import redact_obj, redact_text
    if target.message:
        target.message = redact_text(target.message)
    if target.details:
        target.details = redact_obj(target.details)


class SbomScan(Base):
    __tablename__ = "sbom_scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source_id: Mapped[str | None] = mapped_column(ForeignKey("data_sources.id"), nullable=True, index=True)
    target: Mapped[str] = mapped_column(String(2048))
    # R1 (Step 1): a secret-bearing target used to be stored verbatim in
    # `target` (only the view redacted it). Following the data-source
    # precedent (service.create_data_source / F5): when the target carries
    # a detectable secret, `target` holds only the redacted display copy
    # and the real path is sealed here (unsealed by scan_target() at run
    # time). Secret-free targets are stored raw exactly as before.
    target_sealed: Mapped[str | None] = mapped_column(Text, nullable=True)
    tool: Mapped[str] = mapped_column(String(40))
    tool_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    status: Mapped[str] = mapped_column(String(20), index=True)
    component_count: Mapped[int] = mapped_column(Integer, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    advisory_fetched_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    advisory_stale: Mapped[bool] = mapped_column(default=True)
    # G2 correction notice (migration 0010). Set when a scan whose verdict
    # was produced by the defective OSV correlator is requalified: the
    # original finding_count / findings rows are preserved as history and
    # this text says why the verdict can no longer be trusted.
    correction_notice: Mapped[str | None] = mapped_column(Text, nullable=True)
    sbom_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sbom: Mapped[dict | None] = mapped_column(JSON, nullable=True, deferred=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class SbomComponent(Base):
    __tablename__ = "sbom_components"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("sbom_scans.id"), index=True)
    name: Mapped[str] = mapped_column(String(500))
    version: Mapped[str] = mapped_column(String(128))
    ecosystem: Mapped[str] = mapped_column(String(40))
    purl: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class VulnerabilityFinding(Base):
    __tablename__ = "vulnerability_findings"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("sbom_scans.id"), index=True)
    advisory_id: Mapped[str] = mapped_column(String(128), index=True)
    component_name: Mapped[str] = mapped_column(String(500), index=True)
    component_version: Mapped[str] = mapped_column(String(128))
    severity: Mapped[str] = mapped_column(String(20))
    fixed_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    summary: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class VulnerabilityFindingReview(Base):
    """One persisted review per vulnerability finding (Step 3).

    The Vulnerabilities page "mark reviewed" action upserts this row
    (one review per finding; re-reviewing replaces the note and reviewer)
    and writes a ``vulnerability.reviewed`` audit event. A finding with
    no row is unreviewed — never assumed reviewed.
    """
    __tablename__ = "vulnerability_finding_reviews"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    finding_id: Mapped[str] = mapped_column(ForeignKey("vulnerability_findings.id"))
    reviewed_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        UniqueConstraint("finding_id", name="uq_vulnerability_finding_review"),
    )


class RecoverySelection(Base):
    """An operator-chosen recovery alternative (Step 3).

    Alternatives come from an analysis's recovery plans (source
    ``analysis``) or a lab run's software-selection pairs (source
    ``lab``). ``status`` is ``selected`` until an owner explicitly
    approves it via the separate approve endpoint — approval is never
    set by the solver or by selection itself.
    """
    __tablename__ = "recovery_selections"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source: Mapped[str] = mapped_column(String(20))
    analysis_id: Mapped[str | None] = mapped_column(ForeignKey("analyses.id"), nullable=True)
    lab_run_id: Mapped[str | None] = mapped_column(ForeignKey("lab_runs.id"), nullable=True)
    contract_id: Mapped[str | None] = mapped_column(ForeignKey("recovery_contracts.id"), nullable=True)
    alternative_id: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(20), default="selected", index=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    approved_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    __table_args__ = (
        CheckConstraint("source IN ('analysis', 'lab')",
                        name="ck_recovery_selection_source"),
        CheckConstraint("status IN ('selected', 'approved')",
                        name="ck_recovery_selection_status"),
        CheckConstraint("(analysis_id IS NOT NULL) != (lab_run_id IS NOT NULL)",
                        name="ck_recovery_selection_single_source"),
    )


class AdvisoryCache(Base):
    __tablename__ = "advisory_cache"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    advisory_id: Mapped[str] = mapped_column(String(128), index=True)
    ecosystem: Mapped[str] = mapped_column(String(40))
    package: Mapped[str] = mapped_column(String(500))
    version: Mapped[str] = mapped_column(String(128))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    fetched_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (UniqueConstraint("advisory_id", "ecosystem", "package", "version",
                                       name="uq_advisory_cache_entry"),)


class LiveEnvironment(Base):
    __tablename__ = "live_environments"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    status: Mapped[str] = mapped_column(String(20), default="stopped", index=True)
    started_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    stopped_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    transaction_count: Mapped[int] = mapped_column(Integer, default=0)
    order_count: Mapped[int] = mapped_column(Integer, default=0)
    payment_count: Mapped[int] = mapped_column(Integer, default=0)
    auth_event_count: Mapped[int] = mapped_column(Integer, default=0)
    last_tick_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    health: Mapped[dict] = mapped_column(JSON, default=dict)
    db_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    log_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)


class DomainRelationship(Base):
    """One persistent typed edge between two domains (Step 2a / P1,
    migration 0012). See RELATIONSHIP_MODEL_DESIGN.md. Rows are never
    deleted: supersession / invalidation are status changes."""
    __tablename__ = "domain_relationships"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    workspace_id: Mapped[str] = mapped_column(String(20), default="primary")
    source_type: Mapped[str] = mapped_column(String(32))
    source_id: Mapped[str] = mapped_column(String(2048))
    source_version: Mapped[int] = mapped_column(Integer, default=0)
    rel_type: Mapped[str] = mapped_column(String(32))
    target_type: Mapped[str] = mapped_column(String(32))
    target_id: Mapped[str] = mapped_column(String(2048))
    status: Mapped[str] = mapped_column(String(16), default="active")
    producer: Mapped[str] = mapped_column(String(32))
    producer_ref: Mapped[str] = mapped_column(String(36))
    evidence_id: Mapped[str] = mapped_column(String(36))
    evidence_kind: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[float] = mapped_column(Float, default=time.time)
    updated_at: Mapped[float] = mapped_column(Float, default=time.time)
    last_verified_at: Mapped[float] = mapped_column(Float, default=time.time)
    verified_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    stale_after_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    invalidated_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    invalidated_by: Mapped[str | None] = mapped_column(String(36), nullable=True)
    invalidation_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    __table_args__ = (
        UniqueConstraint("workspace_id", "source_type", "source_id", "source_version",
                         "rel_type", "target_type", "target_id",
                         name="uq_domain_relationship"),
        CheckConstraint("status IN ('active', 'superseded', 'invalidated')",
                        name="ck_domain_relationship_status"),
        CheckConstraint(
            "source_type IN ('RESOURCE', 'PRINCIPAL', 'COMPONENT', 'ADVISORY', 'CONTRACT', "
            "'ANALYSIS', 'INVENTORY', 'SBOM_SCAN', 'DATA_SOURCE', 'COLLECTION_RUN', "
            "'EVIDENCE_REVIEW', 'EVIDENCE_MONITOR', 'EVIDENCE_SOURCE', 'SERVICE_IDENTITY')",
            name="ck_domain_relationship_source_type"),
        CheckConstraint(
            "target_type IN ('RESOURCE', 'PRINCIPAL', 'COMPONENT', 'ADVISORY', 'CONTRACT', "
            "'ANALYSIS', 'INVENTORY', 'SBOM_SCAN', 'DATA_SOURCE', 'COLLECTION_RUN', "
            "'EVIDENCE_REVIEW', 'EVIDENCE_MONITOR', 'EVIDENCE_SOURCE', 'SERVICE_IDENTITY')",
            name="ck_domain_relationship_target_type"),
        CheckConstraint(
            "rel_type IN ('CONTAINS', 'DEPENDS_ON', 'ENCRYPTED_BY', 'STORED_IN', 'BACKS_UP', "
            "'PROTECTS', 'RECOVERS_VIA', 'ASSESSES', 'EVIDENCES', 'AFFECTS', 'HAS_SCAN', "
            "'SUPERSEDES', 'MONITORS', 'COLLECTED_FROM', 'DERIVED_FROM')",
            name="ck_domain_relationship_rel_type"),
        CheckConstraint(
            "producer IN ('discovery_promotion', 'cloud_import', 'collection_persistence', "
            "'contract_creation', 'analysis_completion', 'evidence_review_creation', "
            "'scan_completion', 'advisory_refresh', 'monitor_creation', 'requalification')",
            name="ck_domain_relationship_producer"),
        CheckConstraint(
            "evidence_kind IN ('collection_run', 'sbom_scan', 'inventory', 'contract', "
            "'analysis', 'evidence_review', 'advisory_cache', 'evidence_monitor')",
            name="ck_domain_relationship_evidence_kind"),
        CheckConstraint("NOT (source_type = target_type AND source_id = target_id)",
                        name="ck_domain_relationship_no_self_edge"),
    )


class Incident(Base):
    """A real incident record (Step 2a / P2). Near TelemetryEvent: an
    incident is a titled, triaged event with a lifecycle, where a
    telemetry event is a raw observation. Producers: scan failure
    (service._fail_scan), operator report (POST /api/incidents), and
    finding link (POST /api/vulnerabilities/{finding_id}/incidents).
    `event_id` is the optional link preserved by the 0008 schema-merge
    (migration 0015) from the Mac's 0008_incidents migration: nullable,
    never set by any producer and accepted by no endpoint — it is data,
    not a creation path. No demo rows are ever seeded."""
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    source_id: Mapped[str | None] = mapped_column(ForeignKey("data_sources.id"), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    title: Mapped[str] = mapped_column(String(500), index=True)
    message: Mapped[str] = mapped_column(Text, default="")
    resource_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    # Step 3: the vulnerability finding this incident investigates, when
    # the incident was created from a finding (Vulnerabilities page).
    finding_id: Mapped[str | None] = mapped_column(ForeignKey("vulnerability_findings.id", name="fk_incidents_finding_id"), nullable=True)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    resolved_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    # 0008 merge (0015): optional link to the telemetry event this
    # incident investigates. Nullable, never set by any producer.
    # The FK is explicitly named (like finding_id's): SQLite batch mode
    # requires a name when ADD COLUMN carries a foreign key.
    event_id: Mapped[str | None] = mapped_column(
        ForeignKey("telemetry_events.id", name="fk_incidents_event_id"),
        nullable=True)
    __table_args__ = (
        CheckConstraint("status IN ('open', 'investigating', 'contained', 'resolved')",
                        name="ck_incident_status"),
        CheckConstraint("severity IN ('low', 'medium', 'high', 'critical')",
                        name="ck_incident_severity"),
    )


class ContainmentPolicy(Base):
    """An operator-authored containment policy record (Step 2a / P2).

    Previously containment choices lived only inside analysis result JSON.
    A policy is a real row linked to its contract, created explicitly via
    POST /api/containment-policies; the engine never invents one."""
    __tablename__ = "containment_policies"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    contract_id: Mapped[str] = mapped_column(ForeignKey("recovery_contracts.id"), index=True)
    name: Mapped[str] = mapped_column(String(160))
    operations: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        CheckConstraint("status IN ('active', 'superseded')",
                        name="ck_containment_policy_status"),
    )


class HardeningRecommendation(Base):
    """One hardening control selected by a hardening job (Step 2a / P2).

    Previously selected controls lived only inside analysis result JSON.
    Rows are written by the worker when a hardening / recoverability /
    analysis job completes with a non-empty ``hardening.selected_controls``
    list; each row links the control to the analysis that produced it."""
    __tablename__ = "hardening_recommendations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), index=True)
    control_id: Mapped[str] = mapped_column(String(160))
    cost: Mapped[float | None] = mapped_column(Float, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="proposed", index=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        CheckConstraint("status IN ('proposed', 'accepted', 'rejected')",
                        name="ck_hardening_recommendation_status"),
        UniqueConstraint("analysis_id", "control_id",
                         name="uq_hardening_recommendation"),
    )


class ReleaseRebuild(Base):
    """One lab-release rebuild attempt (Step 2a / P3).

    The release -> rebuild -> rescan -> reassess chain. ``status`` is
    ``unsupported`` when the build cannot run where the worker runs
    (Docker absent in this VM) — a rebuild is never faked as succeeded.
    ``approved`` is set only by the separate owner-only approve endpoint,
    never by the build itself."""
    __tablename__ = "release_rebuilds"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    release_version: Mapped[str] = mapped_column(String(40), index=True)
    source_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    artifact_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    image_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    sbom_scan_id: Mapped[str | None] = mapped_column(ForeignKey("sbom_scans.id"), nullable=True)
    approved: Mapped[bool] = mapped_column(default=False)
    approved_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    finished_at: Mapped[float | None] = mapped_column(Float, nullable=True)
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'running', 'succeeded', 'failed', 'unsupported')",
                        name="ck_release_rebuild_status"),
    )


class Proposal(Base):
    """One synthesis proposal (P5 action space, Addendum 366).

    One row per synthesis result the worker produces (the ``closest``
    proposal of each run); alternatives stay in the Job result JSON,
    not as rows — they are ranked candidates, not proposals. A
    proposal is evidence: rows are kept until superseded or rejected,
    never pruned with jobs (D4). There is no apply endpoint: a
    ``verified`` proposal is a verified draft, not an installed
    policy. A proposal is never mutated in place; re-verification
    writes a new row that supersedes it (``supersedes_id`` /
    ``superseded_by_id``)."""
    __tablename__ = "proposals"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    job_id: Mapped[str] = mapped_column(ForeignKey("jobs.id"), index=True, unique=True)
    inventory_id: Mapped[str] = mapped_column(ForeignKey("inventories.id"), index=True)
    contract_ids: Mapped[list] = mapped_column(JSON, default=list)
    graph_fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    engine_commit: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mapping_fingerprint: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), default="draft", index=True)
    cut_ids: Mapped[list] = mapped_column(JSON, default=list)
    findings_closed: Mapped[list] = mapped_column(JSON, default=list)
    advisories_closed: Mapped[list] = mapped_column(JSON, default=list)
    cost_total: Mapped[float | None] = mapped_column(Float, nullable=True)
    cost_is_lower_bound: Mapped[bool] = mapped_column(default=False)
    verification: Mapped[str] = mapped_column(String(20))
    verdicts: Mapped[dict] = mapped_column(JSON, default=dict)
    stale_reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    rejection_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    supersedes_id: Mapped[str | None] = mapped_column(ForeignKey("proposals.id"), nullable=True, index=True)
    superseded_by_id: Mapped[str | None] = mapped_column(ForeignKey("proposals.id"), nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)
    __table_args__ = (
        CheckConstraint("status IN ('draft', 'verified', 'unknown', 'stale', 'superseded', 'rejected')",
                        name="ck_proposal_status"),
        CheckConstraint("verification IN ('verified', 'not re-verified', 'unknown')",
                        name="ck_proposal_verification"),
        Index("ix_proposals_inventory_status", "inventory_id", "status"),
        Index("ix_proposals_status_created", "status", "created_at"),
    )


# Stable keyset ordering must not require sorting an entire workspace.
from sqlalchemy import Index, text
for _model in (Inventory, RecoveryContract, Analysis, Job, Audit, EvidenceSource,
               EvidenceSubmission, EvidenceMonitor, EvidenceMonitorRun, EvidenceReview, User,
               DataSource, CollectionRoot, CollectionRun, CollectedResource, ResourceObservation, TelemetryEvent,
               SbomScan, SbomComponent, VulnerabilityFinding, AdvisoryCache, LiveEnvironment,
               DomainRelationship, Incident, ContainmentPolicy, HardeningRecommendation, ReleaseRebuild,
               VulnerabilityFindingReview, RecoverySelection, PgDestination, PgDestinationAudit, Proposal):
    Index('ix_' + _model.__tablename__ + '_created_id', _model.created_at, _model.id)


# Task 5B: database-level reassessment deduplication (migration 0016).
# Partial unique index on Job.dedupe_key, live statuses only — a
# succeeded job still blocks a re-queue of the same triple, while a
# failed/cancelled job stops blocking so a retry after a worker failure
# keeps working. The WHERE clause must match the migration exactly
# (autogenerate compares the model's index against the migrated schema).
Index("uq_jobs_reassessment_dedupe", Job.dedupe_key, unique=True,
      sqlite_where=text("status IN ('queued', 'running', 'succeeded')"),
      postgresql_where=text("status IN ('queued', 'running', 'succeeded')"))


# Indexes for the relationship table (design doc §3.4).
Index("ix_domain_relationships_source", DomainRelationship.workspace_id,
      DomainRelationship.source_type, DomainRelationship.source_id, DomainRelationship.status)
Index("ix_domain_relationships_target", DomainRelationship.workspace_id,
      DomainRelationship.target_type, DomainRelationship.target_id, DomainRelationship.status)
Index("ix_domain_relationships_type_target", DomainRelationship.workspace_id,
      DomainRelationship.rel_type, DomainRelationship.target_type,
      DomainRelationship.target_id, DomainRelationship.status)
Index("ix_domain_relationships_evidence", DomainRelationship.evidence_id,
      DomainRelationship.evidence_kind)
Index("ix_domain_relationships_freshness", DomainRelationship.workspace_id,
      DomainRelationship.rel_type, DomainRelationship.last_verified_at)


def make_database(url: str):
    kwargs = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    elif url.startswith("postgresql"):
        # Admission may wait after earlier API reads. Its count must see
        # commits made while waiting, even if the server default is stronger.
        kwargs["isolation_level"] = "READ COMMITTED"
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def pragmas(connection, _):
            filename = engine.url.database
            if filename and filename != ":memory:" and Path(filename).is_file():
                os.chmod(filename, 0o600)
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA foreign_keys=ON")
    return engine, sessionmaker(engine, expire_on_commit=False)


def audit(db, actor: str | None, action: str, target: str | None = None, details: dict | None = None):
    from .data_collection.redact import redact_obj
    db.add(Audit(actor_id=actor, action=action, target_id=target,
                 details=redact_obj(details) if details else {}))


def finish_collection_job(db, job, status):
    """Single terminal-state writer for collection and SBOM-scan jobs.

    Lease expiry and cancellation both land here, so a run/scan row can
    never be left non-terminal while its job is done. `status` is
    "failed" (error "Job interrupted") or "cancelled" (error
    "Job cancelled").
    """
    error = "Job interrupted" if status == "failed" else "Job cancelled"
    params = job.params or {}
    if job.kind == "collection" and params.get("source_id"):
        for run in db.scalars(select(CollectionRun).where(
                CollectionRun.source_id == params["source_id"],
                CollectionRun.status == "running")).all():
            run.status = status
            run.finished_at = time.time()
            run.error = error
    elif job.kind == "sbom_scan" and params.get("scan_id"):
        scan = db.get(SbomScan, params["scan_id"])
        if scan is not None and scan.status in ("queued", "running"):
            scan.status = status
            scan.finished_at = time.time()
            scan.error = error


def migrate_database(url: str):
    from alembic import command
    from alembic.config import Config
    root = Path(__file__).resolve().parents[2]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "backend/migrations"))
    config.attributes["database_url"] = url
    command.upgrade(config, "head")
