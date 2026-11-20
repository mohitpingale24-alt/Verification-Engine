from __future__ import annotations

import time
import uuid
import os
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import JSON, CheckConstraint, Float, ForeignKey, Integer, String, Text, UniqueConstraint, create_engine, event, case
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
    payload: Mapped[dict] = mapped_column(JSON, deferred=True)
    resource_count: Mapped[int] = mapped_column(Integer, default=0)
    gap_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[float] = mapped_column(Float, default=time.time, index=True)


class RecoveryContract(Base):
    __tablename__ = "recovery_contracts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(160))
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


# Stable keyset ordering must not require sorting an entire workspace.
from sqlalchemy import Index
for _model in (Inventory, RecoveryContract, Analysis, Job, Audit, EvidenceSource,
               EvidenceSubmission, EvidenceMonitor, EvidenceMonitorRun, EvidenceReview, User):
    Index('ix_' + _model.__tablename__ + '_created_id', _model.created_at, _model.id)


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
    db.add(Audit(actor_id=actor, action=action, target_id=target, details=details or {}))


def migrate_database(url: str):
    from alembic import command
    from alembic.config import Config
    root = Path(__file__).resolve().parents[2]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "backend/migrations"))
    config.attributes["database_url"] = url
    command.upgrade(config, "head")
