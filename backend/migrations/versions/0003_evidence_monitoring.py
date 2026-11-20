"""Persist explicit evidence sources and durable local review schedules."""
from alembic import op
import sqlalchemy as sa

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "evidence_sources",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("account_id", sa.String(32), nullable=False),
        sa.Column("regions", sa.JSON(), nullable=False),
        sa.Column("latest_sequence", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.CheckConstraint("latest_sequence >= 0", name="ck_evidence_source_sequence"),
    )
    op.create_table(
        "evidence_submissions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("source_id", sa.String(36), sa.ForeignKey("evidence_sources.id"), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("inventory_id", sa.String(36), sa.ForeignKey("inventories.id"), nullable=False),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("payload_sha256", sa.String(64), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("source_id", "sequence", name="uq_evidence_submission_sequence"),
        sa.UniqueConstraint("source_id", "idempotency_key", name="uq_evidence_submission_key"),
        sa.CheckConstraint("sequence > 0", name="ck_evidence_submission_sequence"),
    )
    op.create_table(
        "evidence_monitors",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id"), nullable=False),
        sa.Column("source_id", sa.String(36), sa.ForeignKey("evidence_sources.id"), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column("max_snapshot_age_seconds", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("next_due_at", sa.Float(), nullable=False),
        sa.Column("active_job_id", sa.String(36), sa.ForeignKey("jobs.id"), nullable=True),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.Float(), nullable=False),
        sa.CheckConstraint("interval_seconds >= 10 AND interval_seconds <= 31536000", name="ck_evidence_monitor_interval"),
        sa.CheckConstraint("max_snapshot_age_seconds >= 1 AND max_snapshot_age_seconds <= 31536000", name="ck_evidence_monitor_age"),
        sa.CheckConstraint("revision > 0", name="ck_evidence_monitor_revision"),
    )
    op.create_table(
        "evidence_monitor_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("monitor_id", sa.String(36), sa.ForeignKey("evidence_monitors.id"), nullable=False),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("jobs.id"), nullable=False, unique=True),
        sa.Column("submission_id", sa.String(36), sa.ForeignKey("evidence_submissions.id"), nullable=False),
        sa.Column("review_id", sa.String(36), sa.ForeignKey("evidence_reviews.id"), nullable=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("monitor_revision", sa.Integer(), nullable=False),
        sa.Column("policy", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("finished_at", sa.Float(), nullable=True),
    )
    for table, fields in (
        ("evidence_sources", ("account_id", "created_at")),
        ("evidence_submissions", ("source_id", "inventory_id", "created_at")),
        ("evidence_monitors", ("analysis_id", "source_id", "next_due_at", "active_job_id", "created_at")),
        ("evidence_monitor_runs", ("monitor_id", "submission_id", "review_id", "status", "created_at")),
    ):
        for field in fields:
            op.create_index("ix_" + table + "_" + field, table, [field])


def downgrade():
    for table in ("evidence_monitor_runs", "evidence_monitors", "evidence_submissions", "evidence_sources"):
        op.drop_table(table)
