"""P8 requalification history: one row per requalified result."""

from alembic import op
import sqlalchemy as sa

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "p8_requalification_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("trigger", sa.String(20), nullable=False),
        sa.Column("result_id", sa.String(200), nullable=False),
        sa.Column("result_kind", sa.String(40), nullable=False),
        sa.Column("state_before", sa.String(20), nullable=False),
        sa.Column("state_after", sa.String(20), nullable=False),
        sa.Column("re_run_inputs_sha256", sa.String(64), nullable=False),
        sa.Column("re_run_output", sa.JSON, nullable=False),
        sa.Column("verdict_changed", sa.Boolean, nullable=False,
                  server_default=sa.false()),
        sa.Column("actor", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("jobs.id"), nullable=False),
        sa.Column("duration_ms", sa.Float, nullable=True),
        sa.Column("created_at", sa.Float, nullable=False),
        sa.Column("finished_at", sa.Float, nullable=True),
        sa.CheckConstraint(
            "trigger IN ('M1','M2','M3','M4','M5','M6','M7','M8','M9','M10')",
            name="ck_p8_run_trigger"),
        sa.CheckConstraint(
            "state_before IN ('current','stale','requalified','withdrawn','unknown')",
            name="ck_p8_run_state_before"),
        sa.CheckConstraint(
            "state_after IN ('current','stale','requalified','withdrawn','unknown')",
            name="ck_p8_run_state_after"),
    )
    op.create_index("ix_p8_requalification_runs_trigger",
                    "p8_requalification_runs", ["trigger"])
    op.create_index("ix_p8_requalification_runs_result_id",
                    "p8_requalification_runs", ["result_id"])
    op.create_index("ix_p8_requalification_runs_result_kind",
                    "p8_requalification_runs", ["result_kind"])
    op.create_index("ix_p8_requalification_runs_job_id",
                    "p8_requalification_runs", ["job_id"])
    op.create_index("ix_p8_requalification_runs_created_at",
                    "p8_requalification_runs", ["created_at"])


def downgrade():
    # 0025 adds exactly one table and nothing else; the downgrade
    # drops only that table. No 0024 row is touched.
    op.drop_table("p8_requalification_runs")
