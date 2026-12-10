"""Persist isolated operational laboratory evidence."""
from alembic import op
import sqlalchemy as sa

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "p9_lab_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("scenario", sa.String(40), nullable=False),
        sa.Column("chain_id", sa.String(40), nullable=False),
        sa.Column("chain_sha256", sa.String(64), nullable=False),
        sa.Column("inputs_sha256", sa.String(64), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("verdict", sa.String(24), nullable=False),
        sa.Column("measured_recovery_seconds", sa.JSON(), nullable=True),
        sa.Column("rows_lost", sa.Integer(), nullable=True),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("state_before", sa.String(24), nullable=True),
        sa.Column("state_after", sa.String(24), nullable=True),
        sa.Column("verdict_changed", sa.Boolean(), nullable=False),
        sa.Column("actor", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("jobs.id"), unique=True),
        sa.Column("export_id", sa.String(36), unique=True),
        sa.Column("export_content", sa.LargeBinary(), nullable=True),
        sa.Column("duration_seconds", sa.Float(), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("finished_at", sa.Float(), nullable=True),
    )
    op.create_index("ix_p9_lab_runs_created_at", "p9_lab_runs", ["created_at"])


def downgrade():
    found = op.get_bind().execute(sa.text("SELECT 1 FROM p9_lab_runs LIMIT 1")).first()
    if found:
        raise RuntimeError("Downgrade would discard persisted laboratory evidence")
    op.drop_table("p9_lab_runs")
