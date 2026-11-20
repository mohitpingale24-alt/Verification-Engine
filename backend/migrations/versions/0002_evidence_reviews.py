"""Retain independently checked evidence freshness and drift reviews."""
from alembic import op
import sqlalchemy as sa

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "evidence_reviews",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("analysis_id", sa.String(36), nullable=False),
        sa.Column("comparison_snapshot_id", sa.String(36), nullable=False),
        sa.Column("contract_version", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(40), nullable=False),
        sa.Column("report", sa.JSON(), nullable=False),
        sa.Column("created_by", sa.String(36), nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.ForeignKeyConstraint(["analysis_id"], ["analyses.id"]),
        sa.ForeignKeyConstraint(["comparison_snapshot_id"], ["inventories.id"]),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    for field in ("analysis_id", "comparison_snapshot_id", "status", "created_at"):
        op.create_index("ix_evidence_reviews_" + field, "evidence_reviews", [field])


def downgrade():
    for field in ("created_at", "status", "comparison_snapshot_id", "analysis_id"):
        op.drop_index("ix_evidence_reviews_" + field, table_name="evidence_reviews")
    op.drop_table("evidence_reviews")
