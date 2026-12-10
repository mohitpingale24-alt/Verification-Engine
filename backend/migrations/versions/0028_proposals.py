"""0028: P5 dedicated proposals table (Addendum 366, D5).

One new table, ``proposals``: one row per synthesis result the
worker produces (the ``closest`` proposal of each run). The Job
row keeps the full ``{"input", "result"}``; the proposal row does
NOT duplicate the input — it stores the proposal (cuts,
findings/advisories closed, cost + lower-bound flag, verification
+ per-contract Stage-2 verdicts, fingerprints, owner,
timestamps, version links). Alternatives stay in the Job result
JSON: they are ranked candidates, not proposals.

Landing order: P6 takes 0024, P8 takes 0025, SERVICE_IDENTITY
takes 0026, P9 takes 0027, this increment takes 0028 with
down_revision 0027 (Addendum 366 rules the P9 collision: P9
keeps 0027, Beta takes 0028).

Downgrade refuses once a proposal row exists: a proposal is
evidence (D4 — kept until superseded/rejected, never pruned
with jobs), mirroring the 0026/0027 precedent for persisted
evidence. There is no apply endpoint: a ``verified`` proposal
is a verified draft, not an installed policy.
"""

from alembic import op
import sqlalchemy as sa

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "proposals",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), sa.ForeignKey("jobs.id"), nullable=False),
        sa.Column("inventory_id", sa.String(36), sa.ForeignKey("inventories.id"), nullable=False),
        sa.Column("contract_ids", sa.JSON, nullable=False),
        sa.Column("graph_fingerprint", sa.String(64), nullable=False),
        sa.Column("engine_commit", sa.String(64), nullable=True),
        sa.Column("mapping_fingerprint", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("cut_ids", sa.JSON, nullable=False),
        sa.Column("findings_closed", sa.JSON, nullable=False),
        sa.Column("advisories_closed", sa.JSON, nullable=False),
        sa.Column("cost_total", sa.Float, nullable=True),
        sa.Column("cost_is_lower_bound", sa.Boolean, nullable=False),
        sa.Column("verification", sa.String(20), nullable=False),
        sa.Column("verdicts", sa.JSON, nullable=False),
        sa.Column("stale_reason", sa.String(200), nullable=True),
        sa.Column("rejection_reason", sa.String(500), nullable=True),
        sa.Column("supersedes_id", sa.String(36), sa.ForeignKey("proposals.id"), nullable=True),
        sa.Column("superseded_by_id", sa.String(36), sa.ForeignKey("proposals.id"), nullable=True),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.Float, nullable=False),
        sa.CheckConstraint(
            "status IN ('draft', 'verified', 'unknown', 'stale', 'superseded', 'rejected')",
            name="ck_proposal_status"),
        sa.CheckConstraint(
            "verification IN ('verified', 'not re-verified', 'unknown')",
            name="ck_proposal_verification"),
    )
    op.create_index("ix_proposals_job_id", "proposals", ["job_id"], unique=True)
    op.create_index("ix_proposals_inventory_id", "proposals", ["inventory_id"])
    op.create_index("ix_proposals_graph_fingerprint", "proposals", ["graph_fingerprint"])
    op.create_index("ix_proposals_status", "proposals", ["status"])
    op.create_index("ix_proposals_supersedes_id", "proposals", ["supersedes_id"])
    op.create_index("ix_proposals_created_at", "proposals", ["created_at"])
    op.create_index("ix_proposals_inventory_status", "proposals", ["inventory_id", "status"])
    op.create_index("ix_proposals_status_created", "proposals", ["status", "created_at"])
    op.create_index("ix_proposals_created_id", "proposals", ["created_at", "id"])


def downgrade():
    has_proposals = op.get_bind().scalar(
        sa.select(sa.literal(1)).where(
            sa.exists(sa.select(1).select_from(sa.table("proposals")))))
    if has_proposals:
        raise RuntimeError(
            "Downgrade would discard recorded synthesis proposals "
            "(evidence — Addendum 366 D4)")
    op.drop_table("proposals")
