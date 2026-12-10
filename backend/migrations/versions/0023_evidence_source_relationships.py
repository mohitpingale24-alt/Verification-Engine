"""Admit persisted evidence sources as typed relationship endpoints."""

from alembic import op
import sqlalchemy as sa

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None

_PRIOR_TYPES = (
    "RESOURCE", "PRINCIPAL", "COMPONENT", "ADVISORY", "CONTRACT", "ANALYSIS",
    "INVENTORY", "SBOM_SCAN", "DATA_SOURCE", "COLLECTION_RUN", "EVIDENCE_REVIEW", "EVIDENCE_MONITOR",
)


def _replace_type_checks(types):
    literals = ", ".join(repr(kind) for kind in types)
    with op.batch_alter_table("domain_relationships") as batch:
        for column in ("source_type", "target_type"):
            name = f"ck_domain_relationship_{column}"
            batch.drop_constraint(name, type_="check")
            batch.create_check_constraint(name, f"{column} IN ({literals})")


def upgrade():
    _replace_type_checks((*_PRIOR_TYPES, "EVIDENCE_SOURCE"))


def downgrade():
    relationships = sa.table("domain_relationships", sa.column("source_type"), sa.column("target_type"))
    has_new_edges = op.get_bind().scalar(sa.select(sa.literal(1)).where(sa.exists(
        sa.select(1).select_from(relationships).where(sa.or_(
            relationships.c.source_type == "EVIDENCE_SOURCE",
            relationships.c.target_type == "EVIDENCE_SOURCE",
        ))
    )))
    if has_new_edges:
        raise RuntimeError("Downgrade would discard persisted evidence-source relationships")
    _replace_type_checks(_PRIOR_TYPES)
