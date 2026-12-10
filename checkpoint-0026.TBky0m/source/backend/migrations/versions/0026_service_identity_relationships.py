"""Type proven Mac service identities and retain the inventory collector kind."""

from alembic import op
import sqlalchemy as sa

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None

_PRIOR_TYPES = (
    "RESOURCE", "PRINCIPAL", "COMPONENT", "ADVISORY", "CONTRACT", "ANALYSIS",
    "INVENTORY", "SBOM_SCAN", "DATA_SOURCE", "COLLECTION_RUN", "EVIDENCE_REVIEW",
    "EVIDENCE_MONITOR", "EVIDENCE_SOURCE",
)
_SERVICE_KIND = "mac_service_identity"
_SERVICE_PREFIX = "local://service/mac-collector/"

_INVENTORY = sa.table("inventories", sa.column("id"), sa.column("source"),
                      sa.column("collector_kind"))
_SOURCE = sa.table("data_sources", sa.column("id"), sa.column("kind"))
_RUN = sa.table("collection_runs", sa.column("id"), sa.column("source_id"),
                sa.column("inventory_id"), sa.column("created_at"))
_EDGE = sa.table("domain_relationships", sa.column("source_type"), sa.column("source_id"),
                 sa.column("target_type"), sa.column("target_id"), sa.column("rel_type"),
                 sa.column("producer"), sa.column("evidence_kind"), sa.column("evidence_id"))


def _replace_type_checks(types):
    literals = ", ".join(repr(kind) for kind in types)
    with op.batch_alter_table("domain_relationships") as batch:
        for column in ("source_type", "target_type"):
            constraint = f"ck_domain_relationship_{column}"
            batch.drop_constraint(constraint, type_="check")
            batch.create_check_constraint(constraint, f"{column} IN ({literals})")


def upgrade():
    op.add_column("inventories", sa.Column("collector_kind", sa.String(32), nullable=True))
    op.execute(_INVENTORY.update().where(_INVENTORY.c.source == "collection").values(
        collector_kind=sa.select(_SOURCE.c.kind)
        .select_from(_RUN.join(_SOURCE, _RUN.c.source_id == _SOURCE.c.id))
        .where(_RUN.c.inventory_id == _INVENTORY.c.id)
        .order_by(_RUN.c.created_at.desc(), _RUN.c.id.desc()).limit(1).scalar_subquery()
    ))
    _replace_type_checks((*_PRIOR_TYPES, "SERVICE_IDENTITY"))
    verified_collection = sa.select(_RUN.c.id).select_from(
        _RUN.join(_SOURCE, _RUN.c.source_id == _SOURCE.c.id)).where(
        _RUN.c.id == _EDGE.c.evidence_id, _SOURCE.c.id == _EDGE.c.target_id,
        _SOURCE.c.kind == _SERVICE_KIND).exists()
    suffix = sa.func.substr(_EDGE.c.source_id, len(_SERVICE_PREFIX) + 1)
    if op.get_context().dialect.name == "postgresql":
        valid_label = suffix.op("~")(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
    else:
        valid_label = sa.and_(
            suffix.op("GLOB")("[A-Za-z0-9]*"),
            ~suffix.op("GLOB")("*[^A-Za-z0-9._-]*"),
            sa.func.length(suffix) <= 256,
        )
    op.execute(_EDGE.update().where(
        _EDGE.c.source_type == "RESOURCE", _EDGE.c.target_type == "DATA_SOURCE",
        _EDGE.c.rel_type == "COLLECTED_FROM", _EDGE.c.producer == "collection_persistence",
        _EDGE.c.evidence_kind == "collection_run",
        _EDGE.c.source_id.startswith(_SERVICE_PREFIX), valid_label, verified_collection,
    ).values(source_type="SERVICE_IDENTITY"))


def downgrade():
    bind = op.get_bind()
    has_identity_evidence = bind.scalar(sa.select(sa.literal(1)).where(sa.or_(
        sa.select(1).select_from(_EDGE).where(sa.or_(
            _EDGE.c.source_type == "SERVICE_IDENTITY",
            _EDGE.c.target_type == "SERVICE_IDENTITY",
        )).exists(),
        sa.select(1).select_from(_INVENTORY)
        .where(_INVENTORY.c.collector_kind == _SERVICE_KIND).exists(),
    )))
    if has_identity_evidence:
        raise RuntimeError("Downgrade would discard persisted Mac service identity evidence")
    _replace_type_checks(_PRIOR_TYPES)
    op.drop_column("inventories", "collector_kind")
