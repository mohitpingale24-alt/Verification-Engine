"""A bounded, read-only projection of saved inventory and relationship evidence."""

from sqlalchemy import select
from sqlalchemy.orm import load_only

from .data_collection.redact import redact_text
from .database import DomainRelationship, iso
from .relationships import WORKSPACE_ID, RelationshipError, canonical_resource_id, edge_freshness

MAX_NODES = 2_000
MAX_EDGES = 4_000
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ID_LENGTH = 2_048
MAX_LABEL_LENGTH = 1_024


class GraphLimitError(ValueError):
    """The inventory cannot be projected completely within the API budget."""


def _label(value: str) -> str | None:
    return redact_text(value) if len(value) <= MAX_LABEL_LENGTH else None


def inventory_security_graph(db, inventory, *, now: float) -> dict:
    if inventory.resource_count > MAX_NODES:
        raise GraphLimitError(f"Security graph exceeds the {MAX_NODES}-node limit")
    payload = inventory.payload
    resources = payload.get("resources", [])
    principals = payload.get("principals", [])
    if len(resources) + len(principals) > MAX_NODES:
        raise GraphLimitError(f"Security graph exceeds the {MAX_NODES}-node limit")

    rows = db.scalars(
        select(DomainRelationship).where(
            DomainRelationship.workspace_id == WORKSPACE_ID,
            DomainRelationship.evidence_kind == "inventory",
            DomainRelationship.evidence_id == inventory.id,
        ).options(load_only(
            DomainRelationship.id, DomainRelationship.source_type, DomainRelationship.source_id,
            DomainRelationship.target_type, DomainRelationship.target_id, DomainRelationship.rel_type,
            DomainRelationship.status, DomainRelationship.producer, DomainRelationship.producer_ref,
            DomainRelationship.evidence_kind, DomainRelationship.evidence_id,
            DomainRelationship.last_verified_at, DomainRelationship.stale_after_seconds,
        )).order_by(DomainRelationship.id).limit(MAX_EDGES + 1)
    ).all()
    if len(rows) > MAX_EDGES:
        raise GraphLimitError(f"Security graph exceeds the {MAX_EDGES}-edge limit")

    nodes = {}
    unprojectable = 0
    for resource in resources:
        try:
            identity = canonical_resource_id(resource)
        except RelationshipError:
            unprojectable += 1
            continue
        if len(identity) > MAX_ID_LENGTH:
            unprojectable += 1
            continue
        nodes[("RESOURCE", identity)] = {
            "type": "RESOURCE", "id": identity, "kind": resource["type"], "label": _label(resource["name"]),
        }
    for principal in principals:
        identity = principal["arn"]
        if len(identity) > MAX_ID_LENGTH:
            unprojectable += 1
            continue
        nodes[("PRINCIPAL", identity)] = {
            "type": "PRINCIPAL", "id": identity, "kind": "principal", "label": _label(principal["name"]),
        }

    edges = []
    unresolved = 0
    outside_scope = 0
    node_types = {"RESOURCE", "PRINCIPAL"}
    for row in rows:
        source = (row.source_type, row.source_id)
        target = (row.target_type, row.target_id)
        if source[0] not in node_types or target[0] not in node_types:
            outside_scope += 1
            continue
        if source not in nodes or target not in nodes:
            unresolved += 1
            continue
        edges.append({
            "id": row.id, "type": row.rel_type,
            "source": {"type": source[0], "id": source[1]},
            "target": {"type": target[0], "id": target[1]},
            "status": row.status,
            "freshness": edge_freshness(row, now),
            "provenance": {
                "classification": "derived_relationship",
                "producer": row.producer,
                "producer_ref": row.producer_ref,
                "evidence_kind": row.evidence_kind,
                "evidence_id": row.evidence_id,
                "last_verified_at": iso(row.last_verified_at),
            },
        })

    return {
        "schema_version": 1,
        "scope": "saved_inventory_evidence",
        "inventory": {
            "id": inventory.id,
            "origin": inventory.source,
            "collected_at": payload.get("collected_at"),
            "reported_gap_count": len(payload.get("gaps", [])),
        },
        "as_of": iso(now),
        "nodes": [nodes[key] for key in sorted(nodes)],
        "edges": edges,
        "coverage": {
            "declared_relationships": len(payload.get("relationships", [])),
            "projected_relationships": len(edges),
            "out_of_scope_relationships": outside_scope,
            "unresolved_relationships": unresolved,
            "unprojectable_nodes": unprojectable,
            "duplicate_node_records": len(resources) + len(principals) - unprojectable - len(nodes),
        },
    }
