"""A bounded, read-only projection of saved inventory and relationship evidence."""

import json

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

# F1: fixed byte allowances for the build-time byte budget (see
# _item_bytes / _charge below). The envelope allowance (2,048 bytes)
# comfortably exceeds the real response envelope (schema_version, scope,
# inventory block, as_of, coverage, coverage_notes — a few hundred bytes
# in practice); the per-item allowance (2 bytes) covers the array comma
# after each item. Both are over-estimates by design: the budget must
# trip before the true serialized size reaches MAX_RESPONSE_BYTES, never
# after. The route's post-serialization check stays as a backstop.
_ENVELOPE_OVERHEAD_BYTES = 2_048
_ITEM_OVERHEAD_BYTES = 2

# F4: the declared relationship kinds promotion stores as edges. A stored
# row with one of these types, evidence_kind "inventory" and this
# inventory's id is a promoted declaration; any other declared
# relationship was never stored (see unpromoted_relationships).
_PROMOTED_DECLARED_REL_TYPES = frozenset({"CONTAINS", "DEPENDS_ON", "ENCRYPTED_BY", "STORED_IN"})

# F4: the counter families are per-universe — declared counts payload
# declarations, the other buckets count stored DomainRelationship rows.
COVERAGE_NOTES = (
    "Counter families are per-universe: declared_relationships counts "
    "relationships declared in the inventory payload; "
    "projected/out_of_scope/unresolved_relationships count stored "
    "DomainRelationship rows; unpromoted_relationships is the declared "
    "relationships never stored as rows (declared minus promoted-declared rows)."
)


class GraphLimitError(ValueError):
    """The inventory cannot be projected completely within the API budget."""


def _label(value: str) -> str | None:
    return redact_text(value) if len(value) <= MAX_LABEL_LENGTH else None


def _redacted_id(value: str) -> str:
    """F2: every id the projection returns goes through redact_text —
    node ids, edge endpoint ids, principal ARNs, source_record_id.
    Redaction is deterministic, so the same canonical id redacts the
    same way in a node and in every edge that references it, and edges
    still resolve. collected_at is a timestamp, not a secret carrier,
    and stays verbatim."""
    return redact_text(value)


def _item_bytes(item: dict) -> int:
    """Exact serialized bytes of one response item, rendered the same way
    the route renders the whole response (Starlette JSONResponse:
    json.dumps with ensure_ascii=False, separators (",", ":"), UTF-8).
    Measuring the item exactly — instead of summing len() of its fields —
    keeps the budget conservative: JSON escaping and multi-byte UTF-8
    characters are counted at their true size, which a len()-based
    estimate would under-count (e.g. a 1,024-char label of '"' serializes
    to 2,048 bytes, and 1,024 emoji to 4,096)."""
    return len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def inventory_security_graph(db, inventory, *, now: float) -> dict:
    if inventory.resource_count > MAX_NODES:
        raise GraphLimitError(f"Security graph exceeds the {MAX_NODES}-node limit")
    payload = inventory.payload
    resources = payload.get("resources", [])
    principals = payload.get("principals", [])
    # F5 note: this post-load length check is the gate that covers
    # principals. The resource_count pre-check above counts resources
    # only, and there is no stored principal_count column to gate on
    # before the payload is parsed — adding one is a migration, deferred
    # to Increment 5's window. Until then the accepted control is this
    # check plus the bounded parse upstream (25 MB request-body cap +
    # InventoryPayload schema caps: resources 100,000, principals 10,000,
    # relationships 500,000).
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

    # F1: build-time byte budget. The estimate starts at the envelope
    # allowance and grows by each item's exact serialized bytes plus the
    # per-item overhead; it raises GraphLimitError (→ 422, no partial
    # graph) as soon as the estimate exceeds MAX_RESPONSE_BYTES, before
    # any serialization happens. The route's post-serialization check
    # stays as a backstop. Over-counting is fail-closed by design: a
    # record that collapses into an existing node (F6 duplicate) is
    # still charged for the node it built, so a payload of 2,000
    # max-size duplicate records can trip the budget even though the
    # final response is small.
    budget = _ENVELOPE_OVERHEAD_BYTES

    def _charge(item: dict) -> None:
        nonlocal budget
        budget += _item_bytes(item) + _ITEM_OVERHEAD_BYTES
        if budget > MAX_RESPONSE_BYTES:
            raise GraphLimitError("Security graph exceeds the response size limit")

    nodes = {}
    unprojectable = 0
    duplicate_node_records = 0
    for resource in resources:
        try:
            identity = canonical_resource_id(resource)
            if len(identity) > MAX_ID_LENGTH:
                unprojectable += 1
                continue
            key = ("RESOURCE", identity)
            # F6: duplicates are counted independently, when the
            # canonical id is already present — not derived afterwards
            # from a residual formula.
            if key in nodes:
                duplicate_node_records += 1
            node = {
                "type": "RESOURCE", "id": _redacted_id(identity),
                "kind": resource["type"], "label": _label(resource["name"]),
                # F6: the raw payload id of the record whose label
                # survived (last-wins; payload order is stable, so the
                # collapse is deterministic). Redacted like every id.
                "source_record_id": _redacted_id(str(resource["id"])),
            }
        except (RelationshipError, KeyError, TypeError, AttributeError):
            # F3: one malformed record is skipped and counted, never a
            # 500 for the whole graph. GraphLimitError is a ValueError
            # and is not caught here.
            unprojectable += 1
            continue
        nodes[key] = node
        _charge(node)
    for principal in principals:
        try:
            identity = principal["arn"]
            if not isinstance(identity, str):
                raise TypeError("Principal ARN must be a string")
            if len(identity) > MAX_ID_LENGTH:
                unprojectable += 1
                continue
            key = ("PRINCIPAL", identity)
            if key in nodes:
                duplicate_node_records += 1
            node = {
                "type": "PRINCIPAL", "id": _redacted_id(identity),
                "kind": "principal", "label": _label(principal["name"]),
                "source_record_id": _redacted_id(identity),
            }
        except (KeyError, TypeError, AttributeError):
            # F3: the principals loop previously had no guard at all.
            unprojectable += 1
            continue
        nodes[key] = node
        _charge(node)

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
        edge = {
            "id": row.id, "type": row.rel_type,
            "source": {"type": source[0], "id": _redacted_id(source[1])},
            "target": {"type": target[0], "id": _redacted_id(target[1])},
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
        }
        edges.append(edge)
        _charge(edge)

    # F4: promoted-declared rows are exactly the stored rows with one of
    # the four declared kinds under this inventory's evidence. Everything
    # else declared was never stored (imports never promote; promotion
    # skips unknown kinds and unresolvable endpoints).
    promoted_declared = sum(
        1 for row in rows if row.rel_type in _PROMOTED_DECLARED_REL_TYPES
    )
    declared = len(payload.get("relationships", []))
    unpromoted = max(0, declared - promoted_declared)

    return {
        "schema_version": 2,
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
            "declared_relationships": declared,
            "projected_relationships": len(edges),
            "out_of_scope_relationships": outside_scope,
            "unresolved_relationships": unresolved,
            "unprojectable_nodes": unprojectable,
            "duplicate_node_records": duplicate_node_records,
            "unpromoted_relationships": unpromoted,
        },
        "coverage_notes": COVERAGE_NOTES,
    }
