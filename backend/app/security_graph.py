"""A bounded, read-only projection of saved inventory and relationship evidence."""

import json

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import load_only

from .data_collection.redact import redact_text
from .database import (
    Analysis,
    CollectionRun,
    DataSource,
    DomainRelationship,
    Inventory,
    RecoveryContract,
    SbomComponent,
    SbomScan,
    VulnerabilityFinding,
    iso,
)
from .relationships import (
    WORKSPACE_ID,
    RelationshipError,
    canonical_component_id,
    canonical_resource_id,
    edge_freshness,
)

MAX_NODES = 2_000
MAX_EDGES = 4_000
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ID_LENGTH = 2_048
MAX_LABEL_LENGTH = 1_024

# F1: fixed byte allowances for the build-time byte budget (see
# _item_bytes / _charge below). The envelope allowance (2,048 bytes)
# exceeds the real response envelope (schema_version, scope, inventory
# block, as_of, coverage, coverage_notes, provenance_notes) — measured
# at 1,793 bytes with empty nodes/edges, the maximum the constant text
# and bounded fields can reach, so 255 bytes of margin remain. A future
# increment that adds a response field must re-measure the envelope
# against this allowance. The per-item allowance (2 bytes) covers the
# array comma after each item. Both are over-estimates by design: the
# budget must trip before the true serialized size reaches
# MAX_RESPONSE_BYTES, never after. The route's post-serialization check
# stays as a backstop.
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
    "relationships never stored as rows (declared minus promoted-declared rows). "
    "Increment 1 scope: edges are attributed from inventory, analysis, "
    "contract and sbom_scan evidence (evidence ids derived from this "
    "inventory's foreign keys and payload release ids). COLLECTED_FROM / "
    "DATA_SOURCE legs need collection_run evidence and are not projected "
    "yet; evidence-review and evidence-monitor legs need their own "
    "evidence kinds and are not projected yet."
)


# Increment 2: provenance classes (plan §2.3). Read-time classification
# from (producer, inventory source) — no writer change, no backfill.
_DERIVED_PRODUCERS = frozenset({
    "scan_completion", "advisory_refresh", "contract_creation",
    "analysis_completion", "evidence_review_creation", "monitor_creation",
})

# Increment 2: the closed domain of provenance classes (plan §2.3).
# "assumption" is in the domain but no producer maps to it today — no
# edge in the store carries it and no producer writes it; it must never
# be backfilled by guessing. "unknown" is a query-time answer only and
# is never written onto an edge.
PROVENANCE_CLASSES = frozenset({
    "observed", "imported_declaration", "derived_fact", "assumption", "unknown",
})

# Increment 2: the response documents the classification rule. Note the
# deviation from the plan §2.3 table (see classify_provenance): the
# writer uses producer cloud_import for EVERY promotion — real
# collections included — so origin is the promoting run's data source
# kind, not the producer alone.
PROVENANCE_NOTES = (
    "Provenance classes are read-time classifications from (producer, "
    "origin) per plan §2.3: observed = a fact a live collector run saw; "
    "imported_declaration = a fact supplied by file import; derived_fact "
    "= a fact the application computed (scan, contract, analysis, review "
    "or monitor). Origin is the promoting run's data source kind: the "
    "writer uses producer cloud_import for every promotion, so the "
    "producer alone cannot distinguish a live observation from a file "
    "declaration. assumption is unpopulated today and never returned; "
    "unknown is a query-time answer only and is never written onto an edge."
)


def classify_provenance(row, inventory, *, run_source_kind=None) -> str:
    """Increment 2: the §2.3 mapping, with ONE corrected branch — see
    the deviation note below. Computed at read time from the row's
    producer, the inventory's source, and the promoting run's data
    source kind. Pure: no DB access, no guessing from edge shape.

    - derived_fact: the producer computed the fact from stored evidence.
    - imported_declaration: producer cloud_import on a file import, or
      discovery_promotion on an import inventory.
    - observed: a live collector saw the fact — discovery_promotion or
      collection_persistence on a collection inventory, or cloud_import
      on a live-collector run (see deviation).
    - observed / imported_declaration (fallback): any other producer
      (today only the enum-only "requalification", which no call site
      writes) — the row cannot distinguish observed from declared, so
      the class follows the inventory source alone: imported_declaration
      only when the source is "import", else observed.
    "assumption" is never returned (no producer maps to it); "unknown"
    is never written onto an edge.

    DEVIATION from the brief's §2.3 table (flagged for GPT 2's ruling):
    the table maps producer cloud_import -> imported_declaration, on the
    assumption that the writer uses discovery_promotion for collections.
    The code does not: _build_inventory_payload hardcodes payload source
    "import" (service.py:402), so _promote_inventory writes producer
    cloud_import for EVERY promotion (service.py:470-471) — real
    collections included — and Inventory.source is "collection" for
    every promoted inventory (service.py:426), so neither the producer
    nor the inventory source distinguishes a live observation from a
    file declaration. The literal mapping would classify every observed
    collection fact as imported_declaration, and the brief's own test
    (a) (collection CONTAINS -> observed) cannot pass under it. The
    stored signal that DOES distinguish them is the promoting run's
    data source kind (CollectionRun.inventory_id -> DataSource.kind):
    a live collector kind means the fact was observed; kind
    "cloud_import" means the payload came from a file. The caller
    resolves it once per graph call (one exact-equality lookup) and
    passes it in; None (no promoting run — e.g. a direct import, which
    has no edges to classify) falls back to imported_declaration,
    fail-closed toward not claiming an observation."""
    producer = row.producer
    if producer in _DERIVED_PRODUCERS:
        return "derived_fact"
    if producer == "cloud_import":
        if run_source_kind is not None and run_source_kind != "cloud_import":
            return "observed"
        return "imported_declaration"
    return "imported_declaration" if getattr(inventory, "source", None) == "import" else "observed"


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


# Increment 1: node types this projection builds. DATA_SOURCE,
# EVIDENCE_REVIEW and EVIDENCE_MONITOR have no builder yet — their only
# legs need collection_run / evidence_review / evidence_monitor evidence,
# which this increment does not query (see COVERAGE_NOTES); an endpoint
# of one of those types would fall to out_of_scope, never to a guess.
_NODE_TYPES = frozenset({
    "RESOURCE", "PRINCIPAL", "COMPONENT", "ADVISORY", "CONTRACT",
    "ANALYSIS", "INVENTORY", "SBOM_SCAN", "COLLECTION_RUN",
})


def _attributed_evidence_ids(db, inventory, payload: dict) -> dict[str, list[str]]:
    """Increment 1: the evidence ids attributed to this inventory, as a
    fixed set of exact-equality lookups derived from the inventory's own
    foreign keys and payload — never a LIKE, never a whole-table scan.

    inventory: the inventory itself. analysis: analyses whose snapshot is
    this inventory. contract: contracts whose snapshot is this inventory.
    sbom_scan: scans whose target is a release_artifact resource of this
    inventory's payload (the writer's own HAS_SCAN condition, exact
    equality on the raw target string)."""
    analysis_ids = list(db.scalars(select(Analysis.id).where(
        Analysis.snapshot_id == inventory.id)))
    contract_ids = list(db.scalars(select(RecoveryContract.id).where(
        RecoveryContract.snapshot_id == inventory.id)))
    release_ids = {str(r.get("id") or "") for r in payload.get("resources", [])
                   if isinstance(r, dict) and r.get("type") == "release_artifact"
                   and str(r.get("id") or "")}
    scan_ids = list(db.scalars(select(SbomScan.id).where(
        SbomScan.target.in_(sorted(release_ids))))) if release_ids else []
    return {"inventory": [inventory.id], "analysis": analysis_ids,
            "contract": contract_ids, "sbom_scan": scan_ids}


def _label_for_analysis(row) -> str | None:
    """Analysis label (plan §2.1): the verdict label from summary, else
    the stored status. A malformed summary never breaks the projection."""
    summary = getattr(row, "summary", None)
    if isinstance(summary, dict):
        label = summary.get("label")
        if isinstance(label, str) and label:
            return _label(label)
    return _label(str(row.status))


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

    # Increment 1: edges attributed to this inventory — the promotion
    # edges (evidence_kind inventory) plus analysis / contract / sbom_scan
    # edges whose evidence row references this inventory (see
    # _attributed_evidence_ids). One fixed evidence-id set, exact
    # equality only; the MAX_EDGES cap still applies to the whole set.
    evidence_ids = _attributed_evidence_ids(db, inventory, payload)
    clauses = [and_(DomainRelationship.evidence_kind == kind,
                    DomainRelationship.evidence_id.in_(ids))
               for kind, ids in evidence_ids.items() if ids]
    rows = db.scalars(
        select(DomainRelationship).where(
            DomainRelationship.workspace_id == WORKSPACE_ID,
            or_(*clauses),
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

    # Increment 1: backing rows for the cross-domain node builders — one
    # exact-equality lookup per evidence set (no LIKE, no table scan).
    # Component rows are keyed by their canonical id (purl, else the
    # synthetic pkg:eco/name@version the writer used); findings are keyed
    # by advisory id, first row wins in (scan_id, created_at) order so
    # the ADVISORY node's severity is deterministic.
    contracts = {r.id: r for r in db.scalars(select(RecoveryContract).where(
        RecoveryContract.id.in_(evidence_ids["contract"]))).all()} \
        if evidence_ids["contract"] else {}
    analyses = {r.id: r for r in db.scalars(select(Analysis).where(
        Analysis.id.in_(evidence_ids["analysis"]))).all()} \
        if evidence_ids["analysis"] else {}
    scans = {r.id: r for r in db.scalars(select(SbomScan).where(
        SbomScan.id.in_(evidence_ids["sbom_scan"]))).all()} \
        if evidence_ids["sbom_scan"] else {}
    components = {}
    if evidence_ids["sbom_scan"]:
        for comp in db.scalars(select(SbomComponent).where(
                SbomComponent.scan_id.in_(evidence_ids["sbom_scan"]))).all():
            try:
                key = canonical_component_id(comp.ecosystem, comp.name, comp.version, comp.purl)
            except RelationshipError:
                continue
            components.setdefault(key, comp)
    findings = {}
    if evidence_ids["sbom_scan"]:
        for finding in db.scalars(select(VulnerabilityFinding).where(
                VulnerabilityFinding.scan_id.in_(evidence_ids["sbom_scan"])).order_by(
                VulnerabilityFinding.scan_id, VulnerabilityFinding.created_at)).all():
            findings.setdefault(finding.advisory_id, finding)
    inventory_ids = ({row.source_id for row in rows if row.source_type == "INVENTORY"}
                     | {row.target_id for row in rows if row.target_type == "INVENTORY"})
    inventories = {inventory.id: inventory}
    if inventory_ids - {inventory.id}:
        for row in db.scalars(select(Inventory).where(
                Inventory.id.in_(sorted(inventory_ids - {inventory.id})))).all():
            inventories[row.id] = row
    run_ids = ({row.source_id for row in rows if row.source_type == "COLLECTION_RUN"}
               | {row.target_id for row in rows if row.target_type == "COLLECTION_RUN"})
    runs = {r.id: r for r in db.scalars(select(CollectionRun).where(
        CollectionRun.id.in_(sorted(run_ids)))).all()} if run_ids else {}

    def _ensure_node(key):
        """Increment 1: build the node for a cross-domain endpoint from
        its backing row (plan §2.1 label sources), charged to the F1
        budget exactly once. Returns None when the backing row is absent
        or malformed — the edge that needs it then counts unresolved,
        never a 500. RESOURCE / PRINCIPAL nodes come only from the payload
        loops above; a missing one is unresolved by design. Sharing is
        structural (one entity, many edges), not a duplicate record, so
        it is not counted in duplicate_node_records (F6 is payload-only).
        GraphLimitError (a ValueError) is never caught here."""
        if key in nodes:
            return nodes[key]
        entity_type, entity_id = key
        if entity_type in ("RESOURCE", "PRINCIPAL"):
            return None
        node = None
        try:
            if entity_type == "CONTRACT":
                row = contracts.get(entity_id)
                if row is not None:
                    node = {"type": "CONTRACT", "id": _redacted_id(entity_id),
                            "kind": "contract", "label": _label(row.name),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"version": row.version}}
            elif entity_type == "ANALYSIS":
                row = analyses.get(entity_id)
                if row is not None:
                    node = {"type": "ANALYSIS", "id": _redacted_id(entity_id),
                            "kind": "analysis", "label": _label_for_analysis(row),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"status": row.status}}
            elif entity_type == "INVENTORY":
                row = inventories.get(entity_id)
                if row is not None:
                    try:
                        collected = (row.payload or {}).get("collected_at")
                    except (AttributeError, TypeError):
                        collected = None
                    node = {"type": "INVENTORY", "id": _redacted_id(entity_id),
                            "kind": "inventory", "label": _label(row.name),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"source": row.source, "collected_at": collected}}
            elif entity_type == "SBOM_SCAN":
                row = scans.get(entity_id)
                if row is not None:
                    node = {"type": "SBOM_SCAN", "id": _redacted_id(entity_id),
                            "kind": "sbom_scan", "label": _label(row.target),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"tool": row.tool, "status": row.status,
                                           "correction_notice": bool(row.correction_notice)}}
            elif entity_type == "COMPONENT":
                comp = components.get(entity_id)
                if comp is not None:
                    node = {"type": "COMPONENT", "id": _redacted_id(entity_id),
                            "kind": comp.ecosystem, "label": _label(comp.name),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"name": comp.name, "version": comp.version,
                                           "ecosystem": comp.ecosystem, "purl": comp.purl}}
            elif entity_type == "ADVISORY":
                finding = findings.get(entity_id)
                if finding is not None:
                    node = {"type": "ADVISORY", "id": _redacted_id(entity_id),
                            "kind": entity_id.split("-", 1)[0], "label": _label(entity_id),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"severity": finding.severity,
                                           "fixed_version": finding.fixed_version}}
            elif entity_type == "COLLECTION_RUN":
                row = runs.get(entity_id)
                if row is not None:
                    node = {"type": "COLLECTION_RUN", "id": _redacted_id(entity_id),
                            "kind": "collection_run", "label": _label(row.status),
                            "source_record_id": _redacted_id(entity_id),
                            "attributes": {"status": row.status, "discovered": row.discovered,
                                           "new": row.new_count, "changed": row.changed_count,
                                           "removed": row.removed_count}}
        except (KeyError, TypeError, AttributeError):
            # F3, same rule as the payload loops: a malformed backing row
            # is skipped and the edge that needs it counts unresolved.
            return None
        if node is None:
            return None
        nodes[key] = node
        _charge(node)
        return node

    # Increment 2 (deviation — see classify_provenance): resolve the
    # promoting run's data source kind once per graph call. One
    # exact-equality lookup; None when the inventory has no promoting
    # run (a direct import has none — and no edges to classify).
    run_source_kind = None
    promoting_run = db.scalar(
        select(CollectionRun).where(CollectionRun.inventory_id == inventory.id)
        .order_by(CollectionRun.created_at.desc()).limit(1)
    )
    if promoting_run is not None:
        run_source = db.get(DataSource, promoting_run.source_id)
        run_source_kind = run_source.kind if run_source is not None else None

    edges = []
    unresolved = 0
    outside_scope = 0
    for row in rows:
        source = (row.source_type, row.source_id)
        target = (row.target_type, row.target_id)
        if source[0] not in _NODE_TYPES or target[0] not in _NODE_TYPES:
            outside_scope += 1
            continue
        # Increment 1: build the endpoints' nodes from their backing rows
        # before deciding the edge. A missing backing row leaves the
        # endpoint unbuilt and the edge counts unresolved.
        _ensure_node(source)
        _ensure_node(target)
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
                "classification": classify_provenance(row, inventory, run_source_kind=run_source_kind),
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
    # skips unknown kinds and unresolvable endpoints). The count is over
    # inventory-evidence rows ONLY — a scan's CONTAINS edge shares the
    # rel_type but is not a promoted declaration, and counting it would
    # break the declared == promoted + unpromoted reconciliation.
    promoted_declared = sum(
        1 for row in rows if row.evidence_kind == "inventory"
        and row.rel_type in _PROMOTED_DECLARED_REL_TYPES
    )
    declared = len(payload.get("relationships", []))
    unpromoted = max(0, declared - promoted_declared)

    return {
        "schema_version": 4,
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
        "provenance_notes": PROVENANCE_NOTES,
    }
