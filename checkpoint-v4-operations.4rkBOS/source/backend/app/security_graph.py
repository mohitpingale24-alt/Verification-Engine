"""A bounded, read-only projection of saved inventory and relationship evidence."""

import hashlib
import json
from ipaddress import ip_address, ip_interface

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import load_only

from .data_collection.redact import redact_text
from .database import (
    Analysis,
    CollectionRun,
    DataSource,
    DomainRelationship,
    EvidenceMonitor,
    EvidenceReview,
    EvidenceSource,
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
    is_service_identity,
)

SCHEMA_VERSION = 7
MAX_NODES = 2_000
MAX_EDGES = 4_000
MAX_BACKING_ROWS = 4_000
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ID_LENGTH = 2_048
MAX_LABEL_LENGTH = 1_024

# F1: fixed byte allowances for the build-time byte budget (see
# _item_bytes / _charge below). The envelope allowance (2,304 bytes)
# exceeds the real response envelope (schema_version, scope, inventory
# block, as_of, coverage, coverage_notes, provenance_notes) — measured
# at 1,793 bytes in one empty response. The reviewed envelope also
# covers the longer counter and metadata combinations. A future
# increment that adds a response field must re-measure the envelope
# against this allowance. The per-item allowance (2 bytes) covers the
# array comma after each item. Both are over-estimates by design: the
# budget must trip before the true serialized size reaches
# MAX_RESPONSE_BYTES, never after. The route's post-serialization check
# stays as a backstop.
_ENVELOPE_OVERHEAD_BYTES = 2_304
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
    "contract, evidence_monitor, sbom_scan, collection_run and "
    "evidence_review evidence (evidence ids derived from this "
    "inventory's foreign keys, its promoting run, its reviews' "
    "comparison link, and payload release ids). All 14 node types "
    "project in this scope."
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
# be backfilled by guessing. "unknown" is a query-time answer only —
# computed at read time, never stored as the edge's class — returned
# when the promoting run/source link is gone and the fact cannot be
# classified as observed or imported_declaration (see
# classify_provenance). It is returned on the edge's
# provenance.classification in the response, which is what "query-time
# answer" means; the plan §2.3 sentence "never written onto an edge"
# means never persisted, and is amended accordingly in the fixes note.
FILE_IMPORT_KINDS = frozenset({"cloud_import", "sbom_import"})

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
    "unknown is a query-time answer only — computed at read time, never "
    "stored — returned when the promoting run/source link is gone and "
    "the fact cannot be classified as observed or imported_declaration."
)


def classify_provenance(row, inventory, *, run_source_kind=None) -> str:
    """Increment 2: the §2.3 mapping, with TWO corrected branches — see
    the deviation notes below. Computed at read time from the row's
    producer and the promoting run's data source kind. Pure: no DB
    access, no guessing from edge shape.

    - derived_fact: the producer computed the fact from stored evidence.
    - observed: a live collector saw the fact — the promoting run's data
      source kind is a live collector kind.
    - imported_declaration: the fact was supplied by file import — the
      promoting run's data source kind is a file-import kind.
    - unknown: the promoting run/source link is gone (run_source_kind
      is None), so the fact cannot be classified as observed or
      imported_declaration. This is a query-time answer only: computed
      at read time, never stored as the edge's class. It is the honest
      value for a promotion edge whose promoting run or source was
      deleted after promotion — the workspace scope already returns it
      for the same edge, and returning imported_declaration here would
      mislabel a genuinely observed collection fact as an import
      declaration (F-B).
    "assumption" is never returned (no producer maps to it).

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
    passes it in.

    SECOND DEVIATION (F-B, close-out fix): the plan §2.3 table as
    corrected by Addendum 316 reads 'kind "cloud_import" (or no
    promoting run) -> imported_declaration'. The "or no promoting run"
    half is wrong for a promoted inventory whose run/source was
    deleted after promotion: the edge exists, its origin evidence is
    gone, and falling back to imported_declaration asserts a file
    import with no evidence behind it. The workspace classifier
    already returns "unknown" for exactly this case, and the two
    scopes must agree on the same edge. So: no run link -> "unknown".
    The same rule now covers every non-derived producer uniformly —
    cloud_import, discovery_promotion, collection_persistence and the
    never-written requalification all classify from run_source_kind
    alone, which also keeps COLLECTED_FROM edges (producer
    collection_persistence, evidence collection_run) consistent across
    scopes: a file-import run's COLLECTED_FROM legs classify
    imported_declaration in both scopes, a live run's observed in
    both, and a deleted run's unknown in both. Inventory.source is
    no longer read here at all: it is "collection" for every promoted
    inventory and cannot distinguish anything."""
    producer = row.producer
    if producer in _DERIVED_PRODUCERS:
        return "derived_fact"
    if run_source_kind is None:
        return "unknown"
    if run_source_kind in FILE_IMPORT_KINDS:
        return "imported_declaration"
    return "observed"


class GraphLimitError(ValueError):
    """The inventory cannot be projected completely within the API budget."""


def _label(value: str | None) -> str | None:
    return redact_text(value) if isinstance(value, str) and len(value) <= MAX_LABEL_LENGTH else None


def service_identity_node(identity, name, properties):
    properties = properties if isinstance(properties, dict) else {}
    attributes = {
        field: _label(properties[field])
        for field in ("program", "state", "type", "path", "domain", "username", "group")
        if field in properties
    }
    if isinstance(properties.get("program_inferred"), bool):
        attributes["program_inferred"] = properties["program_inferred"]
    public = _redacted_id(identity)
    return {"type": "SERVICE_IDENTITY", "id": public, "kind": "service_identity",
            "label": _label(properties.get("label") or name),
            "source_record_id": public, "attributes": attributes}


def network_node_attributes(identity, kind, collector_kind, properties):
    """Project bounded, allowlisted facts from the Mac network collectors."""
    if not isinstance(properties, dict):
        return None
    if collector_kind == "mac_interfaces" and kind == "network_interface":
        prefixes = properties.get("prefixes")
        normalized = []
        if isinstance(prefixes, list):
            for candidate in prefixes[:64]:
                if not isinstance(candidate, str) or len(candidate) > 64:
                    continue
                try:
                    normalized.append(str(ip_interface(candidate)))
                except ValueError:
                    continue
        return {"observation": "interface_configuration", "prefixes": normalized,
                **{key: properties[key] for key in ("up", "loopback")
                   if isinstance(properties.get(key), bool)}}
    if collector_kind == "mac_listeners" and kind == "service" and "/tcp/" in identity:
        address = properties.get("address")
        port = properties.get("port")
        if not isinstance(address, str) or len(address) > 64 or type(port) is not int or not 1 <= port <= 65535:
            return None
        try:
            address = str(ip_address(address))
        except ValueError:
            return None
        return {"observation": "tcp_listener", "address": address, "port": port}
    if collector_kind == "mac_docker_network" and kind == "docker_network":
        return {"observation": "internal_docker_network", "internal": True}
    if collector_kind == "mac_docker_network" and kind == "docker_endpoint":
        prefixes = []
        for key in ("ipv4", "ipv6"):
            candidate = properties.get(key)
            if isinstance(candidate, str) and len(candidate) <= 64:
                try:
                    prefixes.append(str(ip_interface(candidate)))
                except ValueError:
                    continue
        return {"observation": "docker_attachment", "prefixes": prefixes}
    return None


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


# Increment 1: node types this projection builds — all 13 store types.
# DATA_SOURCE and EVIDENCE_REVIEW joined with the F-A close-out fix
# (backing queries below; their legs need collection_run /
# evidence_review evidence, now queried — see _attributed_evidence);
# EVIDENCE_MONITOR has projected since Increment 5. An endpoint of a
# type outside this set would fall to out_of_scope, never to a guess.
_NODE_TYPES = frozenset({
    "RESOURCE", "PRINCIPAL", "COMPONENT", "ADVISORY", "CONTRACT",
    "ANALYSIS", "INVENTORY", "SBOM_SCAN", "COLLECTION_RUN",
    "DATA_SOURCE", "EVIDENCE_MONITOR", "EVIDENCE_SOURCE", "EVIDENCE_REVIEW", "SERVICE_IDENTITY",
})


def _attributed_evidence(inventory, resources):
    """Keep evidence selection in SQL so old history cannot expand Python lists."""
    release_ids = {r["id"] for r in resources
                   if isinstance(r, dict) and r.get("type") == "release_artifact"
                   and isinstance(r.get("id"), str) and 0 < len(r["id"]) <= MAX_ID_LENGTH}
    return {
        "inventory": [inventory.id],
        "analysis": select(Analysis.id).where(Analysis.snapshot_id == inventory.id),
        "contract": select(RecoveryContract.id).where(RecoveryContract.snapshot_id == inventory.id),
        "evidence_monitor": select(EvidenceMonitor.id).join(Analysis).where(Analysis.snapshot_id == inventory.id),
        "sbom_scan": select(SbomScan.id).where(SbomScan.target.in_(sorted(release_ids))),
        # F-A: collection_run evidence is the promoting run(s) of this
        # inventory (CollectionRun.inventory_id, set at promotion);
        # evidence_review evidence is the reviews whose comparison
        # snapshot is this inventory (EvidenceReview
        # .comparison_snapshot_id, set at review creation). Both are
        # fixed FK lookups, as Increment 1 did for the other kinds.
        "collection_run": select(CollectionRun.id).where(CollectionRun.inventory_id == inventory.id),
        "evidence_review": select(EvidenceReview.id).where(
            EvidenceReview.comparison_snapshot_id == inventory.id),
    }


def _endpoint_ids(rows, kind):
    return sorted({row.source_id for row in rows if row.source_type == kind}
                  | {row.target_id for row in rows if row.target_type == kind})


def _backing_rows(db, statement):
    rows = db.execute(statement.limit(MAX_BACKING_ROWS + 1)).all()
    if len(rows) > MAX_BACKING_ROWS:
        raise GraphLimitError("Security graph exceeds the backing record limit")
    return rows


def _read_edges(db, *conditions):
    rows = db.scalars(
        select(DomainRelationship).where(
            DomainRelationship.workspace_id == WORKSPACE_ID,
            *conditions,
        ).options(load_only(
            DomainRelationship.id, DomainRelationship.source_type, DomainRelationship.source_id,
            DomainRelationship.target_type, DomainRelationship.target_id, DomainRelationship.rel_type,
            DomainRelationship.status, DomainRelationship.producer, DomainRelationship.producer_ref,
            DomainRelationship.evidence_kind, DomainRelationship.evidence_id,
            DomainRelationship.created_at, DomainRelationship.last_verified_at,
            DomainRelationship.stale_after_seconds,
        )).order_by(DomainRelationship.id).limit(MAX_EDGES + 1)
    ).all()
    if len(rows) > MAX_EDGES:
        raise GraphLimitError(f"Security graph exceeds the {MAX_EDGES}-edge limit")
    return rows


def _cross_domain_node(backing, key):
    entity_type, entity_id = key
    node = None
    try:
        if entity_type == "CONTRACT":
            row = backing.get("CONTRACT", {}).get(entity_id)
            if row is not None:
                node = {"type": "CONTRACT", "id": _redacted_id(entity_id),
                        "kind": "contract", "label": _label(row.name),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"version": row.version}}
        elif entity_type == "ANALYSIS":
            row = backing.get("ANALYSIS", {}).get(entity_id)
            if row is not None:
                node = {"type": "ANALYSIS", "id": _redacted_id(entity_id),
                        "kind": "analysis", "label": _label(row.label) or _label(row.status),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"status": row.status}}
        elif entity_type == "INVENTORY":
            row = backing.get("INVENTORY", {}).get(entity_id)
            if row is not None:
                node = {"type": "INVENTORY", "id": _redacted_id(entity_id),
                        "kind": "inventory", "label": _label(row.name),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"source": row.source, "collected_at": _label(row.collected_at)}}
        elif entity_type == "SBOM_SCAN":
            row = backing.get("SBOM_SCAN", {}).get(entity_id)
            if row is not None:
                node = {"type": "SBOM_SCAN", "id": _redacted_id(entity_id),
                        "kind": "sbom_scan", "label": _label(row.target),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"tool": row.tool, "status": row.status,
                                       "correction_notice": row.corrected}}
        elif entity_type == "COMPONENT":
            comp = backing.get("COMPONENT", {}).get(entity_id)
            if comp is not None:
                node = {"type": "COMPONENT", "id": _redacted_id(entity_id),
                        "kind": _label(comp.ecosystem), "label": _label(comp.name),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"name": _label(comp.name), "version": _label(comp.version),
                                       "ecosystem": _label(comp.ecosystem), "purl": _label(comp.purl)}}
        elif entity_type == "ADVISORY":
            finding = backing.get("ADVISORY", {}).get(entity_id)
            if finding is not None:
                node = {"type": "ADVISORY", "id": _redacted_id(entity_id),
                        "kind": entity_id.split("-", 1)[0], "label": _label(entity_id),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"severity": finding.severity,
                                       "fixed_version": _label(finding.fixed_version)}}
        elif entity_type == "COLLECTION_RUN":
            row = backing.get("COLLECTION_RUN", {}).get(entity_id)
            if row is not None:
                node = {"type": "COLLECTION_RUN", "id": _redacted_id(entity_id),
                        "kind": "collection_run", "label": _label(row.status),
                        "source_record_id": _redacted_id(entity_id),
                        "attributes": {"status": row.status, "discovered": row.discovered,
                                       "new": row.new_count, "changed": row.changed_count,
                                       "removed": row.removed_count}}
        elif entity_type == "DATA_SOURCE":
            row = backing.get(entity_type, {}).get(entity_id)
            if row is not None:
                node = {"type": entity_type, "id": _redacted_id(entity_id), "kind": _label(row.kind),
                        "label": _label(row.name), "source_record_id": _redacted_id(entity_id),
                        "attributes": {"status": _label(row.status), "enabled": row.enabled}}
        elif entity_type == "EVIDENCE_SOURCE":
            row = backing.get(entity_type, {}).get(entity_id)
            if row is not None:
                node = {"type": entity_type, "id": _redacted_id(entity_id), "kind": "evidence_source",
                        "label": _label(row.name), "source_record_id": _redacted_id(entity_id),
                        "attributes": {"latest_sequence": row.latest_sequence}}
        elif entity_type in ("EVIDENCE_REVIEW", "EVIDENCE_MONITOR"):
            row = backing.get(entity_type, {}).get(entity_id)
            if row is not None:
                node = {"type": entity_type, "id": _redacted_id(entity_id), "kind": entity_type.lower(),
                        "label": None, "source_record_id": _redacted_id(entity_id),
                        "attributes": dict(row._mapping)}
                node["attributes"].pop("id")
    except (KeyError, TypeError, AttributeError):
        # F3, same rule as the payload loops: a malformed backing row
        # is skipped and the edge that needs it counts unresolved.
        return None
    return node


def _edge_record(row, classification, now):
    source = (row.source_type, row.source_id)
    target = (row.target_type, row.target_id)
    edge = {
        "id": row.id, "type": row.rel_type,
        "source": {"type": source[0], "id": _redacted_id(source[1])},
        "target": {"type": target[0], "id": _redacted_id(target[1])},
        "status": row.status,
        "freshness": edge_freshness(row, now),
        "provenance": {
            "classification": classification,
            "producer": row.producer,
            "producer_ref": _redacted_id(row.producer_ref),
            "evidence_kind": row.evidence_kind,
            "evidence_id": _redacted_id(row.evidence_id),
            "first_recorded_at": iso(row.created_at),
            "last_verified_at": iso(row.last_verified_at),
        },
    }
    return edge


def begin_projection_read(db):
    """Give all projection queries one database snapshot."""
    if db.get_bind().dialect.name == "postgresql":
        db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
    else:
        # The SQLite driver's legacy transaction mode does not begin on SELECT.
        db.connection().exec_driver_sql("BEGIN")


def with_current_attribution(result):
    """Fingerprints the redacted projection; the original binding is unavailable."""
    encoder = json.JSONEncoder(sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    payload = {key: value for key, value in result.items() if key not in ("as_of", "attribution")}
    checksum = hashlib.sha256()
    for chunk in encoder.iterencode(payload):
        checksum.update(chunk.encode("utf-8"))
    result["attribution"] = {
        "binding": "current",
        "prior_binding": "unknown",
        "projection_sha256": checksum.hexdigest(),
    }
    return result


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
    # edges (evidence_kind inventory) plus analysis / contract /
    # evidence_monitor / sbom_scan / collection_run / evidence_review
    # edges whose evidence row references this inventory (see
    # _attributed_evidence). One fixed evidence-id set, exact
    # equality only; the MAX_EDGES cap applies before rows are materialized.
    evidence_ids = _attributed_evidence(inventory, resources)
    clauses = [and_(DomainRelationship.evidence_kind == kind,
                    DomainRelationship.evidence_id.in_(ids))
               for kind, ids in evidence_ids.items()]
    rows = _read_edges(db, or_(*clauses))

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
    public_ids = {}

    def _add_node(key, node):
        public_key = (key[0], node["id"])
        if public_ids.setdefault(public_key, key) != key:
            raise GraphLimitError("Security graph contains ambiguous redacted identifiers")
        if key not in nodes and len(nodes) >= MAX_NODES:
            raise GraphLimitError(f"Security graph exceeds the {MAX_NODES}-node limit")
        _charge(node)
        nodes[key] = node

    unprojectable = 0
    duplicate_node_records = 0
    for resource in resources:
        try:
            identity = canonical_resource_id(resource)
            if len(identity) > MAX_ID_LENGTH:
                unprojectable += 1
                continue
            observed_service = is_service_identity(identity, inventory.collector_kind)
            key = ("SERVICE_IDENTITY" if observed_service else "RESOURCE", identity)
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
            if observed_service:
                node = service_identity_node(identity, resource["name"], resource.get("properties"))
            else:
                attributes = network_node_attributes(identity, resource["type"], inventory.collector_kind,
                                                     resource.get("properties"))
                if attributes is not None:
                    node["attributes"] = attributes
        except (RelationshipError, KeyError, TypeError, AttributeError):
            # F3: one malformed record is skipped and counted, never a
            # 500 for the whole graph. GraphLimitError is a ValueError
            # and is not caught here.
            unprojectable += 1
            continue
        _add_node(key, node)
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
        _add_node(key, node)

    contracts = {row.id: row for row in _backing_rows(db, select(
        RecoveryContract.id, RecoveryContract.name, RecoveryContract.version).where(
        RecoveryContract.id.in_(_endpoint_ids(rows, "CONTRACT")),
        RecoveryContract.id.in_(evidence_ids["contract"])))}
    analyses = {row.id: row for row in _backing_rows(db, select(
        Analysis.id, Analysis.status, Analysis.summary["label"].as_string().label("label")).where(
        Analysis.id.in_(_endpoint_ids(rows, "ANALYSIS")),
        Analysis.id.in_(evidence_ids["analysis"])))}
    scans = {row.id: row for row in _backing_rows(db, select(
        SbomScan.id, SbomScan.target, SbomScan.tool, SbomScan.status,
        SbomScan.correction_notice.is_not(None).label("corrected")).where(
        SbomScan.id.in_(_endpoint_ids(rows, "SBOM_SCAN")),
        SbomScan.id.in_(evidence_ids["sbom_scan"])))}
    components = {}
    component_ids = set(_endpoint_ids(rows, "COMPONENT"))
    if component_ids:
        component_columns = select(
            SbomComponent.ecosystem, SbomComponent.name, SbomComponent.version, SbomComponent.purl)
        for comp in _backing_rows(db, component_columns.where(
                SbomComponent.scan_id.in_(evidence_ids["sbom_scan"])).order_by(SbomComponent.id)):
            try:
                key = canonical_component_id(comp.ecosystem, comp.name, comp.version, comp.purl)
            except RelationshipError:
                continue
            if key in component_ids:
                components.setdefault(key, comp)
    findings = {}
    advisory_ids = _endpoint_ids(rows, "ADVISORY")
    if advisory_ids:
        for finding in _backing_rows(db, select(
                VulnerabilityFinding.advisory_id, VulnerabilityFinding.severity,
                VulnerabilityFinding.fixed_version).where(
                VulnerabilityFinding.scan_id.in_(evidence_ids["sbom_scan"]),
                VulnerabilityFinding.advisory_id.in_(advisory_ids)).order_by(
                VulnerabilityFinding.scan_id, VulnerabilityFinding.created_at, VulnerabilityFinding.id)):
            findings.setdefault(finding.advisory_id, finding)
    inventories = {row.id: row for row in _backing_rows(db, select(
        Inventory.id, Inventory.name, Inventory.source,
        Inventory.payload["collected_at"].as_string().label("collected_at")).where(
        Inventory.id.in_(_endpoint_ids(rows, "INVENTORY"))))}
    runs = {row.id: row for row in _backing_rows(db, select(
        CollectionRun.id, CollectionRun.status, CollectionRun.discovered, CollectionRun.new_count,
        CollectionRun.changed_count, CollectionRun.removed_count).where(
        CollectionRun.id.in_(_endpoint_ids(rows, "COLLECTION_RUN"))))}

    monitors = {row.id: row for row in _backing_rows(db, select(
        EvidenceMonitor.id, EvidenceMonitor.enabled, EvidenceMonitor.revision).where(
        EvidenceMonitor.id.in_(_endpoint_ids(rows, "EVIDENCE_MONITOR")),
        EvidenceMonitor.id.in_(evidence_ids["evidence_monitor"])))}
    evidence_sources = {row.id: row for row in _backing_rows(db, select(
        EvidenceSource.id, EvidenceSource.name, EvidenceSource.latest_sequence).where(
        EvidenceSource.id.in_(_endpoint_ids(rows, "EVIDENCE_SOURCE"))))}
    # F-A: DATA_SOURCE and EVIDENCE_REVIEW backing rows, endpoint-only
    # like COLLECTION_RUN / INVENTORY / EVIDENCE_SOURCE (no second
    # filter — the edge's endpoint IS the row; see F-I for why the
    # double-filtered types differ).
    data_sources = {row.id: row for row in _backing_rows(db, select(
        DataSource.id, DataSource.kind, DataSource.name, DataSource.status,
        DataSource.enabled).where(
        DataSource.id.in_(_endpoint_ids(rows, "DATA_SOURCE"))))}
    reviews = {row.id: row for row in _backing_rows(db, select(
        EvidenceReview.id, EvidenceReview.contract_version).where(
        EvidenceReview.id.in_(_endpoint_ids(rows, "EVIDENCE_REVIEW"))))}
    backing = {"CONTRACT": contracts, "ANALYSIS": analyses, "INVENTORY": inventories,
               "SBOM_SCAN": scans, "COMPONENT": components, "ADVISORY": findings, "COLLECTION_RUN": runs,
               "EVIDENCE_MONITOR": monitors, "EVIDENCE_SOURCE": evidence_sources,
               "DATA_SOURCE": data_sources, "EVIDENCE_REVIEW": reviews}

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
        if entity_type in ("RESOURCE", "PRINCIPAL", "SERVICE_IDENTITY"):
            return None
        node = _cross_domain_node(backing, key)
        if node is None:
            return None
        _add_node(key, node)
        return node

    # Increment 2 (deviation — see classify_provenance): resolve the
    # promoting run's data source kind once per graph call. One
    # exact-equality lookup; None when the inventory has no promoting
    # run (a direct import has none — and no edges to classify).
    run_source_kind = db.scalar(select(DataSource.kind).join(
        CollectionRun, CollectionRun.source_id == DataSource.id).where(
        CollectionRun.inventory_id == inventory.id)
        .order_by(CollectionRun.created_at.desc(), CollectionRun.id.desc()).limit(1))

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
        edge = _edge_record(row, classify_provenance(
            row, inventory, run_source_kind=run_source_kind), now)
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

    return with_current_attribution({
        "schema_version": SCHEMA_VERSION,
        "scope": "saved_inventory_evidence",
        "inventory": {
            "id": inventory.id,
            "origin": inventory.source,
            "collected_at": _label(payload.get("collected_at")),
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
    })
