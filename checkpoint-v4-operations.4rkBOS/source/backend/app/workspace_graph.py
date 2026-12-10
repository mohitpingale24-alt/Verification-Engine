"""Read-only graph projections over stored workspace relationships."""

from collections import Counter, defaultdict
from types import SimpleNamespace

from sqlalchemy import Text, and_, case, cast, func, or_, select, tuple_

from . import security_graph as graph
from .database import (
    AdvisoryCache, Analysis, CollectedResource, CollectionRun, DataSource,
    DomainRelationship as Edge, EvidenceMonitor, EvidenceReview, EvidenceSource, Inventory,
    RecoveryContract, SbomComponent, SbomScan, VulnerabilityFinding, iso,
)
from .relationships import (
    ENTITY_TYPES, _AFFECTED_BUCKETS, _EVIDENCE_MODELS, _IMPLIED_NEIGHBOURS,
    RelationshipError, _bucket_for, canonical_id, canonical_resource_id, is_service_identity,
)

MAX_SNAPSHOT_CHARS = 4 * 1024 * 1024
WORKLOAD_KINDS = frozenset({"ec2_instance", "ebs_volume", "container"})

# Project scalar fields only. Large bodies, secrets, logs and configuration
# remain deferred throughout the relationship and backing-record reads.
_NODE_QUERIES = {
    "INVENTORY": select(Inventory.id, Inventory.name, Inventory.source,
                        Inventory.payload["collected_at"].as_string().label("collected_at")),
    "CONTRACT": select(RecoveryContract.id, RecoveryContract.name, RecoveryContract.version,
                       RecoveryContract.snapshot_id),
    "ANALYSIS": select(Analysis.id, Analysis.status, Analysis.snapshot_id,
                       Analysis.summary["label"].as_string().label("label")),
    "SBOM_SCAN": select(SbomScan.id, SbomScan.target, SbomScan.tool, SbomScan.status,
                        SbomScan.correction_notice.is_not(None).label("corrected")),
    "COLLECTION_RUN": select(CollectionRun.id, CollectionRun.status, CollectionRun.discovered,
                             CollectionRun.new_count, CollectionRun.changed_count,
                             CollectionRun.removed_count, CollectionRun.inventory_id,
                             CollectionRun.source_id),
    "DATA_SOURCE": select(DataSource.id, DataSource.kind, DataSource.name, DataSource.status,
                          DataSource.enabled),
    "EVIDENCE_MONITOR": select(EvidenceMonitor.id, EvidenceMonitor.enabled, EvidenceMonitor.revision),
    "EVIDENCE_SOURCE": select(EvidenceSource.id, EvidenceSource.name, EvidenceSource.latest_sequence),
    "EVIDENCE_REVIEW": select(EvidenceReview.id, EvidenceReview.contract_version),
}


def _valid_evidence(db, rows):
    groups = defaultdict(set)
    for row in rows:
        groups[row.evidence_kind].add(row.evidence_id)
    existing = set()
    for kind, ids in groups.items():
        model = _EVIDENCE_MODELS.get(kind)
        if model is not None:
            rows = graph._backing_rows(db, select(model.id).where(model.id.in_(sorted(ids))))
            existing.update((kind, row.id) for row in rows)
    return existing


def _component_records(db, keys):
    if not keys:
        return {}
    component_id = func.coalesce(
        func.nullif(func.trim(SbomComponent.purl), ""),
        "pkg:" + func.lower(func.trim(SbomComponent.ecosystem)) + "/" +
        SbomComponent.name + "@" + SbomComponent.version,
    )
    records = {}
    for row in graph._backing_rows(db, select(
            component_id.label("canonical_id"), SbomComponent.name, SbomComponent.ecosystem,
            SbomComponent.version, SbomComponent.purl).where(component_id.in_(sorted(keys)))
            .order_by(SbomComponent.created_at.desc(), SbomComponent.id.desc())):
        records.setdefault(row.canonical_id, row)
    return records


def _advisory_records(db, keys, rows):
    if not keys:
        return {}
    pairs = {(row.evidence_id, row.source_id) for row in rows
             if row.evidence_kind == "sbom_scan" and row.source_type == "ADVISORY"}
    values = defaultdict(set)
    if pairs:
        for row in graph._backing_rows(db, select(
                VulnerabilityFinding.advisory_id, VulnerabilityFinding.severity,
                VulnerabilityFinding.fixed_version).where(tuple_(
                VulnerabilityFinding.scan_id, VulnerabilityFinding.advisory_id).in_(sorted(pairs)))):
            values[row.advisory_id].add((row.severity, row.fixed_version))
    known = set(values)
    for model in (AdvisoryCache, VulnerabilityFinding):
        known.update(row.advisory_id for row in graph._backing_rows(
            db, select(model.advisory_id).distinct().where(model.advisory_id.in_(sorted(keys - known)))))
    result = {}
    for identity in known:
        observed = values.get(identity, set())
        severity, fixed = next(iter(observed)) if len(observed) == 1 else (None, None)
        result[identity] = SimpleNamespace(severity=severity, fixed_version=fixed)
    return result


def _snapshot_nodes(db, ids, wanted):
    if not ids or not wanted:
        return {}
    metadata = graph._backing_rows(db, select(
        Inventory.id, func.length(cast(Inventory.payload, Text)).label("size")).where(
        Inventory.id.in_(sorted(ids))).order_by(Inventory.created_at.asc(), Inventory.id.asc()))
    if sum(row.size or 0 for row in metadata) > MAX_SNAPSHOT_CHARS:
        raise graph.GraphLimitError("Security graph exceeds the inventory evidence read limit")
    nodes = {}
    payloads = select(Inventory.payload, Inventory.collector_kind).where(Inventory.id.in_([row.id for row in metadata])).order_by(
        Inventory.created_at.asc(), Inventory.id.asc())
    for payload, collector_kind in db.execute(payloads).yield_per(1):
        if not isinstance(payload, dict):
            continue
        resources = payload.get("resources")
        principals = payload.get("principals")
        for resource in resources if isinstance(resources, list) else ():
            if not isinstance(resource, dict):
                continue
            try:
                identity = canonical_resource_id(resource)
            except RelationshipError:
                continue
            observed_service = is_service_identity(identity, collector_kind)
            key = ("SERVICE_IDENTITY" if observed_service else "RESOURCE", identity)
            if key in wanted and isinstance(resource.get("id"), str) and isinstance(resource.get("type"), str):
                if observed_service:
                    nodes[key] = graph.service_identity_node(identity, resource.get("name"),
                                                             resource.get("properties"))
                else:
                    nodes[key] = _node(key, resource["type"], resource.get("name"), resource["id"])
                    attributes = graph.network_node_attributes(identity, resource["type"],
                                                               collector_kind, resource.get("properties"))
                    if attributes is not None:
                        nodes[key]["attributes"] = attributes
        for principal in principals if isinstance(principals, list) else ():
            if isinstance(principal, dict) and isinstance(principal.get("arn"), str):
                key = ("PRINCIPAL", principal["arn"])
                if key in wanted:
                    nodes[key] = _node(key, "principal", principal.get("name"), key[1])
    return nodes


def _node(key, kind, label, record_id):
    return {"type": key[0], "id": graph._redacted_id(key[1]), "kind": graph._label(kind),
            "label": graph._label(label), "source_record_id": graph._redacted_id(record_id)}


def _collected_nodes(db, keys):
    pairs = set()
    for _, identity in keys:
        kind, separator, external = identity.removeprefix("local://").partition("/")
        if separator and external:
            pairs.update(((kind, external), (kind, identity)))
    nodes = {}
    if not pairs:
        return nodes
    for row in graph._backing_rows(db, select(
            CollectedResource.id, CollectedResource.kind, CollectedResource.external_id,
            CollectedResource.name, DataSource.kind.label("collector_kind"),
            case((and_(DataSource.kind.in_(("mac_service_identity", "mac_listeners",
                                           "mac_interfaces", "mac_docker_network")),
                       func.length(cast(CollectedResource.details, Text)) <= 8_192),
                  CollectedResource.details)).label("projected_details")
            ).join(DataSource, CollectedResource.source_id == DataSource.id)
            .where(CollectedResource.last_change != "removed",
            tuple_(CollectedResource.kind, CollectedResource.external_id).in_(sorted(pairs)))
            .order_by(CollectedResource.last_seen_at.desc(), CollectedResource.id.desc())):
        identity = canonical_resource_id(row.kind, row.external_id)
        observed_service = is_service_identity(identity, row.collector_kind)
        key = ("SERVICE_IDENTITY" if observed_service else "RESOURCE", identity)
        if key in keys and key not in nodes:
            if observed_service:
                nodes[key] = graph.service_identity_node(identity, row.name, row.projected_details)
            else:
                nodes[key] = _node(key, row.kind, row.name, row.external_id)
                attributes = graph.network_node_attributes(identity, row.kind, row.collector_kind,
                                                           row.projected_details)
                if attributes is not None:
                    nodes[key]["attributes"] = attributes
    return nodes


def _load_node_evidence(db, keys, evidence, rows):
    ids = defaultdict(set)
    for kind, identity in keys:
        ids[kind].add(identity)

    backing = {kind: {row.id: row for row in graph._backing_rows(
        db, statement.where(statement.selected_columns.id.in_(sorted(ids[kind]))))}
        for kind, statement in _NODE_QUERIES.items() if ids[kind]}
    backing["COMPONENT"] = _component_records(db, ids["COMPONENT"])
    backing["ADVISORY"] = _advisory_records(db, ids["ADVISORY"], rows)
    matching_snapshots = {identity for kind, identity in evidence if kind == "inventory"} | ids["INVENTORY"]
    for kind in ("ANALYSIS", "CONTRACT"):
        records = backing.get(kind, {})
        matching_snapshots.update(record.snapshot_id for record in records.values())
    matching_snapshots.update(record.inventory_id for record in backing.get("COLLECTION_RUN", {}).values()
                              if record.inventory_id)
    wanted = {key for key in keys if key[0] in ("RESOURCE", "PRINCIPAL", "SERVICE_IDENTITY")}
    saved = _snapshot_nodes(db, matching_snapshots, wanted)
    saved.update(_collected_nodes(db, {
        key for key in wanted - saved.keys() if key[0] in ("RESOURCE", "SERVICE_IDENTITY")
    }))
    for scan in backing.get("SBOM_SCAN", {}).values():
        if not scan.target:
            continue
        try:
            key = ("RESOURCE", canonical_resource_id("release_artifact", scan.target))
        except RelationshipError:
            continue
        if key in wanted and key not in saved:
            saved[key] = _node(key, "release_artifact", scan.target, scan.target)
            saved[key]["attributes"] = {"evidence": "scan_target"}
    return backing, saved


def _classifications(db, rows):
    inventory_ids = {row.evidence_id for row in rows if row.evidence_kind == "inventory"}
    kinds = {}
    if inventory_ids:
        links = select(CollectionRun.inventory_id, DataSource.kind).join(
            DataSource, DataSource.id == CollectionRun.source_id).where(
            CollectionRun.inventory_id.in_(sorted(inventory_ids))).order_by(
            CollectionRun.created_at.desc(), CollectionRun.id.desc())
        for link in graph._backing_rows(db, links):
            kinds.setdefault(link.inventory_id, link.kind)
    run_ids = {row.evidence_id for row in rows if row.evidence_kind == "collection_run"}
    run_kinds = {row.id: row.kind for row in graph._backing_rows(db, select(
        CollectionRun.id, DataSource.kind).join(DataSource, DataSource.id == CollectionRun.source_id)
        .where(CollectionRun.id.in_(sorted(run_ids))))} if run_ids else {}
    result = {}
    for row in rows:
        if row.producer in graph._DERIVED_PRODUCERS:
            classification = "derived_fact"
        elif row.evidence_kind == "inventory" and row.evidence_id in kinds:
            classification = ("imported_declaration" if kinds[row.evidence_id] in graph.FILE_IMPORT_KINDS
                              else "observed")
        elif row.producer == "collection_persistence" and row.evidence_id in run_kinds:
            classification = ("imported_declaration" if run_kinds[row.evidence_id] in graph.FILE_IMPORT_KINDS
                              else "observed")
        else:
            classification = "unknown"
        result[row.id] = classification
    return result


def project(db, rows, *, now, root=None):
    """Project relationship endpoints with available evidence and account for missing rows."""
    evidence = _valid_evidence(db, rows)
    valid = [row for row in rows if (row.evidence_kind, row.evidence_id) in evidence]
    keys = {(kind, identity) for row in valid for kind, identity in (
        (row.source_type, row.source_id), (row.target_type, row.target_id))}
    if root:
        keys.add(root)
    if len(keys) > graph.MAX_NODES:
        raise graph.GraphLimitError(f"Security graph exceeds the {graph.MAX_NODES}-node limit")
    backing, saved = _load_node_evidence(db, keys, evidence, valid)
    classifications = _classifications(db, valid)
    budget = graph._ENVELOPE_OVERHEAD_BYTES

    def charge(record):
        nonlocal budget
        budget += graph._item_bytes(record) + graph._ITEM_OVERHEAD_BYTES
        if budget > graph.MAX_RESPONSE_BYTES:
            raise graph.GraphLimitError("Security graph exceeds the response size limit")

    nodes = {}
    public = set()
    for key in sorted(keys):
        node = saved.get(key) or graph._cross_domain_node(backing, key)
        if node is None:
            continue
        public_key = (key[0], node["id"])
        if public_key in public:
            raise graph.GraphLimitError("Security graph contains ambiguous redacted identifiers")
        charge(node)
        public.add(public_key)
        nodes[key] = node

    edges = []
    unresolved = 0
    for row in valid:
        if (row.source_type, row.source_id) not in nodes or (row.target_type, row.target_id) not in nodes:
            unresolved += 1
            continue
        edge = graph._edge_record(row, classifications[row.id], now)
        if root:
            edge["direction"] = "outgoing" if (row.source_type, row.source_id) == root else "incoming"
        charge(edge)
        edges.append(edge)
    return {
        "schema_version": graph.SCHEMA_VERSION, "as_of": iso(now), "nodes": list(nodes.values()), "edges": edges,
        "coverage": {
            "stored_relationships": len(rows), "projected_relationships": len(edges),
            "missing_evidence_relationships": len(rows) - len(valid),
            "unresolved_relationships": unresolved,
            "unknown_provenance_relationships": sum(
                item["provenance"]["classification"] == "unknown" for item in edges),
            "stored_by_evidence_kind": dict(sorted(Counter(row.evidence_kind for row in rows).items())),
            "nodes_by_type": dict(sorted(Counter(key[0] for key in nodes).items())),
        },
    }


def workspace_security_graph(db, *, now, status, evidence_kind):
    filters = []
    if status != "all":
        filters.append(Edge.status == status)
    if evidence_kind is not None:
        filters.append(Edge.evidence_kind == evidence_kind)
    return graph.with_current_attribution({**project(db, graph._read_edges(db, *filters), now=now),
            "scope": "workspace_relationship_evidence",
            "filters": {"status": status, "evidence_kind": evidence_kind}})


def entity_security_graph(db, entity_type, entity_id, *, now, kind=None):
    """Single-hop view of the stored evidence for a typed entity."""
    if entity_type not in ENTITY_TYPES:
        raise RelationshipError("Unsupported security graph entity type")
    try:
        identity = canonical_id(entity_type, entity_id, kind=kind)
    except RelationshipError:
        raise RelationshipError("Invalid identifier for this security graph entity type") from None
    if not identity or len(identity) > graph.MAX_ID_LENGTH:
        raise RelationshipError("Security graph entity identifier exceeds its limit")
    root = (entity_type, identity)
    rows = graph._read_edges(db, or_(
        and_(Edge.source_type == entity_type, Edge.source_id == identity),
        and_(Edge.target_type == entity_type, Edge.target_id == identity),
    ))
    result = project(db, rows, now=now, root=root)
    public = graph._redacted_id(identity)
    nodes = {(node["type"], node["id"]): node for node in result["nodes"]}
    root_node = nodes.get((entity_type, public))
    is_release = root_node is not None and root_node["kind"] == "release_artifact"
    affected = {bucket: set() for bucket in _AFFECTED_BUCKETS}
    neighbours = set()
    release_has_workload = False
    for edge in result["edges"]:
        incoming = edge["direction"] == "incoming"
        neighbour = edge["source"] if incoming else edge["target"]
        node_kind = nodes[neighbour["type"], neighbour["id"]]["kind"]
        if neighbour["type"] == "RESOURCE":
            bucket = "releases" if node_kind == "release_artifact" else (
                "workloads" if node_kind in WORKLOAD_KINDS else None)
        else:
            bucket = _bucket_for(neighbour["type"], neighbour["id"])
        if bucket == "workloads" and is_release:
            qualifies = incoming and edge["type"] in ("CONTAINS", "DEPENDS_ON") and edge["freshness"] == "fresh"
            if qualifies:
                release_has_workload = True
            else:
                bucket = None
        neighbours.add((neighbour["type"], edge["type"]))
        if bucket:
            affected[bucket].add(neighbour["id"])

    unknown = [
        {"missing_link": missing_link, "reason": "Evidence could not establish this relationship",
         "would_need": would_need}
        for neighbour_type, rel_type, missing_link, would_need in _IMPLIED_NEIGHBOURS.get(entity_type, ())
        if ((is_release and not release_has_workload) if missing_link == "release -> workload"
            else (neighbour_type, rel_type) not in neighbours)
    ]
    if entity_type in ("ADVISORY", "COMPONENT", "SBOM_SCAN") and not affected["workloads"]:
        unknown.append({"missing_link": "release -> workload",
                        "reason": "Evidence could not establish an affected workload",
                        "would_need": "CONTAINS or DEPENDS_ON edge from a workload to the release"})
    if entity_type == "ADVISORY" and not (affected["contracts"] or affected["analyses"]):
        unknown.append({"missing_link": "advisory -> contract/analysis",
                        "reason": "Evidence could not establish an affected assessment",
                        "would_need": "An evidenced release-to-workload and recovery contract relationship"})
    root_resolved = root_node is not None
    if not root_resolved:
        unknown.append({"missing_link": "entity record", "reason": "Could not resolve the entity in this graph",
                        "would_need": "A saved record with this canonical identity"})
    stale = any(edge["type"] == "AFFECTS" and edge["freshness"] == "stale" for edge in result["edges"])
    return graph.with_current_attribution({
        **result, "scope": "entity_relationship_evidence",
        "entity": {"type": entity_type, "id": public, "state": "resolved" if root_resolved else "unknown"},
        "affected": {bucket: sorted(ids) for bucket, ids in affected.items()},
        "unknown": unknown,
        **({"advisory_freshness": "stale"} if stale else {}),
    })
