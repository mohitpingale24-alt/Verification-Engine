"""Vulnerability-to-resource exposure correlation over a saved inventory security graph.

P3 slice 1. Pure, read-only, bounded: takes one inventory security-graph
response (``security_graph`` schema version 6, scope
``"saved_inventory_evidence"``) and returns exposure findings. No DB
access, no I/O, no live AWS, no recomputation of any engine verdict, no
writes of any kind.

An exposure finding is a MODELLED correlation over stored evidence, along
exactly one three-edge chain of stored single-hop edges:

    ADVISORY --AFFECTS--> COMPONENT <--CONTAINS-- SBOM_SCAN <--HAS_SCAN-- RESOURCE

It states that a vulnerable component version is present in a scanned
release artifact. It never states that the vulnerability was reached,
exploited, or that any workload is compromised — there is no stored edge
linking a release to a workload, so workload exposure is always
``unknown``, never inferred. Design section 9 holds for this whole
module: no transitive DEPENDS_ON, no RELEASE -> WORKLOAD, no
ADVISORY -> CONTRACT / ANALYSIS, no COMPROMISED edge.

Chain rules (all decided here, none guessed):

* Only edges with status ``"active"`` form a chain. A superseded or
  invalidated chain edge breaks the chain; the edge is counted in
  ``coverage.excluded_chain_links`` with its status and reason, never
  silently dropped.
* A ``stale`` edge DOES form a chain (B6 rule: a stale edge is always
  reported, labelled stale, never silently dropped). The finding's
  freshness is ``"stale"`` when any chain edge is stale, else
  ``"fresh"``, and every chain edge's own freshness is recorded.
* Every chain edge must resolve to a node present in the response. An
  edge whose endpoint node is absent counts as an unresolved chain link;
  it forms no finding.
* Only a ``release_artifact`` resource is an affected resource. A
  HAS_SCAN edge from any other resource kind is counted, not a finding.
* Findings are deduplicated on (advisory, component, scan, release) and
  returned sorted by that tuple, so the output is deterministic.
* A finding never invents a severity or a fixed version: when the
  advisory node carries none, the finding carries ``None``.
"""

from __future__ import annotations

import hashlib

SUPPORTED_SCHEMA_VERSION = 6
SUPPORTED_SCOPE = "saved_inventory_evidence"

# The projection's own caps (security_graph.MAX_NODES / MAX_EDGES). A
# response larger than the projection can emit is rejected, not
# truncated — truncation would silently drop findings.
MAX_NODES = 2_000
MAX_EDGES = 4_000
MAX_FINDINGS = 500
MAX_LISTED_LINKS = 50

_RELEASE_KIND = "release_artifact"

# The closed domain of provenance classes (security_graph
# PROVENANCE_CLASSES). "assumption" is in the domain but no producer
# writes it and no edge in the store carries it; it is never returned
# here unless the input edge itself carries it. "unknown" is a
# query-time answer only — it means the input edge carried no
# classification, never a class written onto an edge.
_PROVENANCE_CLASSES = frozenset({
    "observed", "imported_declaration", "derived_fact", "assumption", "unknown",
})

MODELED_STATEMENT = (
    "Modeled correlation over stored evidence — not an observed compromise. "
    "The vulnerable component version is present in the scanned release "
    "artifact; this finding does not state that the vulnerability was "
    "reached, exploited, or that any workload is compromised."
)

ASSUMPTIONS = (
    "The component version recorded in the scan is the version present "
    "in the scanned release artifact.",
    "Exposure means presence in the scanned artifact, not reachability "
    "or exploitability of the vulnerability in any running workload.",
    "No workload is named: no stored edge links a release to a workload.",
    "A finding is a modeled correlation over stored evidence, not an "
    "observed compromise.",
)

_WORKLOAD_UNKNOWN = {
    "missing_link": "release -> workload",
    "reason": "No stored edge links this release to a workload; the "
              "release's blast radius on workloads cannot be determined "
              "from stored evidence.",
    "would_need": "CONTAINS or DEPENDS_ON edge from a workload to this release",
}


class ExposureError(ValueError):
    """The graph response cannot be correlated as an exposure input."""


class ExposureLimitError(ExposureError):
    """The correlation exceeds its bound; nothing partial is returned."""


def _finding_id(advisory_id: str, component_id: str, scan_id: str, release_id: str) -> str:
    material = "|".join(("exposure", advisory_id, component_id, scan_id, release_id))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _node_key(node: dict) -> tuple | None:
    node_type = node.get("type")
    node_id = node.get("id")
    if not isinstance(node_type, str) or not isinstance(node_id, str):
        return None
    return (node_type, node_id)


def _edge_endpoints(edge: dict) -> tuple | None:
    source = edge.get("source")
    target = edge.get("target")
    if not isinstance(source, dict) or not isinstance(target, dict):
        return None
    source_key = _node_key(source)
    target_key = _node_key(target)
    if source_key is None or target_key is None:
        return None
    return source_key, target_key


def _provenance_classification(edge: dict) -> str:
    provenance = edge.get("provenance")
    if not isinstance(provenance, dict):
        return "unknown"
    classification = provenance.get("classification")
    if classification in _PROVENANCE_CLASSES:
        return classification
    return "unknown"


def _evidence_id(edge: dict):
    provenance = edge.get("provenance")
    if isinstance(provenance, dict):
        return provenance.get("evidence_id")
    return None


def correlate_exposure(graph: dict) -> dict:
    """Correlate vulnerability exposure over one inventory graph response.

    Raises ExposureError on a response that is not a supported inventory
    graph (wrong schema version or scope, malformed nodes/edges lists),
    and ExposureLimitError when the correlation would exceed its bounds.
    Malformed individual records inside the lists are skipped and
    counted (one bad record never fails the whole correlation), exactly
    as the projection itself treats a malformed record.
    """
    if not isinstance(graph, dict):
        raise ExposureError("Exposure correlation needs an inventory security-graph response object")
    if graph.get("schema_version") != SUPPORTED_SCHEMA_VERSION:
        raise ExposureError(
            f"Unsupported security-graph schema version: {graph.get('schema_version')!r} "
            f"(this correlator supports {SUPPORTED_SCHEMA_VERSION})")
    if graph.get("scope") != SUPPORTED_SCOPE:
        raise ExposureError(
            f"Unsupported security-graph scope: {graph.get('scope')!r} "
            f"(this correlator takes an inventory security graph, scope "
            f"{SUPPORTED_SCOPE!r})")
    nodes_in = graph.get("nodes")
    edges_in = graph.get("edges")
    if not isinstance(nodes_in, list) or not isinstance(edges_in, list):
        raise ExposureError("Inventory security-graph response needs list 'nodes' and 'edges'")
    if len(nodes_in) > MAX_NODES or len(edges_in) > MAX_EDGES:
        raise ExposureLimitError("Inventory security-graph response exceeds the correlation bounds")

    inventory = graph.get("inventory") if isinstance(graph.get("inventory"), dict) else {}

    nodes: dict[tuple, dict] = {}
    unparsable = 0
    duplicates = 0
    for raw in nodes_in:
        if not isinstance(raw, dict):
            unparsable += 1
            continue
        key = _node_key(raw)
        if key is None:
            unparsable += 1
            continue
        if key in nodes:
            duplicates += 1
            continue
        nodes[key] = raw

    # Chain edges, bucketed by role. An edge only counts for its role
    # when its endpoints have the exact types the allowed triples give.
    affects: list[dict] = []
    contains: list[dict] = []
    has_scan: list[dict] = []
    excluded: list[dict] = []
    non_release_has_scan = 0
    for raw in edges_in:
        if not isinstance(raw, dict):
            unparsable += 1
            continue
        endpoints = _edge_endpoints(raw)
        if endpoints is None or not isinstance(raw.get("type"), str):
            unparsable += 1
            continue
        (source_key, target_key) = endpoints
        rel_type = raw["type"]
        role = None
        if rel_type == "AFFECTS" and source_key[0] == "ADVISORY" and target_key[0] == "COMPONENT":
            role = "affects"
        elif rel_type == "CONTAINS" and source_key[0] == "SBOM_SCAN" and target_key[0] == "COMPONENT":
            role = "contains"
        elif rel_type == "HAS_SCAN" and source_key[0] == "RESOURCE" and target_key[0] == "SBOM_SCAN":
            role = "has_scan"
        if role is None:
            continue
        if raw.get("status") != "active":
            excluded.append({
                "edge_id": raw.get("id"),
                "rel_type": rel_type,
                "status": raw.get("status"),
                "reason": "Only active edges form an exposure chain; a "
                          f"{raw.get('status')} edge is historical, not current evidence.",
            })
            continue
        if role == "affects":
            affects.append(raw)
        elif role == "contains":
            contains.append(raw)
        else:
            # A HAS_SCAN from a non-release resource is not exposure of
            # a release artifact; it is counted, never a finding.
            source_node = nodes.get(source_key)
            if not isinstance(source_node, dict) or source_node.get("kind") != _RELEASE_KIND:
                non_release_has_scan += 1
                continue
            has_scan.append(raw)

    # Index the CONTAINS and HAS_SCAN legs by their shared node so each
    # AFFECTS edge fans out over real chains only.
    scans_for_component: dict[tuple, list[dict]] = {}
    for edge in contains:
        _, target_key = _edge_endpoints(edge)
        scans_for_component.setdefault(target_key, []).append(edge)
    releases_for_scan: dict[tuple, list[dict]] = {}
    for edge in has_scan:
        source_key, target_key = _edge_endpoints(edge)
        releases_for_scan.setdefault(target_key, []).append(edge)

    findings_by_key: dict[tuple, dict] = {}
    unresolved: list[dict] = []

    def _unresolved(edge, role, reason):
        unresolved.append({
            "edge_id": edge.get("id"),
            "rel_type": edge.get("type"),
            "role": role,
            "reason": reason,
        })

    for affects_edge in affects:
        (advisory_key, component_key) = _edge_endpoints(affects_edge)
        advisory_node = nodes.get(advisory_key)
        component_node = nodes.get(component_key)
        if not isinstance(advisory_node, dict):
            _unresolved(affects_edge, "affects",
                        "Advisory node absent from the response; the edge cannot be correlated.")
            continue
        if not isinstance(component_node, dict):
            _unresolved(affects_edge, "affects",
                        "Component node absent from the response; the edge cannot be correlated.")
            continue
        for contains_edge in scans_for_component.get(component_key, []):
            (scan_key, _) = _edge_endpoints(contains_edge)
            scan_node = nodes.get(scan_key)
            if not isinstance(scan_node, dict):
                _unresolved(contains_edge, "contains",
                            "Scan node absent from the response; the edge cannot be correlated.")
                continue
            for has_scan_edge in releases_for_scan.get(scan_key, []):
                (release_key, _) = _edge_endpoints(has_scan_edge)
                release_node = nodes.get(release_key)
                if not isinstance(release_node, dict):
                    _unresolved(has_scan_edge, "has_scan",
                                "Release node absent from the response; the edge cannot be correlated.")
                    continue
                chain_key = (advisory_key[1], component_key[1], scan_key[1], release_key[1])
                if chain_key in findings_by_key:
                    continue
                chain = (affects_edge, contains_edge, has_scan_edge)
                freshness = "stale" if any(
                    edge.get("freshness") == "stale" for edge in chain) else "fresh"
                advisory_attrs = advisory_node.get("attributes") or {}
                component_attrs = component_node.get("attributes") or {}
                if not isinstance(advisory_attrs, dict):
                    advisory_attrs = {}
                if not isinstance(component_attrs, dict):
                    component_attrs = {}
                findings_by_key[chain_key] = {
                    "id": _finding_id(*chain_key),
                    "affected_resource": {
                        "type": "RESOURCE",
                        "id": release_key[1],
                        "kind": release_node.get("kind"),
                        "label": release_node.get("label"),
                    },
                    "vulnerability": {
                        "advisory_id": advisory_key[1],
                        "severity": advisory_attrs.get("severity"),
                        "fixed_version": advisory_attrs.get("fixed_version"),
                        "component": {
                            "id": component_key[1],
                            "name": component_attrs.get("name"),
                            "version": component_attrs.get("version"),
                            "ecosystem": component_attrs.get("ecosystem"),
                            "purl": component_attrs.get("purl"),
                        },
                    },
                    "evidence": {
                        "edge_ids": [edge.get("id") for edge in chain],
                        "evidence_ids": [_evidence_id(edge) for edge in chain],
                        "scan_id": scan_key[1],
                        "advisory_node_id": advisory_key[1],
                        "component_node_id": component_key[1],
                        "release_node_id": release_key[1],
                    },
                    "freshness": freshness,
                    "edge_freshness": {
                        "affects": affects_edge.get("freshness"),
                        "contains": contains_edge.get("freshness"),
                        "has_scan": has_scan_edge.get("freshness"),
                    },
                    "provenance": {
                        "affects": _provenance_classification(affects_edge),
                        "contains": _provenance_classification(contains_edge),
                        "has_scan": _provenance_classification(has_scan_edge),
                    },
                    "assumptions": list(ASSUMPTIONS),
                    "unknown": [dict(_WORKLOAD_UNKNOWN)],
                    "statement": MODELED_STATEMENT,
                }

    if len(findings_by_key) > MAX_FINDINGS:
        raise ExposureLimitError(
            f"Exposure correlation found {len(findings_by_key)} findings, "
            f"above the {MAX_FINDINGS} bound; nothing partial is returned")

    findings = [findings_by_key[key] for key in sorted(findings_by_key)]

    return {
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "scope": "vulnerability_exposure",
        "inventory": {
            "id": inventory.get("id"),
            "collected_at": inventory.get("collected_at"),
        },
        "as_of": graph.get("as_of"),
        "findings": findings,
        "coverage": {
            "advisories_seen": sum(1 for key in nodes if key[0] == "ADVISORY"),
            "components_seen": sum(1 for key in nodes if key[0] == "COMPONENT"),
            "scans_seen": sum(1 for key in nodes if key[0] == "SBOM_SCAN"),
            "releases_seen": sum(
                1 for key, node in nodes.items()
                if key[0] == "RESOURCE" and node.get("kind") == _RELEASE_KIND),
            "affects_edges": len(affects),
            "contains_edges": len(contains),
            "has_scan_edges": len(has_scan),
            "findings": len(findings),
            "releases_with_unknown_workload": len(
                {finding["affected_resource"]["id"] for finding in findings}),
            "excluded_chain_links": len(excluded),
            "non_release_has_scan_edges": non_release_has_scan,
            "unresolved_chain_links": len(unresolved),
            "unparsable_items": unparsable,
            "duplicate_node_records": duplicates,
        },
        "excluded_chain_links": excluded[:MAX_LISTED_LINKS],
        "excluded_chain_links_truncated": len(excluded) > MAX_LISTED_LINKS,
        "unresolved_chain_links": unresolved[:MAX_LISTED_LINKS],
        "unresolved_chain_links_truncated": len(unresolved) > MAX_LISTED_LINKS,
        "assumptions": list(ASSUMPTIONS),
        "verification_scope": {
            "checked": [
                "Stored edges in this inventory graph response only.",
                "Single-hop chain: ADVISORY -AFFECTS-> COMPONENT "
                "<-CONTAINS- SBOM_SCAN <-HAS_SCAN- RESOURCE (release_artifact).",
                "Active edges only; a stale edge forms a finding labelled stale (B6).",
            ],
            "not_checked": [
                "Reachability of the vulnerable component in any running workload.",
                "Exploitability of the advisory.",
                "Workload exposure — no stored release -> workload edge exists.",
                "Live AWS state; no live collection was performed.",
                "Engine verdicts (recoverability, hardening, certificates) — not recomputed.",
            ],
            "graph": {
                "schema_version": graph.get("schema_version"),
                "scope": graph.get("scope"),
                "inventory_id": inventory.get("id"),
                "as_of": graph.get("as_of"),
            },
        },
    }
