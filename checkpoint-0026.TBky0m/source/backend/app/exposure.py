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

Slice 1b (Mohit's ruling; MacBook Addendum 322): the widening. When the
HAS_SCAN edge's resource is NOT a release artifact, follow EXACTLY ONE
stored CONTAINS edge from that scanned resource to a release artifact
and form the finding on that release:

    ADVISORY --AFFECTS--> COMPONENT <--CONTAINS-- SBOM_SCAN <--HAS_SCAN-- RESOURCE
        (scanned resource) --CONTAINS--> RESOURCE (release_artifact)

The followed hop is one typed hop, not traversal: general multi-hop
stays forbidden (Addendum 322). The extra edge is part of the chain —
it appears in the finding's evidence (chain edge ids), freshness (worst
of the whole chain, including the extra edge), and per-edge provenance —
and the finding labels the hop in ``followed_hop`` (the intermediate
resource and the CONTAINS edge), so it is never silently presented as
a direct scan of the release. Boundaries, all hard: exactly one extra
hop, exactly the CONTAINS type, from the scanned resource to a
release_artifact. No other edge types, no second hop, no workload hop —
the release -> workload leg stays unknown.

Slice 2 (Mohit's directive; Addendum 322's multi-hop ruling stands):
BOTH instance-level and release-level exposure, over the same chains.
A finding has a ``level``:

* ``"release"`` — the vulnerability is attributed to a release
  artifact. Attribution needs deployment evidence: a direct HAS_SCAN
  edge from the release itself, or one followed CONTAINS hop from a
  scanned resource to the release. A scan on an instance that merely
  sits near a release — no edge to it — is NOT release attribution.
* ``"instance"`` — the vulnerability is exposed on the scanned
  resource itself (whatever its kind). An instance finding is emitted
  exactly when release attribution cannot be established for that
  scanned resource's leg: the release leg is missing (``unknown``) or
  ambiguous (``ambiguous``). It stands on its own; it is never dropped
  because the release leg is missing. When attribution IS established,
  the finding is the release-level one — the same exposure is not
  reported twice at two levels for one leg.

Release attribution is recorded on every finding in
``release_attribution`` (status ``attributed`` / ``unknown`` /
``ambiguous``, the attributed releases, the candidates when ambiguous,
and the reason plus what would be needed). Ambiguity is fail-closed:
when the deployment evidence disagrees — two or more scanned resources
for one scan yield different release sets, or two or more releases
claim the same scan directly — no release is guessed; the instance
findings are preserved with the ambiguity stated, and the ambiguity is
also listed response-wide in ``ambiguous_attributions``.

Dedupe: the same (advisory, component, scan, affected) reached by two
paths is ONE finding — a direct path wins over a followed one, and any
further path is recorded in ``alternate_paths`` so the merge is
auditable. Ordering is deterministic (chain edges sorted by id).

Every finding is a DETECTED EXPOSURE over stored evidence — it is NOT
a verified modeled attack path, and it says so in its statement.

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
  HAS_SCAN edge from any other resource kind is a candidate for the
  slice-1b followed hop (exactly one CONTAINS edge from that resource
  to a release artifact); when no such edge exists the scan is counted
  in ``scanned_resources_without_release``, never a finding.
* A direct finding and a followed finding for the same
  (advisory, component, scan, release) are the same finding: the direct
  one wins, the followed one is not duplicated.
* Findings are deduplicated on (advisory, component, scan, release) and
  returned sorted by that tuple, so the output is deterministic.
* A finding never invents a severity or a fixed version: when the
  advisory node carries none, the finding carries ``None``.
"""

from __future__ import annotations

import hashlib

SUPPORTED_SCHEMA_VERSION = 7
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
    "Detected exposure over stored evidence — not an observed compromise "
    "and not a verified modeled attack path. The vulnerable component "
    "version is present in the scanned release artifact; this finding "
    "does not state that the vulnerability was reached, exploited, or "
    "that any workload is compromised."
)

ASSUMPTIONS = (
    "The component version recorded in the scan is the version present "
    "in the scanned release artifact.",
    "Exposure means presence in the scanned artifact, not reachability "
    "or exploitability of the vulnerability in any running workload.",
    "No workload is named: no stored edge links a release to a workload.",
    "A finding is a detected exposure over stored evidence, not an "
    "observed compromise and not a verified modeled attack path.",
)

# Instance-level wording (slice 3 fix — register: "instance findings
# say 'scanned release artifact'"). An instance finding's scanned
# resource is NOT a release artifact (it may be an EC2 instance), so
# the release wording would be a false claim. The instance variants
# name the scanned resource instead; the release variants above are
# unchanged and still apply to release-level findings.
MODELED_STATEMENT_INSTANCE = (
    "Detected exposure over stored evidence — not an observed compromise "
    "and not a verified modeled attack path. The vulnerable component "
    "version is present in the scanned resource; this finding does not "
    "state that the vulnerability was reached, exploited, or that any "
    "workload is compromised."
)

ASSUMPTIONS_INSTANCE = (
    "The component version recorded in the scan is the version present "
    "in the scanned resource.",
    "Exposure means presence in the scanned resource, not reachability "
    "or exploitability of the vulnerability in any running workload.",
    "No workload is named: no stored edge links a release to a workload.",
    "A finding is a detected exposure over stored evidence, not an "
    "observed compromise and not a verified modeled attack path.",
)

# Envelope-level wording: the envelope is response-wide (it may carry
# findings of both levels), so it names the scanned resource and states
# the release attribution as the release-level case, never as the only
# case.
ASSUMPTIONS_ENVELOPE = (
    "The component version recorded in the scan is the version present "
    "in the scanned resource (for a release-level finding, in the "
    "attributed release artifact).",
    "Exposure means presence in the scanned resource or the attributed "
    "release, not reachability or exploitability of the vulnerability "
    "in any running workload.",
    "No workload is named: no stored edge links a release to a workload.",
    "A finding is a detected exposure over stored evidence, not an "
    "observed compromise and not a verified modeled attack path.",
)

# Slice 1b: appended to a followed finding's assumptions only, naming
# the hop so the finding is never read as a direct scan of the release.
_FOLLOWED_HOP_ASSUMPTION = (
    "Followed hop: the scan ran against {intermediate_id}, which CONTAINS "
    "{release_id} (edge {edge_id}); the finding is formed on the release "
    "through this one stored hop, not as a direct scan of the release."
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


def _edge_sort_key(edge: dict) -> str:
    """Deterministic chain order, independent of response order."""
    value = edge.get("id")
    return value if isinstance(value, str) else ""


def _release_attribution(status, releases, *, candidates=None, reason=None, would_need=None):
    return {"status": status, "releases": sorted(releases),
            "candidates": sorted(candidates or []),
            "reason": reason, "would_need": would_need}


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
    # Slice 1b: HAS_SCAN edges from non-release resources (candidates
    # for the followed hop) and RESOURCE -> RESOURCE CONTAINS edges
    # (the followed hop itself). Classified in a separate pass below —
    # a CONTAINS edge only matters when its source is a scanned
    # resource, so it is not bucketed here.
    has_scan_scanned: list[dict] = []
    resource_contains: list[dict] = []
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
        elif rel_type == "CONTAINS" and source_key[0] == "RESOURCE" and target_key[0] == "RESOURCE":
            role = "resource_contains"
        if role is None:
            continue
        if role == "resource_contains":
            # Slice 1b: status is judged in the followed-hop pass, only
            # when the source is a scanned resource; an unrelated
            # CONTAINS edge is not a chain link of any kind.
            resource_contains.append(raw)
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
            # Slice 1b: a HAS_SCAN from a non-release resource is a
            # followed-hop candidate, not a finding on its own; it is
            # counted here and resolved in the followed-hop pass.
            source_node = nodes.get(source_key)
            if not isinstance(source_node, dict) or source_node.get("kind") != _RELEASE_KIND:
                non_release_has_scan += 1
                has_scan_scanned.append(raw)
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
    scanned_for_scan: dict[tuple, list[dict]] = {}
    for edge in has_scan_scanned:
        source_key, target_key = _edge_endpoints(edge)
        scanned_for_scan.setdefault(target_key, []).append(edge)

    findings_by_key: dict[tuple, dict] = {}
    unresolved: list[dict] = []

    def _unresolved(edge, role, reason):
        unresolved.append({
            "edge_id": edge.get("id"),
            "rel_type": edge.get("type"),
            "role": role,
            "reason": reason,
        })

    def _excluded(edge, reason):
        excluded.append({
            "edge_id": edge.get("id"),
            "rel_type": edge.get("type"),
            "status": edge.get("status"),
            "reason": reason,
        })

    # Slice 1b — followed-hop pass (once, before any finding is built,
    # so every classification is counted exactly once no matter how many
    # advisories share the scan). For each scanned non-release resource,
    # look at its RESOURCE -> RESOURCE CONTAINS edges: an active one to
    # a release artifact is a followed hop; a superseded / invalidated
    # one is excluded (counted, not followed); one to a non-release is
    # counted, not followed; one whose target node is absent is
    # unresolved. A scanned resource with no hop to a release is
    # counted, never a finding.
    followed_hops: dict[tuple, list[tuple]] = {}
    scanned_without_release: list[dict] = []
    contains_not_to_release = 0
    _seen_followed_edge: set = set()
    for scan_key, scanned_edges in scanned_for_scan.items():
        for scanned_edge in scanned_edges:
            (resource_key, _) = _edge_endpoints(scanned_edge)
            hop_key = (scan_key, resource_key)
            if hop_key in followed_hops or any(
                    entry["scan_id"] == scan_key[1] and entry["resource_id"] == resource_key[1]
                    for entry in scanned_without_release):
                continue
            found_hop = False
            for contains_edge in resource_contains:
                (source_key, target_key) = _edge_endpoints(contains_edge)
                if source_key != resource_key:
                    continue
                target_node = nodes.get(target_key)
                if not isinstance(target_node, dict):
                    if contains_edge.get("id") not in _seen_followed_edge:
                        _seen_followed_edge.add(contains_edge.get("id"))
                        _unresolved(contains_edge, "followed_contains",
                                    "Release node absent from the response; "
                                    "the followed hop cannot be correlated.")
                    continue
                if target_node.get("kind") != _RELEASE_KIND:
                    if contains_edge.get("id") not in _seen_followed_edge:
                        _seen_followed_edge.add(contains_edge.get("id"))
                        contains_not_to_release += 1
                    continue
                if contains_edge.get("status") != "active":
                    if contains_edge.get("id") not in _seen_followed_edge:
                        _seen_followed_edge.add(contains_edge.get("id"))
                        _excluded(contains_edge,
                                  "Only active edges form an exposure chain; a "
                                  f"{contains_edge.get('status')} followed hop is "
                                  "historical, not current evidence.")
                    continue
                # Active hop: always recorded for this (scan, resource)
                # pair — the same CONTAINS edge may serve two scans of
                # the same resource. Only the counting branches above
                # dedupe by edge id, so an excluded / unresolved /
                # not-to-release edge is counted once.
                followed_hops.setdefault(hop_key, []).append((contains_edge, target_key))
                found_hop = True
            if not found_hop and hop_key not in followed_hops:
                scanned_without_release.append({
                    "scan_id": scan_key[1],
                    "resource_id": resource_key[1],
                    "has_scan_edge_id": scanned_edge.get("id"),
                    "reason": "The scanned resource has no active CONTAINS edge "
                              "to a release artifact; the scan cannot be "
                              "followed onto a release.",
                })

    # Slice 2 — per-scan deployment ambiguity (computed once per scan,
    # before any finding is built). A scan's direct attribution is
    # ambiguous when two or more releases claim it directly (one scan
    # has one target). Its followed attribution is ambiguous when the
    # non-release scanned resources yield different release sets (the
    # deployment disagrees). Identical sets — including all-empty — are
    # not ambiguous. Direct and followed ambiguity are independent: a
    # direct finding stands on its own edge even when the followed leg
    # is ambiguous, and vice versa.
    direct_releases_by_scan: dict[tuple, set] = {}
    for edge in has_scan:
        source_key, scan_key = _edge_endpoints(edge)
        direct_releases_by_scan.setdefault(scan_key, set()).add(source_key)
    followed_sets_by_scan: dict[tuple, dict] = {}
    for (scan_key, resource_key), hops in followed_hops.items():
        followed_sets_by_scan.setdefault(scan_key, {})[resource_key] = {
            release_key for _, release_key in hops}
    _NO_AMBIGUITY = {"direct_ambiguous": False, "direct_candidates": [],
                     "followed_ambiguous": False, "followed_candidates": []}
    scan_ambiguity: dict[tuple, dict] = {}
    for scan_key in set(direct_releases_by_scan) | set(followed_sets_by_scan):
        direct = direct_releases_by_scan.get(scan_key, set())
        sets = followed_sets_by_scan.get(scan_key, {})
        distinct = {frozenset(releases) for releases in sets.values()}
        scan_ambiguity[scan_key] = {
            "direct_ambiguous": len(direct) >= 2,
            "direct_candidates": sorted(key[1] for key in direct),
            "followed_ambiguous": len(distinct) > 1,
            "followed_candidates": sorted(
                {key[1] for releases in sets.values() for key in releases}),
        }

    MAX_ALTERNATE_PATHS = 10
    paths_by_key: dict[tuple, dict] = {}
    duplicate_paths_merged = 0
    ambiguous_attributions: list[dict] = []
    _seen_ambiguity: set = set()

    def _record_alternate(finding, current_record, new_record):
        nonlocal duplicate_paths_merged
        duplicate_paths_merged += 1
        edge_ids = tuple(new_record["edge_ids"])
        seen = {tuple(current_record["edge_ids"])}
        seen.update(tuple(item["edge_ids"]) for item in finding["alternate_paths"])
        if edge_ids in seen:
            return
        if len(finding["alternate_paths"]) >= MAX_ALTERNATE_PATHS:
            finding["alternate_paths_truncated"] = True
            return
        finding["alternate_paths"].append(new_record)

    def _place_finding(chain_key, finding, path_record):
        """Dedupe by (advisory, component, scan, affected): the same
        tuple reached by two paths is ONE finding. A direct path wins
        over a followed one for the same tuple; any further path is
        recorded in alternate_paths so the merge is auditable."""
        existing = findings_by_key.get(chain_key)
        if existing is None:
            findings_by_key[chain_key] = finding
            paths_by_key[chain_key] = path_record
            return
        if path_record["followed_hop"] is None and existing["followed_hop"] is not None:
            _record_alternate(finding, path_record, paths_by_key[chain_key])
            findings_by_key[chain_key] = finding
            paths_by_key[chain_key] = path_record
            return
        _record_alternate(existing, paths_by_key[chain_key], path_record)

    def _build_finding(chain, advisory_key, component_key, scan_key, affected_key, scanned_key,
                       advisory_node, component_node, affected_node, *,
                       level, followed_hop, release_attribution):
        """One finding from a complete chain. ``level`` is "release"
        (the affected resource is the attributed release) or "instance"
        (the affected resource is the scanned resource; release
        attribution is unknown or ambiguous). ``followed_hop`` is None
        for a direct finding or an instance finding, else the slice-1b
        hop record."""
        freshness = "stale" if any(
            edge.get("freshness") == "stale" for edge in chain) else "fresh"
        advisory_attrs = advisory_node.get("attributes") or {}
        component_attrs = component_node.get("attributes") or {}
        if not isinstance(advisory_attrs, dict):
            advisory_attrs = {}
        if not isinstance(component_attrs, dict):
            component_attrs = {}
        # Level-aware wording (slice 3 fix): an instance finding's
        # scanned resource is not a release artifact.
        assumptions = list(ASSUMPTIONS if level == "release"
                           else ASSUMPTIONS_INSTANCE)
        statement = (MODELED_STATEMENT if level == "release"
                     else MODELED_STATEMENT_INSTANCE)
        if followed_hop is not None:
            assumptions.append(_FOLLOWED_HOP_ASSUMPTION.format(
                intermediate_id=followed_hop["intermediate_resource"]["id"],
                release_id=affected_key[1],
                edge_id=followed_hop["edge_id"]))
        return {
            "id": _finding_id(advisory_key[1], component_key[1], scan_key[1], affected_key[1]),
            "level": level,
            "affected_resource": {
                "type": "RESOURCE",
                "id": affected_key[1],
                "kind": affected_node.get("kind"),
                "label": affected_node.get("label"),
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
                "scanned_resource_id": scanned_key[1],
                "release_node_id": affected_key[1] if level == "release" else None,
            },
            "freshness": freshness,
            "edge_freshness": {role: edge.get("freshness") for role, edge in zip(
                ("affects", "contains", "has_scan", "followed_contains")[:len(chain)], chain)},
            "provenance": {role: _provenance_classification(edge) for role, edge in zip(
                ("affects", "contains", "has_scan", "followed_contains")[:len(chain)], chain)},
            "followed_hop": followed_hop,
            "release_attribution": release_attribution,
            "assumptions": assumptions,
            "unknown": [dict(_WORKLOAD_UNKNOWN)],
            "statement": statement,
            "alternate_paths": [],
            "alternate_paths_truncated": False,
        }

    for affects_edge in sorted(affects, key=_edge_sort_key):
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
        for contains_edge in sorted(scans_for_component.get(component_key, []), key=_edge_sort_key):
            (scan_key, _) = _edge_endpoints(contains_edge)
            scan_node = nodes.get(scan_key)
            if not isinstance(scan_node, dict):
                _unresolved(contains_edge, "contains",
                            "Scan node absent from the response; the edge cannot be correlated.")
                continue
            ambiguity = scan_ambiguity.get(scan_key, _NO_AMBIGUITY)
            # Record the ambiguity once per (advisory, component, scan).
            if ambiguity["direct_ambiguous"] or ambiguity["followed_ambiguous"]:
                amb_key = (advisory_key[1], component_key[1], scan_key[1])
                if amb_key not in _seen_ambiguity:
                    _seen_ambiguity.add(amb_key)
                    kind = ("both" if ambiguity["direct_ambiguous"]
                            and ambiguity["followed_ambiguous"]
                            else "direct" if ambiguity["direct_ambiguous"] else "followed")
                    candidates = sorted(set(ambiguity["direct_candidates"])
                                        | set(ambiguity["followed_candidates"]))
                    ambiguous_attributions.append({
                        "advisory_id": advisory_key[1],
                        "component_id": component_key[1],
                        "scan_id": scan_key[1],
                        "kind": kind,
                        "candidates": candidates,
                        "reason": "The deployment evidence disagrees about which "
                                  "release this scan was of; no release is guessed.",
                    })
            # Direct release findings first: a direct finding for the
            # same (advisory, component, scan, release) wins over a
            # followed one. Suppressed whole when the direct attribution
            # itself is ambiguous.
            if not ambiguity["direct_ambiguous"]:
                for has_scan_edge in sorted(releases_for_scan.get(scan_key, []), key=_edge_sort_key):
                    (release_key, _) = _edge_endpoints(has_scan_edge)
                    release_node = nodes.get(release_key)
                    if not isinstance(release_node, dict):
                        _unresolved(has_scan_edge, "has_scan",
                                    "Release node absent from the response; the edge cannot be correlated.")
                        continue
                    chain_key = (advisory_key[1], component_key[1], scan_key[1], release_key[1])
                    finding = _build_finding(
                        (affects_edge, contains_edge, has_scan_edge),
                        advisory_key, component_key, scan_key, release_key, release_key,
                        advisory_node, component_node, release_node,
                        level="release", followed_hop=None,
                        release_attribution=_release_attribution(
                            "attributed", [release_key[1]],
                            reason="Direct HAS_SCAN edge from the release to the scan."))
                    _place_finding(chain_key, finding, {
                        "edge_ids": finding["evidence"]["edge_ids"], "followed_hop": None})
            # Slice 2: one finding per scanned non-release resource —
            # a release finding when its leg attributes a release, an
            # instance finding when it cannot (unknown or ambiguous).
            for scanned_edge in sorted(scanned_for_scan.get(scan_key, []), key=_edge_sort_key):
                (resource_key, _) = _edge_endpoints(scanned_edge)
                resource_node = nodes.get(resource_key)
                if not isinstance(resource_node, dict):
                    _unresolved(scanned_edge, "has_scan",
                                "Scanned resource node absent from the response; "
                                "the edge cannot be correlated.")
                    continue
                hops = followed_hops.get((scan_key, resource_key), [])
                if ambiguity["followed_ambiguous"]:
                    chain_key = (advisory_key[1], component_key[1], scan_key[1], resource_key[1])
                    finding = _build_finding(
                        (affects_edge, contains_edge, scanned_edge),
                        advisory_key, component_key, scan_key, resource_key, resource_key,
                        advisory_node, component_node, resource_node,
                        level="instance", followed_hop=None,
                        release_attribution=_release_attribution(
                            "ambiguous", [],
                            candidates=ambiguity["followed_candidates"],
                            reason="Two or more scanned resources for this scan yield "
                                   "different release sets; the scan's deployment cannot "
                                   "be determined from stored evidence.",
                            would_need="A single deployment link that identifies which "
                                       "release the scan was of."))
                    _place_finding(chain_key, finding, {
                        "edge_ids": finding["evidence"]["edge_ids"], "followed_hop": None})
                elif hops:
                    for contains_edge_hop, release_key in sorted(
                            hops, key=lambda hop: _edge_sort_key(hop[0])):
                        release_node = nodes.get(release_key)
                        if not isinstance(release_node, dict):
                            continue
                        chain_key = (advisory_key[1], component_key[1], scan_key[1], release_key[1])
                        followed_hop = {
                            "intermediate_resource": {
                                "type": "RESOURCE",
                                "id": resource_key[1],
                                "kind": resource_node.get("kind"),
                                "label": resource_node.get("label"),
                            },
                            "edge_id": contains_edge_hop.get("id"),
                            "rel_type": "CONTAINS",
                        }
                        finding = _build_finding(
                            (affects_edge, contains_edge, scanned_edge, contains_edge_hop),
                            advisory_key, component_key, scan_key, release_key, resource_key,
                            advisory_node, component_node, release_node,
                            level="release", followed_hop=followed_hop,
                            release_attribution=_release_attribution(
                                "attributed", [release_key[1]],
                                reason="One stored CONTAINS edge from the scanned resource "
                                       f"{resource_key[1]} to the release."))
                        _place_finding(chain_key, finding, {
                            "edge_ids": finding["evidence"]["edge_ids"],
                            "followed_hop": followed_hop})
                else:
                    chain_key = (advisory_key[1], component_key[1], scan_key[1], resource_key[1])
                    finding = _build_finding(
                        (affects_edge, contains_edge, scanned_edge),
                        advisory_key, component_key, scan_key, resource_key, resource_key,
                        advisory_node, component_node, resource_node,
                        level="instance", followed_hop=None,
                        release_attribution=_release_attribution(
                            "unknown", [],
                            reason="The scanned resource has no active CONTAINS edge to a "
                                   "release artifact; the scan cannot be followed onto a release.",
                            would_need=f"CONTAINS edge from {resource_key[1]} to a "
                                      "release_artifact."))
                    _place_finding(chain_key, finding, {
                        "edge_ids": finding["evidence"]["edge_ids"], "followed_hop": None})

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
            "instance_findings": sum(
                1 for finding in findings if finding["level"] == "instance"),
            "release_findings": sum(
                1 for finding in findings if finding["level"] == "release"),
            "findings_via_followed_hop": sum(
                1 for finding in findings if finding["followed_hop"] is not None),
            "followed_hop_edges": len(
                {finding["followed_hop"]["edge_id"] for finding in findings
                 if finding["followed_hop"] is not None}),
            "scanned_resources_without_release": len(scanned_without_release),
            "contains_edges_not_to_release": contains_not_to_release,
            "releases_with_unknown_workload": len(
                {finding["affected_resource"]["id"] for finding in findings}),
            "excluded_chain_links": len(excluded),
            # Slice 2 rename (register quirk, 2026-12-07): the old key
            # non_release_has_scan_edges counted hop-producing edges
            # too, so the name lied. Same count, honest name.
            "has_scan_from_non_release": non_release_has_scan,
            "ambiguous_attributions": len(ambiguous_attributions),
            "duplicate_paths_merged": duplicate_paths_merged,
            "unresolved_chain_links": len(unresolved),
            "unparsable_items": unparsable,
            "duplicate_node_records": duplicates,
        },
        "excluded_chain_links": excluded[:MAX_LISTED_LINKS],
        "excluded_chain_links_truncated": len(excluded) > MAX_LISTED_LINKS,
        "unresolved_chain_links": unresolved[:MAX_LISTED_LINKS],
        "unresolved_chain_links_truncated": len(unresolved) > MAX_LISTED_LINKS,
        "scanned_resources_without_release": scanned_without_release[:MAX_LISTED_LINKS],
        "scanned_resources_without_release_truncated": (
            len(scanned_without_release) > MAX_LISTED_LINKS),
        "ambiguous_attributions": ambiguous_attributions[:MAX_LISTED_LINKS],
        "ambiguous_attributions_truncated": len(ambiguous_attributions) > MAX_LISTED_LINKS,
        "assumptions": list(ASSUMPTIONS_ENVELOPE),
        "verification_scope": {
            "checked": [
                "Stored edges in this inventory graph response only.",
                "Single-hop chain: ADVISORY -AFFECTS-> COMPONENT "
                "<-CONTAINS- SBOM_SCAN <-HAS_SCAN- RESOURCE (release_artifact).",
                "Slice 1b followed hop: when the HAS_SCAN resource is not a "
                "release artifact, exactly one stored CONTAINS edge from that "
                "resource to a release artifact, labelled in followed_hop.",
                "Slice 2 levels: a release finding only when a direct "
                "HAS_SCAN edge or one followed CONTAINS hop attributes the "
                "release; otherwise an instance finding on the scanned "
                "resource with the release leg UNKNOWN or AMBIGUOUS.",
                "Active edges only; a stale edge forms a finding labelled stale (B6).",
            ],
            "not_checked": [
                "Reachability of the vulnerable component in any running workload.",
                "Exploitability of the advisory.",
                "Verified modeled attack paths — a finding is a detected "
                "exposure over stored evidence, not a verified attack path.",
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
