"""P3 slice 4 — blast radius over the slice-2 correlator.

From one advisory, the set of affected releases — and, through stored
edges only, the contracts and analyses linked to them. The radius
starts from the advisory's slice-2 findings (affected releases), then
follows stored edges from those releases to contracts (PROTECTS) and
analyses (ASSESSES), one hop at a time, each member carrying the edge
id that put it in the radius. Workload membership only via a stored
CONTAINS/DEPENDS_ON edge from a workload-kind resource to an affected
release — the radius never infers it.

The same modeled-evidence discipline as slices 1–3: stored edges
only, no inferred edges, no COMPROMISED edge, no score / ranking /
likelihood, no live collection, no engine changes, no frontend work.
The bucket vocabulary (components / scans / releases / workloads /
contracts / analyses) is the entity graph's, so the two views agree;
each member also carries the evidence edge ids the plan requires.
Unknown legs use the entity graph's wording. Stale is labelled, not
dropped (a stale AFFECTS edge still puts its release in the radius).
Only active edges put members in the radius; superseded / invalidated
edges are counted, never listed. The input is never mutated.
"""

from __future__ import annotations

from .exposure import (
    SUPPORTED_SCHEMA_VERSION,
    ASSUMPTIONS_ENVELOPE,
    MODELED_STATEMENT,
    MODELED_STATEMENT_INSTANCE,
    ExposureError,
    ExposureLimitError,
    correlate_exposure,
)

__all__ = ["blast_radius", "BlastRadiusLimitError"]

# The entity graph's workload kinds (workspace_graph.py:20). A
# workload is a RESOURCE of one of these kinds with a CONTAINS or
# DEPENDS_ON edge to an affected release.
WORKLOAD_KINDS = frozenset({"ec2_instance", "ebs_volume", "container"})
WORKLOAD_EDGE_TYPES = frozenset({"CONTAINS", "DEPENDS_ON"})
BUCKETS = ("components", "scans", "releases", "workloads", "contracts", "analyses")
MAX_MEMBERS = 500


class BlastRadiusLimitError(ExposureLimitError):
    """Raised when the radius exceeds its member cap; nothing partial is returned."""


def _node_index(graph: dict) -> dict:
    return {(node.get("type"), node.get("id")): node
            for node in graph.get("nodes") or []
            if isinstance(node, dict) and isinstance(node.get("id"), str)}


def _edge_index(graph: dict) -> dict:
    """Stored edges by id, and edges by (target type, target id)."""
    by_id: dict[str, dict] = {}
    by_target: dict[tuple, list] = {}
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if isinstance(edge.get("id"), str):
            by_id.setdefault(edge["id"], edge)
        target = edge.get("target") or {}
        if isinstance(target, dict) and isinstance(target.get("id"), str):
            by_target.setdefault((target.get("type"), target.get("id")), []).append(edge)
    return {"by_id": by_id, "by_target": by_target}


def _freshness_of(edge_ids: list, by_id: dict) -> str:
    return ("stale" if any(by_id.get(eid, {}).get("freshness") == "stale"
                           for eid in edge_ids) else "fresh")


def _merge(member: dict, edge_ids: list, extra_key: str, extra_ids: list) -> None:
    """Merge another path into an existing member (dedupe, sorted)."""
    member["evidence_edge_ids"] = sorted(set(member["evidence_edge_ids"]) | set(edge_ids))
    member[extra_key] = sorted(set(member[extra_key]) | set(extra_ids))


def blast_radius(graph: dict, *, advisory_id: str, max_members: int = MAX_MEMBERS) -> dict:
    """The blast radius of one advisory over a graph response.

    Returns the envelope described in the module docstring; an advisory
    with no findings returns an empty radius with a note, not an empty
    claim. Raises BlastRadiusLimitError past ``max_members``.
    """
    if not isinstance(advisory_id, str) or not advisory_id:
        raise ExposureError("blast_radius needs a non-empty advisory_id.")
    if max_members < 1:
        raise ExposureError("max_members must be at least 1.")

    baseline = correlate_exposure(graph)
    findings = [finding for finding in baseline.get("findings") or []
                if finding["vulnerability"]["advisory_id"] == advisory_id]
    nodes = _node_index(graph)
    edges = _edge_index(graph)
    by_id = edges["by_id"]
    by_target = edges["by_target"]

    affected: dict[str, dict] = {bucket: {} for bucket in BUCKETS}
    excluded_non_active = 0
    unresolved = 0

    # The radius starts from the findings: components and scans from
    # every finding, releases from release-level findings only.
    for finding in findings:
        component = finding["vulnerability"]["component"]
        chain_ids = finding["evidence"]["edge_ids"]
        affects_id = chain_ids[0] if chain_ids else None
        affects_freshness = finding.get("edge_freshness", {}).get("affects", "fresh")
        member = affected["components"].setdefault(component["id"], {
            "id": component["id"],
            "name": component.get("name"),
            "version": component.get("version"),
            "ecosystem": component.get("ecosystem"),
            "evidence_edge_ids": [],
            "freshness": "fresh",
        })
        if affects_id is not None:
            member["evidence_edge_ids"] = sorted(
                set(member["evidence_edge_ids"]) | {affects_id})
        if affects_freshness == "stale":
            member["freshness"] = "stale"
        scan_id = finding["evidence"]["scan_id"]
        scan_member = affected["scans"].setdefault(scan_id, {
            "id": scan_id,
            "evidence_edge_ids": [],
            "freshness": "fresh",
        })
        scan_edges = [eid for eid in chain_ids[1:3] if eid is not None]
        scan_member["evidence_edge_ids"] = sorted(
            set(scan_member["evidence_edge_ids"]) | set(scan_edges))
        if affects_freshness == "stale" or _freshness_of(scan_edges, by_id) == "stale":
            scan_member["freshness"] = "stale"
        if finding["level"] == "release":
            release_id = finding["affected_resource"]["id"]
            release_member = affected["releases"].setdefault(release_id, {
                "id": release_id,
                "evidence_edge_ids": [],
                "finding_ids": [],
                "freshness": "fresh",
            })
            _merge(release_member, chain_ids, "finding_ids", [finding["id"]])
            if finding["freshness"] == "stale":
                release_member["freshness"] = "stale"

    release_ids = sorted(affected["releases"])

    def _follow(target_id: str, target_type: str, rel_types: frozenset,
                source_type: str, bucket: str, extra_key: str, upstream_freshness: str):
        """One hop: members linked to ``target_id`` by a stored edge.
        Returns nothing; fills ``affected[bucket]`` and the counters."""
        nonlocal excluded_non_active, unresolved
        for edge in by_target.get((target_type, target_id), []):
            if edge.get("type") not in rel_types:
                continue
            source = edge.get("source") or {}
            if source.get("type") != source_type:
                continue
            if edge.get("status") != "active":
                excluded_non_active += 1
                continue
            source_node = nodes.get((source_type, source.get("id")))
            if not isinstance(source_node, dict):
                unresolved += 1
                continue
            member = affected[bucket].setdefault(source["id"], {
                "id": source["id"],
                "evidence_edge_ids": [],
                extra_key: [],
                "freshness": "fresh",
            })
            _merge(member, [edge["id"]] if edge.get("id") else [],
                   extra_key, [target_id])
            if upstream_freshness == "stale" or edge.get("freshness") == "stale":
                member["freshness"] = "stale"

    # Workloads: a workload-kind resource with a CONTAINS/DEPENDS_ON
    # edge to an affected release. The source node decides the kind —
    # a release_artifact pointing at a release is not a workload.
    for release_id in release_ids:
        for edge in by_target.get(("RESOURCE", release_id), []):
            if edge.get("type") not in WORKLOAD_EDGE_TYPES:
                continue
            source = edge.get("source") or {}
            if source.get("type") != "RESOURCE":
                continue
            if edge.get("status") != "active":
                excluded_non_active += 1
                continue
            source_node = nodes.get(("RESOURCE", source.get("id")))
            if not isinstance(source_node, dict):
                unresolved += 1
                continue
            if source_node.get("kind") not in WORKLOAD_KINDS:
                continue
            member = affected["workloads"].setdefault(source["id"], {
                "id": source["id"],
                "kind": source_node.get("kind"),
                "evidence_edge_ids": [],
                "release_ids": [],
                "freshness": "fresh",
            })
            _merge(member, [edge["id"]] if edge.get("id") else [],
                   "release_ids", [release_id])
            if (affected["releases"][release_id]["freshness"] == "stale"
                    or edge.get("freshness") == "stale"):
                member["freshness"] = "stale"

    # Contracts: a CONTRACT with a PROTECTS edge to an affected release.
    for release_id in release_ids:
        _follow(release_id, "RESOURCE", frozenset({"PROTECTS"}), "CONTRACT",
                "contracts", "release_ids", affected["releases"][release_id]["freshness"])

    # Analyses: an ANALYSIS with an ASSESSES edge to a radius contract.
    for contract_id in sorted(affected["contracts"]):
        _follow(contract_id, "CONTRACT", frozenset({"ASSESSES"}), "ANALYSIS",
                "analyses", "contract_ids", affected["contracts"][contract_id]["freshness"])

    affected_lists = {bucket: [affected[bucket][mid] for mid in sorted(affected[bucket])]
                      for bucket in BUCKETS}
    total_members = sum(len(members) for members in affected_lists.values())
    if total_members > max_members:
        raise BlastRadiusLimitError(
            f"Blast radius has more than {max_members} members; nothing "
            "partial is returned.")

    unknown = []
    if ("ADVISORY", advisory_id) not in nodes:
        unknown.append({
            "missing_link": "entity record",
            "reason": "Could not resolve the entity in this graph",
            "would_need": "A saved record with this canonical identity",
        })
    if not affected_lists["workloads"]:
        unknown.append({
            "missing_link": "release -> workload",
            "reason": "Evidence could not establish an affected workload",
            "would_need": "CONTAINS or DEPENDS_ON edge from a workload to the release",
        })
    if not affected_lists["contracts"] and not affected_lists["analyses"]:
        unknown.append({
            "missing_link": "advisory -> contract/analysis",
            "reason": "Evidence could not establish an affected assessment",
            "would_need": "An evidenced release-to-workload and recovery contract relationship",
        })

    has_release = any(finding["level"] == "release" for finding in findings)
    # The statement follows the radius's content: release wording when
    # the radius has releases (or is empty, the default), instance
    # wording when it has only instance findings.
    statement = (MODELED_STATEMENT if has_release or not findings
                 else MODELED_STATEMENT_INSTANCE)
    note = None
    if not findings:
        note = (f"No findings for advisory {advisory_id}; nothing to put "
                "in the radius.")
    advisory_freshness = "unknown"
    if findings:
        advisory_freshness = ("stale" if any(
            finding.get("edge_freshness", {}).get("affects") == "stale"
            for finding in findings) else "fresh")

    return {
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "scope": "vulnerability_blast_radius",
        "advisory_id": advisory_id,
        "advisory_freshness": advisory_freshness,
        "affected": affected_lists,
        "unknown": unknown,
        "statement": statement,
        "assumptions": list(ASSUMPTIONS_ENVELOPE),
        "note": note,
        "coverage": {
            "findings": len(findings),
            "members": {bucket: len(affected_lists[bucket]) for bucket in BUCKETS},
            "excluded_non_active_edges": excluded_non_active,
            "unresolved_links": unresolved,
        },
    }
