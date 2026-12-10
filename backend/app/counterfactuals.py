"""P3 slice 5 — counterfactuals over slices 1–4.

"What if" over the graph: what would the exposure be if a stored edge
were invalidated, or if a control edge existed — with the hypothetical
marked as hypothetical throughout, never stored, never presented as
saved evidence. This follows the PolicyRecheck pattern: hypothetical
updated facts, never a replacement for saved evidence.

``counterfactual(graph, *, remove_edge_ids, add_edges)`` applies the
delta to an in-memory copy of the response, re-runs slice-1/2
correlation, slice-3 cut sets and slice-4 radius on the copy, and
returns the before/after finding sets with the delta attached. The
response is stamped ``counterfactual: true`` on every finding and on
the envelope. The stamp marks the response as a counterfactual
artifact; the before findings' own provenance is unchanged stored
evidence — they are the baseline shown for comparison, not a
re-qualification. Hypothetical additions carry provenance
``assumption`` with a named producer; an added edge with no provenance
is rejected, not assumed. The ``assumption`` class stays unpopulated
in stored data — it appears here only inside a marked hypothetical,
never in the store.

Standing P3 rules hold: stored edges only in the base, no inferred
edge, no COMPROMISED edge, no score / ranking / likelihood, no live
collection, no engine changes, no frontend work. The input is never
mutated. Caps fail closed.
"""

from __future__ import annotations

from itertools import islice
from time import monotonic

from .blast_radius import blast_radius
from .cut_sets import cut_sets
from .relationships import ALLOWED_TRIPLES
from .exposure import (
    SUPPORTED_SCHEMA_VERSION,
    ASSUMPTIONS_ENVELOPE,
    MODELED_STATEMENT,
    ExposureError,
    ExposureLimitError,
    correlate_exposure,
)

__all__ = ["counterfactual", "CounterfactualLimitError"]

MAX_DELTA_EDGES = 500
MAX_AFFECTED_ADVISORIES = 20

_COUNTERFACTUAL_ASSUMPTION = (
    "This result is a counterfactual: the delta was applied to an "
    "in-memory copy of the graph only. Nothing in the store changed, "
    "and this is not saved evidence."
)


class CounterfactualLimitError(ExposureLimitError):
    """Raised when the delta exceeds its edge cap; nothing partial is returned."""


def _stored_edge_ids(graph: dict) -> set:
    return {edge["id"] for edge in graph.get("edges") or []
            if isinstance(edge, dict) and isinstance(edge.get("id"), str)}


def _normalize_added_edge(edge: dict, stored_ids: set, nodes: set) -> dict:
    """Validate and normalize one hypothetical added edge.

    The edge must name its endpoints and carry provenance
    ``assumption`` with a named producer; anything else is rejected,
    not assumed. Status and freshness default to active/fresh.
    """
    if not isinstance(edge, dict):
        raise ExposureError("An added edge must be an edge object.")
    edge_id = edge.get("id")
    if not isinstance(edge_id, str) or not 1 <= len(edge_id) <= 128:
        raise ExposureError("An added edge needs a non-empty string id.")
    if edge_id in stored_ids:
        raise ExposureError(
            f"Added edge {edge_id!r} is already stored; a hypothetical "
            "edge must not shadow a stored edge.")
    if not isinstance(edge.get("type"), str) or not edge.get("type"):
        raise ExposureError(f"Added edge {edge_id!r} needs a relationship type.")
    endpoints = {}
    for side in ("source", "target"):
        node = edge.get(side)
        if (not isinstance(node, dict)
                or not isinstance(node.get("type"), str)
                or not isinstance(node.get("id"), str) or not node.get("id")):
            raise ExposureError(
                f"Added edge {edge_id!r} needs a {side} with a type and an id.")
        if (node["type"], node["id"]) not in nodes:
            raise ExposureError("A hypothetical edge endpoint is absent from the graph.")
        endpoints[side] = {"type": node["type"], "id": node["id"]}
    if (endpoints["source"]["type"], edge["type"], endpoints["target"]["type"]) not in ALLOWED_TRIPLES:
        raise ExposureError("The hypothetical relationship is unsupported.")
    provenance = edge.get("provenance")
    if not isinstance(provenance, dict):
        raise ExposureError(
            f"Added edge {edge_id!r} carries no provenance; a hypothetical "
            "edge is rejected, not assumed.")
    if provenance.get("classification") != "assumption":
        raise ExposureError(
            f"Added edge {edge_id!r} must carry provenance 'assumption', "
            f"not {provenance.get('classification')!r}.")
    producer = provenance.get("producer")
    if not isinstance(producer, str) or not 1 <= len(producer) <= 128:
        raise ExposureError(
            f"Added edge {edge_id!r} needs a named producer for the hypothetical.")
    status = edge.get("status", "active")
    if status != "active":
        raise ExposureError(
            f"Added edge {edge_id!r} must be active; a superseded "
            "hypothetical edge would be inert.")
    freshness = edge.get("freshness", "fresh")
    if freshness not in ("fresh", "stale"):
        raise ExposureError(
            f"Added edge {edge_id!r} has freshness {freshness!r}; "
            "expected 'fresh' or 'stale'.")
    normalized = {
        "id": edge_id, "type": edge["type"], **endpoints,
        "status": status, "freshness": freshness,
        "provenance": {"classification": "assumption", "producer": producer,
                       "evidence_id": "hypothetical"},
    }
    return normalized


def _stamped(findings: list) -> list:
    return [dict(finding, counterfactual=True) for finding in findings]


def _exposure_signature(payload: dict) -> dict:
    """The exposure a before/after payload carries, without the
    bookkeeping. A superseded edge being removed changes no finding,
    no cut set and no radius member — only the excluded-edge count —
    so it must not count as a change."""
    return {
        "findings": sorted(finding["id"] for finding in payload["findings"]),
        "cut_sets": {advisory_id: sorted(
            sorted(edge["edge_id"] for edge in cut_set["edges"])
            for cut_set in result["cut_sets"])
            for advisory_id, result in sorted(payload["cut_sets"].items())},
        "blast_radius": {advisory_id: {
            bucket: [member["id"] for member in members]
            for bucket, members in result["affected"].items()}
            for advisory_id, result in sorted(payload["blast_radius"].items())},
    }


def counterfactual(graph: dict, *, remove_edge_ids, add_edges,
                   max_delta_edges: int = MAX_DELTA_EDGES,
                   advisory_id: str | None = None, deadline: float | None = None) -> dict:
    """The exposure before and after a hypothetical delta.

    ``remove_edge_ids`` names stored edges to invalidate;
    ``add_edges`` are hypothetical edges, each with provenance
    ``assumption`` and a named producer. Returns the envelope
    described in the module docstring. Raises ExposureError on an
    invalid delta and CounterfactualLimitError past the delta cap.
    """
    if max_delta_edges < 1:
        raise ExposureError("max_delta_edges must be at least 1.")
    if isinstance(remove_edge_ids, (str, bytes)) or not hasattr(remove_edge_ids, "__iter__"):
        raise ExposureError("remove_edge_ids must be a list of stored edge ids.")
    if isinstance(add_edges, (str, bytes)) or not hasattr(add_edges, "__iter__"):
        raise ExposureError("add_edges must be a list of edge objects.")

    removals = list(islice(remove_edge_ids, max_delta_edges + 1))
    additions = list(islice(add_edges, max_delta_edges + 1 - len(removals)))
    if len(removals) + len(additions) > max_delta_edges:
        raise CounterfactualLimitError(
            f"Counterfactual delta has more than {max_delta_edges} edges; "
            "nothing partial is returned.")
    if any(not isinstance(edge_id, str) or not edge_id for edge_id in removals):
        raise ExposureError("remove_edge_ids must be non-empty strings.")

    before = correlate_exposure(graph)
    stored_ids = _stored_edge_ids(graph)
    removal_set = set(removals)
    remove_ids = sorted(removal_set)
    if removal_set - stored_ids:
        raise ExposureError("A removed edge is not stored in this graph.")
    nodes = {(node.get("type"), node.get("id")) for node in graph.get("nodes", ())
             if isinstance(node, dict) and isinstance(node.get("type"), str)
             and isinstance(node.get("id"), str)}
    normalized_add = [_normalize_added_edge(edge, stored_ids, nodes) for edge in additions]
    added_ids = [edge["id"] for edge in normalized_add]
    if len(set(added_ids)) != len(added_ids):
        raise ExposureError("add_edges repeats an edge id.")
    if removal_set & set(added_ids):
        raise ExposureError("The delta both removes and adds the same edge id.")
    normalized_add.sort(key=lambda edge: edge["id"])
    producers = sorted({edge["provenance"]["producer"]
                        for edge in normalized_add})

    # The delta applies to an in-memory copy only; the input is never
    # mutated and nothing is written to the store.
    modified = {**graph, "edges": [
        edge for edge in graph.get("edges") or []
        if not (isinstance(edge, dict) and edge.get("id") in removal_set)
    ] + normalized_add}
    after = correlate_exposure(modified)

    def selected_findings(result):
        return [finding for finding in result["findings"]
                if advisory_id is None or finding["vulnerability"]["advisory_id"] == advisory_id]

    before_findings, after_findings = selected_findings(before), selected_findings(after)
    advisories = sorted({
        finding["vulnerability"]["advisory_id"]
        for finding in before_findings
    } | {
        finding["vulnerability"]["advisory_id"]
        for finding in after_findings
    })
    if len(advisories) > MAX_AFFECTED_ADVISORIES:
        raise CounterfactualLimitError(
            f"Counterfactual scope exceeds {MAX_AFFECTED_ADVISORIES} advisories.")
    before_cut_sets = {}
    after_cut_sets = {}
    before_radius = {}
    after_radius = {}
    def check_deadline():
        if deadline is not None and monotonic() >= deadline:
            raise CounterfactualLimitError("Counterfactual reached its time limit")

    check_deadline()
    for advisory in advisories:
        before_cut_sets[advisory] = cut_sets(graph, advisory_id=advisory, deadline=deadline, fast_direct=deadline is not None)
        after_cut_sets[advisory] = cut_sets(modified, advisory_id=advisory, deadline=deadline, fast_direct=deadline is not None)
        before_radius[advisory] = blast_radius(graph, advisory_id=advisory)
        after_radius[advisory] = blast_radius(modified, advisory_id=advisory)
        check_deadline()

    before_payload = {
        "findings": _stamped(before_findings),
        "cut_sets": before_cut_sets,
        "blast_radius": before_radius,
    }
    after_payload = {
        "findings": _stamped(after_findings),
        "cut_sets": after_cut_sets,
        "blast_radius": after_radius,
    }
    changed = (_exposure_signature(before_payload)
               != _exposure_signature(after_payload))
    note = None
    if not changed:
        note = ("The delta changes nothing: the before and after "
                "exposure are identical.")

    return {
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "scope": "vulnerability_counterfactual",
        "counterfactual": True,
        "delta": {
            "remove_edge_ids": remove_ids,
            "add_edges": normalized_add,
            "producers": producers,
        },
        "before": before_payload,
        "after": after_payload,
        "changed": changed,
        "note": note,
        "statement": MODELED_STATEMENT,
        "assumptions": list(ASSUMPTIONS_ENVELOPE) + [_COUNTERFACTUAL_ASSUMPTION],
        "coverage": {
            "advisories": advisories,
            "findings_before": len(before_payload["findings"]),
            "findings_after": len(after_payload["findings"]),
        },
    }
