"""P3 slice 3 — cut sets over the slice-2 exposure correlator.

A cut set is a minimal set of stored graph edges whose removal
eliminates a finding (or a chosen set of findings). Minimal means no
proper subset of the set also eliminates it — that is CHECKED, by
re-running the correlator with each proper subset removed, never
asserted from the construction.

A cut set is a statement about stored evidence: which edges a finding
depends on. It is NOT a recommendation to delete, invalidate, or
remove any edge, and it is never presented as an action to take. This
module reads stored evidence only; it never writes edges, never
collects live state, never recomputes an engine verdict, and never
mutates its input (every re-run works on a copy with edges removed).

Rules (design §9 holds; slice 2's levels hold):
- Stored edges only. A cut set names edges by id, with their role in
  the chain (affects / contains / has_scan / followed_contains).
- Only ACTIVE edges can be cut. Superseded / invalidated edges never
  appear in a chain, so they can never appear in a set; asking to cut
  one is rejected.
- Verified by re-run. A set eliminates its target only if
  ``correlate_exposure`` on the graph with exactly those edges removed
  returns none of the target findings. A finding that re-forms through
  another path (an alternate path, a followed hop) is NOT eliminated.
- Minimality is checked, not asserted. ``verify_cut_set`` re-runs
  every proper subset. The enumerator searches by increasing size and
  prunes supersets of found cut sets, and records the re-run outcome
  of every subset it evaluated, so the minimality check reads real
  re-run results.
- Deterministic. Candidates are sorted by edge id; combinations are
  enumerated in lexicographic order; the first path recorded wins.
- Honest about collateral. A cut set names every finding it
  eliminates — the target, plus any other finding that shares the cut
  edges. Collateral is stated in ``finding_ids`` (with the requested
  target in ``target_finding_ids``), never hidden. Minimality is
  judged on the target alone.
- Bounded and fail-closed. ``max_set_size`` (default 3) bounds the
  size of a set; ``max_sets`` (default 500, the correlator's
  discipline) bounds the number returned — past it, a
  ``CutSetLimitError`` is raised and nothing partial is returned.
  ``max_evaluations`` (default 10,000) bounds the re-runs performed.
- Unknowns stay unknown. If a target finding's attribution is UNKNOWN
  or ambiguous, the cut set says so: it eliminates the instance
  finding only and says nothing about any release — it does not cut
  around the unknown. A finding whose chain contains an edge with no
  id cannot name that edge; such edges are listed as uncuttable, never
  silently skipped.
"""

from __future__ import annotations

import copy
import itertools

from .exposure import (
    SUPPORTED_SCHEMA_VERSION,
    ExposureError,
    ExposureLimitError,
    correlate_exposure,
)

__all__ = ["cut_sets", "verify_cut_set", "CutSetLimitError"]

MAX_SET_SIZE = 3
MAX_SETS = 500
MAX_EVALUATIONS = 10_000
_CHAIN_ROLES = ("affects", "contains", "has_scan", "followed_contains")

STATEMENT = (
    "A cut set is a statement about stored evidence — which stored "
    "edges a finding depends on. It is NOT a recommendation to delete, "
    "invalidate, or remove any edge, and it is not an action to take."
)


class CutSetLimitError(ExposureLimitError):
    """Raised when a cut-set bound is exceeded; nothing partial is returned."""


def _graph_without_edges(graph: dict, edge_ids: frozenset) -> dict:
    """A copy of the graph with the named edges removed (input untouched)."""
    copied = copy.deepcopy(graph)
    copied["edges"] = [edge for edge in copied.get("edges") or []
                       if not (isinstance(edge, dict) and edge.get("id") in edge_ids)]
    return copied


def _finding_ids(result: dict) -> set:
    return {finding["id"] for finding in result.get("findings") or []}


def _baseline(graph: dict) -> dict:
    """The slice-2 correlation this module cuts over."""
    return correlate_exposure(graph)


def _edge_records(graph: dict) -> dict:
    """Stored edge records by id (id-less records cannot be named)."""
    records = {}
    for edge in graph.get("edges") or []:
        if isinstance(edge, dict) and isinstance(edge.get("id"), str):
            records.setdefault(edge["id"], edge)
    return records


def _describe_edge(edge: dict, role: str) -> str:
    """One edge in plain terms: what evidence goes away if it is cut."""
    source = edge.get("source") or {}
    target = edge.get("target") or {}
    evidence_id = None
    provenance = edge.get("provenance")
    if isinstance(provenance, dict):
        evidence_id = provenance.get("evidence_id")
    suffix = f" (evidence {evidence_id})" if evidence_id else ""
    if role == "affects":
        return (f"the advisory link from {source.get('id')} to component "
                f"{target.get('id')}{suffix}")
    if role == "contains":
        return (f"the scan link from {source.get('id')} to component "
                f"{target.get('id')}{suffix}")
    if role == "has_scan":
        return (f"the scan link from {source.get('id')} to scan "
                f"{target.get('id')}{suffix}")
    if role == "followed_contains":
        return (f"the followed CONTAINS hop from {source.get('id')} to "
                f"release {target.get('id')}{suffix}")
    return f"the {edge.get('type')} edge {edge.get('id')}{suffix}"


def _short_finding(finding: dict) -> dict:
    return {
        "id": finding["id"],
        "level": finding["level"],
        "advisory_id": finding["vulnerability"]["advisory_id"],
        "affected_resource": finding["affected_resource"],
        "release_attribution_status": finding["release_attribution"]["status"],
    }


def _attribution_note(findings: list) -> str | None:
    """What the cut says about attribution — never cutting around it."""
    unknown = [finding for finding in findings
               if finding["release_attribution"]["status"] == "unknown"]
    ambiguous = [finding for finding in findings
                 if finding["release_attribution"]["status"] == "ambiguous"]
    if ambiguous:
        return ("The attribution of these findings is AMBIGUOUS: the "
                "deployment evidence disagrees about which release the "
                "scan was of. Cutting eliminates the instance finding(s) "
                "only; it says nothing about any release, and it does not "
                "resolve the ambiguity.")
    if unknown:
        return ("The release attribution of these findings is UNKNOWN: no "
                "stored edge follows the scan onto a release. Cutting "
                "eliminates the instance finding(s) only; it says nothing "
                "about any release.")
    return None


def verify_cut_set(graph: dict, *, target_finding_ids, edge_ids) -> dict:
    """Verify a proposed cut set by re-running the correlator.

    Returns whether removing exactly ``edge_ids`` eliminates every
    target finding, and whether the set is minimal — checked by
    re-running every proper subset. Raises ExposureError for an
    unknown finding id, a non-active edge, or an edge that is not a
    stored edge of this graph.
    """
    target_ids = list(target_finding_ids)
    cut_ids = frozenset(edge_ids)
    if not target_ids:
        raise ExposureError("verify_cut_set needs at least one target finding id.")
    if not cut_ids:
        raise ExposureError("verify_cut_set needs at least one edge id.")
    records = _edge_records(graph)
    for edge_id in sorted(cut_ids):
        record = records.get(edge_id)
        if record is None:
            raise ExposureError(f"Edge {edge_id!r} is not a stored edge of this graph.")
        if record.get("status") != "active":
            raise ExposureError(
                f"Edge {edge_id!r} is {record.get('status')}, not active; "
                "only active edges can be cut.")
    baseline = _baseline(graph)
    baseline_ids = _finding_ids(baseline)
    unknown_ids = [fid for fid in target_ids if fid not in baseline_ids]
    if unknown_ids:
        raise ExposureError(
            f"Unknown finding id(s): {', '.join(sorted(unknown_ids))}.")
    target_set = set(target_ids)

    evaluations = 0

    def _rerun_without(ids: frozenset) -> dict:
        nonlocal evaluations
        evaluations += 1
        return _baseline(_graph_without_edges(graph, ids))

    def _eliminates(ids: frozenset) -> bool:
        return target_set.isdisjoint(_finding_ids(_rerun_without(ids)))

    rerun = _rerun_without(cut_ids)
    surviving = sorted(target_set & _finding_ids(rerun))
    eliminated = sorted(target_set - set(surviving))
    eliminates = not surviving
    # Minimality, checked: every proper subset must fail to eliminate.
    # The empty subset never eliminates (the baseline has the findings).
    proper_subsets = [frozenset(combo) for size in range(len(cut_ids))
                      for combo in itertools.combinations(sorted(cut_ids), size)]
    witness = None
    for subset in proper_subsets:
        if _eliminates(subset):
            witness = sorted(subset)
            break
    return {
        "eliminates": eliminates,
        "minimal": eliminates and witness is None,
        "eliminated_finding_ids": eliminated,
        "surviving_finding_ids": surviving,
        "proper_subsets_checked": len(proper_subsets),
        "non_minimal_witness": witness,
        "evaluations": evaluations,
    }


def cut_sets(graph: dict, *, advisory_id=None, finding_ids=None,
             max_set_size: int = MAX_SET_SIZE, max_sets: int = MAX_SETS,
             max_evaluations: int = MAX_EVALUATIONS) -> dict:
    """Minimal cut sets for the target findings of one graph response.

    Target exactly one of ``advisory_id`` (every finding for that
    advisory) or ``finding_ids`` (an explicit list). Returns the
    envelope described in the module docstring; an advisory with no
    findings returns no cut sets with a note, not an empty claim.
    """
    if max_set_size < 1:
        raise ExposureError("max_set_size must be at least 1.")
    if max_sets < 1:
        raise ExposureError("max_sets must be at least 1.")
    if max_evaluations < 1:
        raise ExposureError("max_evaluations must be at least 1.")
    if (advisory_id is None) == (finding_ids is None):
        raise ExposureError(
            "cut_sets needs exactly one target: advisory_id or finding_ids.")

    baseline = _baseline(graph)
    findings = baseline.get("findings") or []
    if advisory_id is not None:
        target = [finding for finding in findings
                  if finding["vulnerability"]["advisory_id"] == advisory_id]
    else:
        wanted = set(finding_ids)
        unknown_ids = [fid for fid in sorted(wanted)
                       if fid not in {finding["id"] for finding in findings}]
        if unknown_ids:
            raise ExposureError(
                f"Unknown finding id(s): {', '.join(unknown_ids)}.")
        target = [finding for finding in findings if finding["id"] in wanted]
    target_ids = sorted(finding["id"] for finding in target)
    target_set = set(target_ids)

    records = _edge_records(graph)
    # Candidates: the union of the target findings' chain edges, active
    # only. A chain edge with no id cannot be named or removed by id;
    # it is listed as uncuttable, never silently skipped.
    edge_roles: dict[str, str] = {}
    uncuttable: list[dict] = []
    candidates: set[str] = set()
    for finding in target:
        for role, edge_id in zip(_CHAIN_ROLES, finding["evidence"]["edge_ids"]):
            if edge_id is None:
                uncuttable.append({
                    "role": role,
                    "rel_type": None,
                    "reason": "This chain edge has no id; it cannot be named "
                              "in a cut set or removed by id.",
                })
                continue
            record = records.get(edge_id)
            if record is not None and record.get("status") == "active":
                candidates.add(edge_id)
            # A role is fixed per edge (rel_type + endpoints), so the
            # first occurrence wins; later findings agree.
            edge_roles.setdefault(edge_id, role)
    candidates = sorted(candidates)

    note = None
    if not target:
        note = ("No findings for this target; nothing to cut." if advisory_id is not None
                else "No findings for the given ids; nothing to cut.")

    # Size-ordered enumeration with superset pruning. Every re-run is
    # recorded (the finding ids it returns), so the minimality check
    # below reads real re-run outcomes: a proper subset of an evaluated
    # set was either evaluated itself (and did not eliminate the target)
    # or is a superset of a found cut set — in which case the set under
    # test would have been pruned before evaluation.
    evaluations = 0
    evaluated: dict[frozenset, frozenset] = {}
    baseline_ids = {finding["id"] for finding in findings}

    def _rerun_ids(ids: frozenset) -> frozenset:
        nonlocal evaluations
        if ids in evaluated:
            return evaluated[ids]
        evaluations += 1
        if evaluations > max_evaluations:
            raise CutSetLimitError(
                f"Cut-set search exceeded {max_evaluations} correlator "
                "re-runs; nothing partial is returned.")
        rerun = _baseline(_graph_without_edges(graph, ids))
        result = frozenset(_finding_ids(rerun))
        evaluated[ids] = result
        return result

    def _eliminates(ids: frozenset) -> bool:
        return target_set.isdisjoint(_rerun_ids(ids))

    def _is_minimal(ids: frozenset) -> bool:
        # A proper subset that also eliminates the target makes the set
        # non-minimal. (A subset that does NOT eliminate is exactly what
        # minimality needs — it is not a witness against the set.)
        for size in range(len(ids)):
            for combo in itertools.combinations(sorted(ids), size):
                subset = frozenset(combo)
                if target_set.isdisjoint(_rerun_ids(subset)):
                    return False
        return True

    found: list[frozenset] = []
    for size in range(1, max_set_size + 1):
        for combo in itertools.combinations(candidates, size):
            combo_set = frozenset(combo)
            if any(known <= combo_set for known in found):
                continue
            if _eliminates(combo_set) and _is_minimal(combo_set):
                found.append(combo_set)
                if len(found) > max_sets:
                    raise CutSetLimitError(
                        f"Cut-set search found more than {max_sets} minimal "
                        "cut sets; nothing partial is returned.")

    by_id = {finding["id"]: finding for finding in findings}
    result_sets = []
    for combo_set in found:
        edges = []
        for edge_id in sorted(combo_set):
            record = records[edge_id]
            provenance = record.get("provenance")
            evidence_id = (provenance.get("evidence_id")
                           if isinstance(provenance, dict) else None)
            edges.append({
                "edge_id": edge_id,
                "rel_type": record.get("type"),
                "role": edge_roles[edge_id],
                "evidence_id": evidence_id,
            })
        # Everything the set eliminates — the target, plus any other
        # finding that shares the cut edges (collateral, stated, not
        # hidden). Minimality is judged on the target alone.
        eliminated_ids = sorted(baseline_ids - set(evaluated[combo_set]))
        eliminated = [by_id[fid] for fid in eliminated_ids]
        descriptions = [_describe_edge(records[edge["edge_id"]], edge["role"])
                        for edge in edges]
        finding_descriptions = [
            f"{finding['vulnerability']['advisory_id']} on "
            f"{finding['affected_resource']['id']} ({finding['level']})"
            for finding in eliminated]
        meaning = (
            f"Removing {'; '.join(descriptions)} eliminates "
            f"{'; '.join(finding_descriptions)}. Without "
            f"{descriptions[0]}, the chain cannot form. This describes "
            "which stored evidence the finding depends on; it is not a "
            "recommendation to delete, invalidate, or remove any edge.")
        result_sets.append({
            "edges": edges,
            "finding_ids": eliminated_ids,
            "target_finding_ids": target_ids,
            "findings": [_short_finding(finding) for finding in eliminated],
            "meaning": meaning,
            "attribution_note": _attribution_note(eliminated),
            "verified": {"eliminates": True, "minimal": True, "by_rerun": True},
        })
    if not found and target:
        note = (f"No cut set of size <= {max_set_size} eliminates these "
                f"{len(target)} finding(s); a larger set may be needed.")

    return {
        "schema_version": SUPPORTED_SCHEMA_VERSION,
        "scope": "vulnerability_cut_sets",
        "target": {"advisory_id": advisory_id,
                   "finding_ids": target_ids},
        "findings": [_short_finding(finding) for finding in target],
        "cut_sets": result_sets,
        "statement": STATEMENT,
        "attribution_note": _attribution_note(target),
        "uncuttable_chain_edges": uncuttable,
        "note": note,
        "evaluations": evaluations,
    }
