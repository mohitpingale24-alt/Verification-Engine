"""P5 policy synthesis: ranking (design section 2.2) and the method tag.

The ranking order: findings closed (desc), advisories closed (desc),
cuts (asc), controls with unknown weight (asc), known-weight sum
(asc), lexicographically smallest sorted cut-id list.
"""

from pathlib import Path

import pytest

import backend.app.policy_synthesis as ps
from backend.app.policy_synthesis import (
    rank_candidates,
    synthesize_stage1,
)
from backend.tests.test_p5_policy_synthesis import (  # noqa: E402
    control_remove_component,
    make_controls,
    make_findings,
    make_graph,
    make_plan_sets,
)


def candidate(cut_ids, findings_closed, advisories_closed, cost_total, cost_lower_bound=False):
    return {
        "cut_ids": sorted(cut_ids),
        "cuts": [],
        "findings_closed": sorted(findings_closed),
        "advisories_closed": sorted(advisories_closed),
        "cost_total": cost_total,
        "cost_lower_bound": cost_lower_bound,
        "cost": {"total_weight": cost_total, "lower_bound": cost_lower_bound,
                 "breakdown": [], "note": ps.COST_NOTE},
        "verification": "not re-verified",
    }


def test_ranking_findings_closed_first():
    a = candidate(["c1"], ["f1"], ["a1"], 10)
    b = candidate(["c2"], ["f1", "f2"], ["a1"], 10)
    assert rank_candidates([a, b])[0] is b


def test_ranking_advisories_closed_second():
    a = candidate(["c1"], ["f1"], ["a1"], 1)
    b = candidate(["c2"], ["f1"], ["a1", "a2"], 1)
    assert rank_candidates([a, b])[0] is b


def test_ranking_fewer_cuts_third():
    a = candidate(["c1", "c2"], ["f1"], ["a1"], 1)
    b = candidate(["c3"], ["f1"], ["a1"], 1)
    assert rank_candidates([a, b])[0] is b


def test_ranking_unknown_cost_sorts_after_known_cost():
    a = candidate(["c1"], ["f1"], ["a1"], None, cost_lower_bound=True)
    b = candidate(["c2"], ["f1"], ["a1"], 99)
    assert rank_candidates([a, b])[0] is b


def test_ranking_lower_known_cost_wins():
    a = candidate(["c1"], ["f1"], ["a1"], 5)
    b = candidate(["c2"], ["f1"], ["a1"], 2)
    assert rank_candidates([a, b])[0] is b


def test_ranking_lex_smallest_cut_ids_last():
    a = candidate(["c-b"], ["f1"], ["a1"], 1)
    b = candidate(["c-a"], ["f1"], ["a1"], 1)
    assert rank_candidates([a, b])[0] is b


def test_solver_returns_proven_optimum_on_seeded_fixture():
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(), make_controls())
    assert result["method"] == "proven_optimum"
    assert result["fallback"] is None
    assert len(result["alternatives"]) >= 1
    # Ranked: the single cut closing both findings first.
    assert result["alternatives"][0]["findings_closed"] == ["f-direct", "f-followed"]
    assert result["alternatives"][0]["cost_total"] == 1


def test_solver_enumerates_distinct_top_candidates_in_rank_order():
    controls = make_controls()
    # A second independent cut for the direct finding only.
    extra = control_remove_component()
    extra["id"] = "remove-component:requests-2.28.0@rel-1-b"
    extra["edge_ids"] = ["e-affects"]
    extra["cost"] = 3
    controls.append(extra)
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(), controls)
    assert result["method"] == "proven_optimum"
    cut_sets = [tuple(a["cut_ids"]) for a in result["alternatives"]]
    assert len(cut_sets) == len(set(cut_sets))  # distinct
    assert len(result["alternatives"]) <= ps.ALTERNATIVES_RETURNED
    keys = [ps._ranking_key(a) for a in result["alternatives"]]
    assert keys == sorted(keys)


def test_fallback_estimate_when_z3_is_absent(monkeypatch):
    monkeypatch.setattr(ps, "z3", None)
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(), make_controls())
    assert result["status"] == "stage1_only"
    assert result["method"] == "fallback_estimate"
    assert result["fallback"]["name"] == "bounded_enumeration"
    assert result["fallback"]["exhaustive"] is True
    assert result["alternatives"][0]["cut_ids"] == ["remove-component:requests-2.28.0@rel-1"]


def test_fallback_enumeration_is_bounded_and_ranked():
    classified = {
        "c1": {"control": {"id": "c1", "cost": 1, "provenance": "mapping_table"},
               "edge_ids": [], "findings_closed": ["f1"], "touches": set(),
               "excluded_reason": None},
        "c2": {"control": {"id": "c2", "cost": 2, "provenance": "mapping_table"},
               "edge_ids": [], "findings_closed": ["f1"], "touches": set(),
               "excluded_reason": None},
    }
    plan_sets = make_plan_sets()
    findings = [{"id": "f1", "vulnerability": {"advisory_id": "a1"}}]
    candidates, name, exhaustive = ps._fallback_enumeration(
        classified, plan_sets, findings, cap=ps.MAX_FALLBACK_SUBSETS)
    assert name == "bounded_enumeration"
    assert exhaustive is True
    assert candidates[0]["cut_ids"] == ["c1"]  # cheaper single cut first
    assert all("f1" in c["findings_closed"] for c in candidates)
