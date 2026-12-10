"""P5 policy synthesis: ranking (design section 2.2) and the method tag.

The ranking order: findings closed (desc), advisories closed (desc),
cuts (asc), controls with unknown weight (asc), known-weight sum
(asc), control-kind preference sum (asc), lexicographically smallest
sorted cut-id list.
"""

import itertools
from pathlib import Path

import pytest

import backend.app.policy_synthesis as ps
from backend.app.policy_synthesis import (
    rank_candidates,
    synthesize,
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


def _tied_candidate(cut_id, kind):
    """One single-cut candidate closing f1/a1 at known cost 1: identical
    to its siblings on every ranking level except the control-preference
    sum, so the kind alone decides the order (D2, confirmed by Mohit)."""
    return {
        "cut_ids": [cut_id],
        "cuts": [{"kind": kind}],
        "findings_closed": ["f1"],
        "advisories_closed": ["a1"],
        "cost_total": 1,
        "cost_lower_bound": False,
        "cost": {"total_weight": 1, "lower_bound": False,
                 "breakdown": [], "note": ps.COST_NOTE},
        "verification": "not re-verified",
    }


def test_ranking_kind_preference_breaks_true_tie():
    """D2 genuine tie: three single-cut candidates tie on findings,
    advisories, cut count and cost; the kind preference alone orders
    them upgrade > remove-component > undeploy."""
    tied = [_tied_candidate("c-upgrade", "upgrade_component"),
            _tied_candidate("c-remove", "remove_component"),
            _tied_candidate("c-undeploy", "undeploy")]
    keys = [ps._ranking_key(c) for c in tied]
    # Identical on every level except the preference sum (key index 4).
    assert [k[:4] for k in keys] == [keys[0][:4]] * 3
    assert [k[4] for k in keys] == [0, 1, 2]
    assert [c["cuts"][0]["kind"] for c in rank_candidates(tied)] == [
        "upgrade_component", "remove_component", "undeploy"]


def test_ranking_kind_preference_is_input_order_independent():
    """The same genuine tie ranks identically from every input order:
    the preference sum plus the lexicographic cut-id fallback make the
    order total, never input-order dependent."""
    tied = [_tied_candidate("c-upgrade", "upgrade_component"),
            _tied_candidate("c-remove", "remove_component"),
            _tied_candidate("c-undeploy", "undeploy")]
    expected = ["upgrade_component", "remove_component", "undeploy"]
    for perm in itertools.permutations(tied):
        assert [c["cuts"][0]["kind"] for c in rank_candidates(list(perm))] == expected


def test_tie_information_reports_genuine_tie_broken_by_kind_preference():
    """_tie_information (D2 spec section 3.4): three single-cut
    candidates tie on every hard criterion; the kind preference alone
    breaks it. The field names match the spec's structured form."""
    tied = [_tied_candidate("c-upgrade", "upgrade_component"),
            _tied_candidate("c-remove", "remove_component"),
            _tied_candidate("c-undeploy", "undeploy")]
    info = ps._tie_information(rank_candidates(tied))
    assert info == {
        "tied_alternative_count": 3,
        "findings_closed_count": 1,
        "advisories_closed_count": 1,
        "cost": 1,
        "tie_broken_by": "kind_preference",
    }


def test_tie_information_reports_no_tie_when_top_candidate_is_strictly_ahead():
    """No tie: the top candidate closes more findings than the next,
    so there is nothing to break."""
    a = candidate(["c1"], ["f1", "f2"], ["a1"], 1)
    b = candidate(["c2"], ["f1"], ["a1"], 1)
    assert ps._tie_information(rank_candidates([a, b])) is None
    assert ps._tie_information([a]) is None
    assert ps._tie_information([]) is None


def test_tie_information_same_kind_tie_is_lexicographic():
    """Two upgrade candidates tie on the hard criteria and on the
    preference sum; the lexicographic cut-id order breaks it."""
    tied = [_tied_candidate("c-b", "upgrade_component"),
            _tied_candidate("c-a", "upgrade_component")]
    info = ps._tie_information(rank_candidates(tied))
    assert info["tied_alternative_count"] == 2
    assert info["tie_broken_by"] == "lexicographic"
    assert rank_candidates(tied)[0]["cut_ids"] == ["c-a"]


def test_tie_information_worked_example():
    """D2 genuine tie, end to end (design section 3.4): the three
    single-cut alternatives tie on 2 findings / 2 advisories / 1 cut
    / cost unknown, and the kind preference breaks it."""
    from backend.tests.test_p5_proposals import _run_worked_example
    _findings, result = _run_worked_example()
    singles = [a for a in result["alternatives"] if len(a["cut_ids"]) == 1]
    info = ps._tie_information(singles)
    assert info == {
        "tied_alternative_count": 3,
        "findings_closed_count": 2,
        "advisories_closed_count": 2,
        "cost": None,
        "tie_broken_by": "kind_preference",
    }


def test_tie_information_change_moves_app_fingerprint(tmp_path):
    """A change to _tie_information alone moves the app fingerprint:
    the tie information is fingerprinted, not merely present."""
    import shutil

    from backend.validation.refinement_scope import (
        APP_PROPOSED_FINGERPRINT,
        app_refinement_fingerprint,
    )
    backend = tmp_path / "backend"
    (backend / "app").mkdir(parents=True)
    (backend / "validation").mkdir(parents=True)
    shutil.copyfile(Path(ps.__file__), backend / "app" / "policy_synthesis.py")
    shutil.copyfile(
        Path(ps.__file__).resolve().parents[1] / "validation" / "recovery_properties.py",
        backend / "validation" / "recovery_properties.py")
    assert app_refinement_fingerprint(backend) == APP_PROPOSED_FINGERPRINT
    mutated = (backend / "app" / "policy_synthesis.py").read_text(encoding="utf-8")
    mutated = mutated.replace(
        '"tie_broken_by": "kind_preference" if len(preference_sums) > 1 else "lexicographic",',
        '"tie_broken_by": "kind-preference" if len(preference_sums) > 1 else "lexicographic",',
        1)
    assert mutated != (backend / "app" / "policy_synthesis.py").read_text(encoding="utf-8")
    (backend / "app" / "policy_synthesis.py").write_text(mutated, encoding="utf-8")
    assert app_refinement_fingerprint(backend) != APP_PROPOSED_FINGERPRINT


# --- D2 Hold 35: production synthesis carries the tie (integration) ---------
# The helper itself is unit-tested above. These prove the production
# result construction paths actually emit it, from the correct
# population in each case.


def _holds_only_upgrade_single(candidate, plan_sets):
    """Stage-2 stub: holds only for the single-cut upgrade candidate;
    every other candidate is rejected. Lets the verified tie be
    measured over a one-candidate verified population."""
    cuts = candidate.get("cuts") or []
    verdict = ("holds_within_bounds"
               if len(cuts) == 1 and cuts[0].get("kind") == "upgrade_component"
               else "violation_found")
    return {"contracts": {
        plan_set["contract_id"]: {
            "verdict": verdict, "witness": None,
            "unknown_reasons": [], "required_operations": "holds",
            "falsified_plans": []}
        for plan_set in plan_sets}}


def _rejects_all(candidate, plan_sets):
    """Stage-2 stub: rejects every candidate."""
    return {"contracts": {
        plan_set["contract_id"]: {
            "verdict": "violation_found", "witness": None,
            "unknown_reasons": [], "required_operations": "holds",
            "falsified_plans": []}
        for plan_set in plan_sets}}


def test_stage1_result_carries_tie_information_for_genuine_tie():
    """D2 Hold 35: the production Stage-1 result carries the tie
    information for the worked example's genuine tie — 3 single-cut
    alternatives tie on 2 findings / 2 advisories / 1 cut / unknown
    cost, broken by kind preference. Unknown cost stays null."""
    from backend.tests.test_p5_proposals import _run_worked_example
    _findings, result = _run_worked_example()
    assert result["status"] == "stage1_only"
    assert result["tie_information"] == {
        "tied_alternative_count": 3,
        "findings_closed_count": 2,
        "advisories_closed_count": 2,
        "cost": None,
        "tie_broken_by": "kind_preference",
    }


def test_verified_result_tie_uses_verified_population_only():
    """D2 Hold 35: the verified result's tie is computed over the
    verified alternatives only. Only the upgrade single verifies, so
    the verified tie is None — the Stage-1 tie of 3 must not leak
    into the verified result, and rejected candidates are never
    counted as verified alternatives."""
    from backend.tests.test_p5_proposals import _worked_example_inputs
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000,
        reverify=_holds_only_upgrade_single)
    assert result["status"] == "verified"
    assert len(result["alternatives"]) == 1
    assert result["alternatives"][0]["cuts"][0]["kind"] == "upgrade_component"
    assert result["tie_information"] is None
    assert result["rejected"]  # the other candidates were rejected, not tied


def test_no_verified_proposal_closest_carries_tie_information():
    """D2 Hold 35: when Stage 2 rejects every candidate, the result
    is no_verified_proposal and the closest carries the Stage-1 tie
    — the three tied singles — so the closest presentation stays
    truthful about the tie."""
    from backend.tests.test_p5_proposals import _worked_example_inputs
    graph, findings, plan_sets, controls = _worked_example_inputs()
    result = synthesize(
        graph, findings, plan_sets, controls,
        trusted_principals={"arn:aws:iam::123456789012:user/deployer"},
        deadline_seconds=10, solver_timeout_ms=5000, reverify=_rejects_all)
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "stage2_rejected_all"
    assert result["closest"] is not None
    assert result["tie_information"] == {
        "tied_alternative_count": 3,
        "findings_closed_count": 2,
        "advisories_closed_count": 2,
        "cost": None,
        "tie_broken_by": "kind_preference",
    }
