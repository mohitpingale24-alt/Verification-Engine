"""P5 policy synthesis: conflicts, UNSAT explanations, Stage-2 rejection.

The trap case (design section 5.1): a mapping-table control that
declares it falsifies the key atom, on a resource whose only plan
needs that key. Stage 1 is UNSAT and the explanation names the cut,
the plan and the atom as a blocking subset — never a bare literal,
never "minimal core".
"""

import json
from pathlib import Path

import pytest

from backend.tests.test_p5_policy_synthesis import (  # noqa: E402
    control_protect_key,
    control_remove_component,
    make_controls,
    make_findings,
    make_graph,
    make_plan_sets,
)
from backend.app.policy_synthesis import synthesize, synthesize_stage1  # noqa: E402


def trap_control():
    """Closes the direct finding by naming its CONTAINS edge, but
    declares it falsifies key:key-x — the trap of section 5.1."""
    control = control_remove_component()
    control["id"] = "remove-key:key-x@rel-1"
    control["falsifies_atoms"] = ["key:key-x"]
    return control


def single_plan_sets():
    plan_sets = make_plan_sets()
    plan_sets[0]["plans"] = plan_sets[0]["plans"][:1]  # only bkp-1 survives
    return plan_sets


def test_trap_control_stage1_unsat_names_cut_plan_and_atom():
    result = synthesize_stage1(make_graph(), make_findings(), single_plan_sets(),
                               [trap_control()])
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "unsat"
    conflict = result["conflict"]
    assert "assume_closure" in conflict["core_literals"]
    assert "assume_c1_res-1" in conflict["core_literals"]
    text = " ".join(conflict["blocking_subset"])
    assert "remove-key:key-x@rel-1" in text
    assert "key:key-x" in text
    assert "bkp-1" in text
    assert "remove-key:key-x@rel-1" in conflict["blocking_controls"]
    assert "minimal core" not in json.dumps(conflict)


def test_unsat_when_no_control_closes_a_finding():
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(),
                               [control_protect_key()])
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "unsat"
    text = " ".join(result["conflict"]["blocking_subset"])
    assert "No candidate control names a chain edge" in text
    assert "no_finding_closing_cut" in result["conflict"]["blocking_controls"]


def test_unsat_when_resource_has_no_plans():
    plan_sets = make_plan_sets()
    plan_sets[0]["plans"] = []
    result = synthesize_stage1(make_graph(), make_findings(), plan_sets,
                               [control_remove_component()])
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "unsat"
    text = " ".join(result["conflict"]["blocking_subset"])
    assert "res-1" in text
    assert "no recovery plan" in text
    assert "c1_res-1" in result["conflict"]["blocking_controls"]


def test_unsat_conflict_lists_excluded_repair_removing_control():
    denied = control_protect_key()
    denied["id"] = "deny-repair"
    denied["denies_actions"] = [
        {"action": "kms:EnableKey", "principal_arn": "arn:aws:iam::123:role/trusted",
         "resource_arn": None}]
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(),
                               [denied], trusted_principals={"arn:aws:iam::123:role/trusted"})
    assert result["status"] == "no_verified_proposal"
    text = " ".join(result["conflict"]["blocking_subset"])
    assert "deny-repair" in text


def test_empty_action_space_is_unsat_not_empty_success():
    """The section 9 stop condition in test form: an empty action
    space reports UNSAT; it never returns an empty proposal."""
    result = synthesize_stage1(make_graph(), make_findings(), make_plan_sets(), [])
    assert result["status"] == "no_verified_proposal"
    assert result["alternatives"] == []
    assert result["conflict"] is not None


# --- Stage 2 -----------------------------------------------------------------------


def rejecting_reverify(candidate, plan_sets):
    return {"contracts": {
        p["contract_id"]: {"verdict": "violation_found",
                           "witness": {"realized_killing_set": ["key:key-x"],
                                       "realized_steps": [{"action": "kms:DisableKey"}]},
                           "unknown_reasons": [], "required_operations": "holds",
                           "falsified_plans": ["bkp-1"]}
        for p in plan_sets}}


def test_stage2_rejection_records_witness_and_falsified_plans():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=rejecting_reverify)
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "stage2_rejected_all"
    assert len(result["rejected"]) == 5  # every enumerated candidate rejected
    rejected = result["rejected"][0]
    assert rejected["reason"] == "stage2_rejected"
    assert rejected["witness"]["realized_killing_set"] == ["key:key-x"]
    assert rejected["falsified_plans"] == ["bkp-1"]
    assert rejected["contract_verdicts"] == {"contract-1": "violation_found"}
    assert result["closest"]["cut_ids"] == ["remove-component:requests-2.28.0@rel-1"]
    assert result["workspace"]["state"] == "draft"


def test_stage2_second_candidate_verified_after_first_rejected():
    def selective_reverify(candidate, plan_sets):
        if "remove-component:requests-2.28.0@rel-1" in candidate["cut_ids"]:
            return rejecting_reverify(candidate, plan_sets)
        return {"contracts": {
            p["contract_id"]: {"verdict": "holds_within_bounds", "witness": None,
                               "unknown_reasons": [], "required_operations": "holds",
                               "falsified_plans": []}
            for p in plan_sets}}

    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=selective_reverify)
    assert result["status"] == "verified"
    assert result["alternatives"][0]["cut_ids"] == ["remove-component:requests-2.28.0@rel-2"]
    assert result["alternatives"][0]["findings_closed"] == ["f-followed"]
    # The four candidates containing the rel-1 cut were rejected; the
    # rel-2-only candidate verified.
    assert len(result["rejected"]) == 4
    assert all("remove-component:requests-2.28.0@rel-1" in r["candidate"]["cut_ids"]
               for r in result["rejected"])


def unknown_reverify(candidate, plan_sets):
    return {"contracts": {
        p["contract_id"]: {"verdict": "unknown", "witness": None,
                           "unknown_reasons": ["incomplete evidence: no backup inventory"],
                           "required_operations": "unknown", "falsified_plans": []}
        for p in plan_sets}}


def test_stage2_unknown_is_no_verified_proposal_with_reasons():
    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=unknown_reverify)
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "stage2_unknown_all"
    assert result["unknown_candidates"][0]["unknown_reasons"] == [
        "incomplete evidence: no backup inventory",
        "required legitimate operations unverified for contract-1"]
    assert result["closest"] is not None


def test_required_operations_violation_rejects_despite_holds_verdict():
    def reverify(candidate, plan_sets):
        return {"contracts": {
            p["contract_id"]: {"verdict": "holds_within_bounds", "witness": None,
                               "unknown_reasons": [], "required_operations": "violation",
                               "falsified_plans": []}
            for p in plan_sets}}

    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=reverify)
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "stage2_rejected_all"


def test_reverify_error_is_unknown_not_a_crash():
    def broken_reverify(candidate, plan_sets):
        raise RuntimeError("engine unavailable")

    result = synthesize(make_graph(), make_findings(), make_plan_sets(), make_controls(),
                        reverify=broken_reverify)
    assert result["status"] == "no_verified_proposal"
    assert result["reason"] == "stage2_unknown_all"
    assert result["unknown_candidates"][0]["unknown_reasons"] == [
        "reverification error: RuntimeError"]
