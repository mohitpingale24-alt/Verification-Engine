"""Recovery-containment objective experiment; no AWS or application DB writes."""
import ast
from copy import deepcopy
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.recovery_closure import (
    _RecoveryClosureReference, generated_recovery_closure_cases,
    recovery_closure_reference_analyze, OBJECTIVES, DENY, CANCEL, ENABLE, START)

CASES = list(generated_recovery_closure_cases())
SUPPORTED = [case for case in CASES if case["comparable"]]


def named(identity):
    return deepcopy(next(case for case in CASES if case["id"] == identity))


def model_for(case, objective="strategy_specific"):
    return _RecoveryClosureReference(case["snapshot"], case["contract"], case["bounds"], objective)


@pytest.mark.parametrize("objective", OBJECTIVES)
@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_numeric_objective_matches_hand_derived_obligation(case, objective):
    original = deepcopy(case)
    actual = recovery_closure_reference_analyze(case["snapshot"], case["contract"], case["bounds"], objective=objective)
    assert actual["model_status"] == case["hand_checked_statuses"][objective], (case["id"], objective, actual)
    assert actual["supported"] is case["comparable"]
    assert actual["complete"] is case["comparable"]
    assert actual.get("phase_entries_preserve_tick_budget_belief_observation", True)
    assert actual["live_cloud_verified"] is False
    assert actual["provider_conformance_verified"] is False
    assert case == original


@pytest.mark.parametrize("objective", OBJECTIVES[:2])
@pytest.mark.parametrize("case", SUPPORTED, ids=[case["id"] for case in SUPPORTED])
def test_production_objective_matches_numeric_reference(case, objective):
    inputs = deepcopy({key: case[key] for key in ("snapshot", "contract", "bounds")})
    inputs["bounds"]["containment_timing"]["recovery_containment"] = objective
    original = deepcopy(inputs)
    expected = recovery_closure_reference_analyze(**inputs)
    actual = analyze_inventory(**inputs)
    timed = actual["strategy"]["timed_model"]
    assert timed["model_status"] == expected["model_status"], (case["id"], objective, expected, timed)
    assert timed["model_recovery_strategy_verified"] is expected["model_recovery_strategy_verified"]
    assert timed["model_overall_restore_deadline_verified"] is expected["model_overall_restore_deadline_verified"]
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["overall_restore_deadline_verified"] is False
    assert actual["summary"]["live_cloud_verified"] is False
    assert inputs == original


def test_unused_dangerous_key_is_avoided_instead_of_enabled():
    case = named("unused-disabled-disablekey-safeenabled-deny0")
    model = model_for(case)
    root_world = next(iter(model.root[3]))
    assert model.safe(root_world.frame)
    recovery_token = (*model.root[:2], 1, *model.root[3:])
    assert model.transition(recovery_token, (1, ENABLE, 1)) == (True, frozenset())
    bad, children = model.transition(recovery_token, (1, START, 0))
    assert bad is False and children
    assert model.solve() == "winning_within_model"
    assert any(before[0] == 0 and model.results[after] is True for before, after in model.phase_entries)
    assert model_for(case, "conservative").solve() == "no_winning_strategy"


def test_intermediate_cancellation_is_rejected_before_enable_request():
    case = named("chosen-pendingdeletion-schedulekeydeletion-deny0-delay0-budget0")
    model = model_for(case)
    token = (*model.root[:2], 1, *model.root[3:])
    bad, children = model.transition(token, (1, CANCEL, 0))
    assert bad is True and not children
    assert any(witness["operation"] == "kms:CancelKeyDeletion" and witness["key_states"] == [1]
               and witness["attack_budget_remaining"] == 0 for witness in model.unsafe_witnesses)
    # No EnableKey action has been issued. Checking only a later goal state
    # cannot establish this required cancellation-prefix rejection.
    assert all(witness["operation"] != "kms:EnableKey" for witness in model.unsafe_witnesses)


def test_failed_safe_recovery_handoff_backtracks_to_effective_denial():
    case = named("chosen-disabled-disablekey-deny1-delay0-budget0")
    model = model_for(case)
    assert model.solve() == "winning_within_model"
    edges = model.graph[model.root]
    recovery = next(children for action, _, children in edges if action == "enter_recovery")
    assert all(model.results[child] is False for child in recovery)
    denial_edges = [children for action, bad, children in edges if isinstance(action, tuple) and action[1] == DENY and bad is False]
    assert any(children and all(model.results[child] is True for child in children) for children in denial_edges)


def test_known_current_attack_remains_uncontained_at_zero_budget():
    case = named("enabled-authority-deny0-budget0")
    model = model_for(case)
    assert all(world.attacks_left == 0 for world in model.root[3])
    assert model.contained(model.root[3]) is False
    assert model.solve() == "no_winning_strategy"


def test_hidden_worlds_require_one_observation_compatible_backup_choice():
    hidden = model_for(named("hidden-keys-visible0-deadline4"))
    visible = model_for(named("hidden-keys-visible1-deadline4"))
    assert hidden.solve() == "no_winning_strategy"
    assert visible.solve() == "winning_within_model"
    assert hidden.max_width > 1 and visible.max_width > 1


def test_default_objective_remains_conservative_and_inputs_are_unmodified():
    case = named("unused-disabled-disablekey-safeenabled-deny0")
    case["bounds"]["containment_timing"].pop("recovery_containment")
    original = deepcopy(case)
    result = recovery_closure_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["objective"] == "conservative" and result["model_status"] == "no_winning_strategy"
    assert case == original


def test_state_limit_returns_incomplete_unknown_without_positive_flags():
    case = named("unused-disabled-disablekey-safeenabled-deny0")
    case["bounds"]["max_states"] = 1
    result = recovery_closure_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is True and result["complete"] is False and result["model_status"] == "unknown"
    assert result["model_recovery_strategy_verified"] is False and result["model_overall_restore_deadline_verified"] is False


def test_all_conservative_reference_wins_remain_winning_under_selected_safe_continuation():
    for case in SUPPORTED:
        if case["hand_checked_statuses"]["conservative"] == "winning_within_model":
            assert case["hand_checked_statuses"]["strategy_specific"] == "winning_within_model"


def test_extension_and_transitive_numeric_reference_import_no_production_code():
    root = Path(__file__).resolve().parents[2]
    allowed = {"__future__", "collections", "copy", "dataclasses", "datetime", "fnmatch", "itertools",
               "math", "time", "reference", "joint_recovery"}
    for relative in ("backend/validation/recovery_closure.py", "backend/validation/joint_recovery.py", "backend/validation/reference.py"):
        tree = ast.parse((root / relative).read_text())
        imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        imports += [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        assert set(imports) <= allowed
        assert not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                       and node.func.id in {"__import__", "eval", "exec"} for node in ast.walk(tree))


def test_matrix_exposes_scope_and_both_unsafe_and_overconservative_ablation_errors():
    assert len(SUPPORTED) >= 70
    assert len({case["family"] for case in CASES}) >= 8
    assert all(case["hand_checked_reason"] and case["input_kind"] == "generated_model_test" for case in CASES)
    assert any(case["hand_checked_statuses"]["conservative"] == "no_winning_strategy"
               and case["hand_checked_statuses"]["strategy_specific"] == "winning_within_model" for case in SUPPORTED)
    assert any(case["hand_checked_statuses"]["current_attack_only"] == "winning_within_model"
               and case["hand_checked_statuses"]["strategy_specific"] == "no_winning_strategy" for case in SUPPORTED)
    assert len([case for case in CASES if not case["comparable"]]) == 4
