"""Joint oracle differential tests; generated facts never enter the app DB."""
import ast
from copy import deepcopy
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.joint_recovery import (
    generated_joint_recovery_cases, joint_recovery_reference_analyze,
    _JointReference, Frame, ENABLE, ASSUME, START)

CASES = list(generated_joint_recovery_cases())


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_joint_oracle_matches_independent_hand_obligation(case):
    original = deepcopy(case)
    result = joint_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["model_status"] == case["hand_checked_model_status"], (case["id"], result)
    assert result["supported"] is True and result["complete"] is True
    assert result.get("phase_entries_preserve_tick_budget_belief_observation", True) is True
    assert case == original


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_joint_application_matches_independent_oracle(case):
    original = deepcopy(case)
    expected = joint_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    actual = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])
    timed = actual["strategy"]["timed_model"]
    assert timed["model_status"] == expected["model_status"], (case["id"], expected, timed)
    assert timed["model_recovery_strategy_verified"] is expected["model_recovery_strategy_verified"]
    assert timed["model_overall_restore_deadline_verified"] is expected["model_overall_restore_deadline_verified"]
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["overall_restore_deadline_verified"] is False
    assert actual["summary"]["live_cloud_verified"] is False
    assert case == original


def named(identity):
    return deepcopy(next(case for case in CASES if case["id"] == identity))


def model_for(case):
    return _JointReference(case["snapshot"], case["contract"], case["bounds"])


def test_joint_graph_composes_real_containment_with_no_budget_time_or_observation_reset():
    case = named("contain-service-race-pendingdeletion-delay0-deadline5")
    model = model_for(case)
    assert model.solve() == "winning_within_model"
    assert model.phase_entries
    assert any(before[0] == 1 and before[1] == case["bounds"]["recovery_depth"] - 1
               for before, _ in model.phase_entries)
    for before, after in model.phase_entries:
        assert before[0] == after[0] >= 1
        assert before[1] == after[1] <= case["bounds"]["recovery_depth"] - 1
        assert before[2] == 0 and after[2] == 1
        assert before[3:] == after[3:]
        assert "restore_jobs" not in dict(after[-1][1])
        assert "application_validation" not in dict(after[-1][1])


def test_joint_oracle_distinguishes_pointwise_survivors_from_a_common_choice():
    hidden = model_for(named("hidden-survivor-visible0-deadline5"))
    visible = model_for(named("hidden-survivor-visible1-deadline5"))
    assert hidden.solve() == "no_winning_strategy"
    assert visible.solve() == "winning_within_model"
    uncertain_entries = [after for _, after in hidden.phase_entries if len(after[3]) > 1]
    assert uncertain_entries
    for token in uncertain_entries:
        assert all(hidden.repairable(world.frame) for world in token[3])
        assert not any(action and action[1] == START for action in hidden.actions(1, token[3]))


def test_joint_role_credentials_are_unavailable_until_delayed_event_arrives():
    case = next(deepcopy(case) for case in CASES if case["family"] == "bounded_acquisition_repair_job_intervals")
    model = model_for(case)
    elapsed, responses, _, belief, observation = model.root
    token = elapsed, responses, 1, belief, observation
    assert all(not world.actors & (1 << 3) for world in belief)
    assert not any(action and action[0] == 3 for action in model.actions(1, belief))
    bad, children = model.transition(token, (1, ASSUME, 3))
    assert bad is False and children
    # max one-tick acquisition in this chosen profile delivers by tick one.
    assert all(world.actors & (1 << 3) for child in children for world in child[3])


def test_joint_pending_deletion_needs_two_distinct_service_state_repairs():
    case = named("serial-a1-helper0-pendingdeletion-deadline4")
    model = model_for(case)
    assert model.initial_keys == (2,)
    actions = model.actions(1, model.root[3])
    assert not any(action and action[1] == ENABLE for action in actions)
    assert model.solve() == "winning_within_model"
    assert any(world.frame.keys == (1,) for token in model.graph for world in token[3])
    assert any(world.frame.keys == (0,) for token in model.graph for world in token[3])


def test_joint_durable_handoff_requires_denial_before_key_repair_reopens_attacker():
    for can_deny in (False, True):
        case = named(f"durable-disabled-disablekey-deny{int(can_deny)}")
        model = model_for(case)
        assert not model.attack_states(next(iter(model.root[3])).frame)
        assert model.durable_containment(next(iter(model.root[3])).frame) is False
        assert model.solve() == ("winning_within_model" if can_deny else "no_winning_strategy")
        if can_deny:
            assert all(all(world.frame.denied & 1 for world in token[3]) for _, token in model.phase_entries)


def test_joint_generated_matrix_covers_real_joint_uncertainty_and_explicit_scope():
    assert len(CASES) >= 150
    assert len({case["family"] for case in CASES}) >= 15
    assert {case["hand_checked_model_status"] for case in CASES} == {"winning_within_model", "no_winning_strategy", "unknown"}
    assert all(case["hand_checked_reason"] and case["input_kind"] == "generated_model_test" for case in CASES)
    assert any(len(case["contract"]["backup_ids"]) == 2 for case in CASES)
    assert any(len(case["snapshot"]["principals"]) == 4 for case in CASES)


def test_joint_oracle_and_transitive_local_dependency_import_no_production_code():
    root = Path(__file__).resolve().parents[2]
    for path in (root / "backend/validation/joint_recovery.py", root / "backend/validation/reference.py"):
        tree = ast.parse(path.read_text())
        names = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        names += [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        # Explicit imports make transitive independence auditable. In
        # particular, importlib cannot quietly load a production helper.
        allowed = {"__future__", "collections", "copy", "dataclasses", "datetime", "fnmatch",
                   "itertools", "math", "time", "reference"}
        assert set(names) <= allowed
        assert not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {"__import__", "eval", "exec"}
                       for node in ast.walk(tree))
        assert not any(isinstance(node, ast.ImportFrom) and node.level and node.module != "reference" for node in ast.walk(tree))


@pytest.mark.parametrize("mutate", [
    lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Condition={"StringEquals": {"x": "y"}}),
    lambda s, c, b: s["principals"][1]["identity_policies"][0]["Statement"][0].update(Action="kms:*"),
    lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Action="sts:AssumeRole"),
    lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Action="iam:UpdateAssumeRolePolicy"),
    lambda s, c, b: s["principals"][1]["coverage"].update(identity_policies_complete=False),
    lambda s, c, b: s["principals"][1].update(request_context={"aws:PrincipalTag/Name": "x"}),
    lambda s, c, b: s["principals"][2]["trust_policy"]["Statement"][0].update(Condition={"StringEquals": {"x": "y"}}),
    lambda s, c, b: s["resources"][1]["properties"]["key_policy"]["Statement"][0].update(Principal={"AWS": c["recovery_principal_arn"]}),
    lambda s, c, b: s["resources"][2]["properties"].update(lock_mode="governance"),
    lambda s, c, b: s["relationships"].append({"source": c["backup_ids"][0], "target": c["workload_id"], "kind": "depends_on"}),
    lambda s, c, b: b["containment_timing"].update(horizon_ticks=13),
    lambda s, c, b: b["containment_timing"].update(observation_lag_ticks=3),
    lambda s, c, b: b["containment_timing"]["recovery"].update(deadline_ticks=True),
    lambda s, c, b: b["containment_timing"]["recovery"]["operation_delays"]["kms:EnableKey"].update(max_ticks=5),
    lambda s, c, b: b["containment_timing"]["recovery"].update(restore_outcomes=["COMPLETED", "COMPLETED"]),
    lambda s, c, b: c.update(destination=None),
    lambda s, c, b: s["principals"][1].update(coverage=[]),
    lambda s, c, b: b.update(timeout_seconds=float("inf")),
    lambda s, c, b: b.update(timeout_seconds=True),
    lambda s, c, b: b["containment_timing"]["recovery"].update(observation_fields=[["keys"]]),
    lambda s, c, b: c.update(rpo_minutes=float("inf")),
    lambda s, c, b: s["resources"][1]["properties"].update(state=[]),
])
def test_joint_refuses_unsupported_real_facts_before_structural_policy_projection(mutate):
    case = deepcopy(CASES[0])
    mutate(case["snapshot"], case["contract"], case["bounds"])
    original = deepcopy(case)
    result = joint_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["model_status"] == "unknown" and result["supported"] is False and result["complete"] is False
    assert result["reason"]
    assert case == original


def test_joint_refuses_unsupported_helper_trust_without_erasing_it():
    case = named("serial-a1-helper1-enabled-deadline3")
    case["snapshot"]["principals"][3]["trust_policy"]["Statement"][0]["Principal"] = {"AWS": "*"}
    result = joint_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is False and result["model_status"] == "unknown"


def test_joint_refuses_a_shared_encryption_key_instead_of_claiming_distinct_failure_paths():
    case = named("serial-a2-helper0-enabled-deadline2")
    all_keys = [r for r in case["snapshot"]["resources"] if r["type"] == "kms_key"]
    second_key = all_keys[1]["id"]
    for relationship in case["snapshot"]["relationships"]:
        if relationship["target"] == second_key:
            relationship["target"] = all_keys[0]["id"]
    case["snapshot"]["resources"] = [r for r in case["snapshot"]["resources"] if r["id"] != second_key]
    result = joint_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is False and result["model_status"] == "unknown"
    assert "Distinct" in result["reason"]


def test_joint_budget_exhaustion_returns_unknown_without_a_partial_positive_claim():
    case = named("serial-a1-helper0-enabled-deadline2")
    case["bounds"]["max_states"] = 1
    result = joint_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is True and result["complete"] is False and result["model_status"] == "unknown"
    assert result["model_recovery_strategy_verified"] is False


def test_joint_state_encoding_keeps_each_alternative_key_and_deleted_backup_separate():
    case = named("mixed-keys-helper0-enabled-disabled-deadline2")
    model = model_for(case)
    assert model.initial_keys == (0, 1)
    left, right = Frame((0, 1), deleted=1), Frame((0, 1), deleted=2)
    assert model.projection(left, ("deleted",)) != model.projection(right, ("deleted",))
    assert model.submit_ok(left, 1 << 1, 0) is False
    assert model.submit_ok(right, 1 << 1, 0) is True
