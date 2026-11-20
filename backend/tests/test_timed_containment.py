"""Adversarial delay/observation checks; fixtures never enter application data."""
from copy import deepcopy
import json

import pytest
from pydantic import ValidationError

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import Model, State
from backend.app.engine.timed import synthesize_timed_containment
from backend.app.schemas import Bounds, ContainmentTiming
from backend.tests.test_engine import ATTACKER, OTHER, RECOVERY, BOUNDS, configuration, policy, principal


def timing(minimum=0, maximum=0, **overrides):
    return {"tick_seconds": 1.0, "horizon_ticks": 4,
            "operation_delays": {operation: {"min_ticks": minimum if operation == "iam:PutRolePolicy" else 0,
                                              "max_ticks": maximum if operation == "iam:PutRolePolicy" else 0}
                                 for operation in ("iam:PutRolePolicy", "kms:EnableKey", "kms:CancelKeyDeletion")},
            "observation_lag_ticks": 0, "observation_fields": list(State.__dataclass_fields__),
            "initial_attacker_role_arns": [ATTACKER], "sessions_complete": True,
            "assumptions_reference": "Generated local software-check assumptions; no cloud evidence",
            "max_belief_states": 1000, **overrides}


def scenario(actions=None, **kwargs):
    snapshot, contract = configuration(actions or ["backup:DeleteRecoveryPoint"], locked=False, **kwargs)
    snapshot["principals"][1]["identity_policies"].append(policy("iam:PutRolePolicy"))
    return snapshot, contract


def assess(profile, actions=None, **bounds):
    snapshot, contract = scenario(actions)
    return analyze_inventory(snapshot, contract, {**BOUNDS, **bounds, "containment_timing": profile})


def test_atomic_win_does_not_establish_delayed_containment():
    immediate = assess(timing())
    delayed = assess(timing(1, 1))
    assert immediate["strategy"]["atomic_model_status"] == delayed["strategy"]["atomic_model_status"] == "winning_within_model"
    assert immediate["strategy"]["timed_model"]["model_status"] == "winning_within_model"
    assert delayed["strategy"]["timed_model"]["model_status"] == "no_winning_strategy"
    witness = delayed["strategy"]["timed_model"]["policy"]["nodes"][0]["rejected_choices"][0]
    assert witness["attacker_action"]["action"] == "backup:DeleteRecoveryPoint"
    assert witness["world"]["pending_effects"]


def test_mixed_zero_delay_checks_late_effect_not_only_immediate():
    result = assess(timing(0, 1))["strategy"]["timed_model"]
    assert result["model_status"] == "no_winning_strategy"


def test_wait_consumes_containment_time_without_attack_or_response_action():
    result = assess(timing(3, 3), ["kms:DisableKey"], attack_depth=0)["strategy"]["timed_model"]
    assert result["model_status"] == "winning_within_model"
    nodes = result["policy"]["nodes"]
    assert max(n["elapsed_ticks"] for n in nodes) == 3
    wait_nodes = [n for n in nodes if n.get("defender_action", {}).get("action") == "wait"]
    assert wait_nodes and all(n["response_actions_remaining"] == BOUNDS["recovery_depth"] - 1 for n in wait_nodes)
    assert all(w["attacker_actions_remaining"] == 0 for n in nodes for w in n["possible_worlds"])


def test_containment_horizon_does_not_accept_a_future_effect():
    result = assess(timing(3, 3, horizon_ticks=2), ["kms:DisableKey"], attack_depth=0)["strategy"]["timed_model"]
    assert result["model_status"] == "no_winning_strategy"
    assert result["synthesis_complete"]


def test_hidden_observation_merges_possible_physical_states():
    result = assess(timing(1, 2, observation_lag_ticks=1, observation_fields=["deleted"]), ["kms:DisableKey"])["strategy"]["timed_model"]
    assert result["model_status"] == "winning_within_model"
    assert result["maximum_belief_size"] > 1
    assert any(n["belief_size"] > 1 for n in result["policy"]["nodes"])
    for edge in result["policy"]["edges"]:
        assert set(edge["observation"]["fields"]) == {"deleted"}
    assert all(n["elapsed_ticks"] >= n["observation"]["observed_tick"] >= n["elapsed_ticks"] - 1
               for n in result["policy"]["nodes"])


def test_belief_limit_reports_unknown_instead_of_pruning_hidden_states():
    result = assess(timing(1, 2, observation_fields=["deleted"], max_belief_states=1), ["kms:DisableKey"])["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert result["synthesis_complete"] is False
    assert "max_belief_states" in result["limit_reached"]


def test_pending_changes_must_drain_and_real_aws_win_is_never_claimed():
    result = assess(timing(1, 2), ["kms:DisableKey"])["strategy"]["timed_model"]
    assert result["model_winning"]
    assert result["actual_aws_mode_b_verified"] is False
    assert result["automatically_executable"] is False
    assert result["recovery_strategy_verified"] is False
    assert result["overall_restore_deadline_verified"] is False
    terminals = [n for n in result["policy"]["nodes"] if n.get("terminal")]
    assert terminals and all(not w["pending_effects"] for n in terminals for w in n["possible_worlds"])
    for n in result["policy"]["nodes"]:
        if n.get("defender_action", {}).get("action") == "iam:PutRolePolicy":
            assert n["defender_action"]["delay_ticks"] == {"min_ticks": 1, "max_ticks": 2}
            assert all(g["type"] != "effectiveness" for g in n["defender_action"]["guards"])


def test_missing_needed_delay_remains_unknown():
    result = assess(timing(operation_delays={}))["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert any("No declared effect-delay" in r for r in result["unknown_reasons"])


def test_unneeded_repair_delay_does_not_block_a_complete_deny_strategy():
    result = assess(timing(operation_delays={"iam:PutRolePolicy": {"min_ticks": 0, "max_ticks": 0}}))["strategy"]["timed_model"]
    assert result["model_status"] == "winning_within_model"


def test_incomplete_attacker_policy_layers_remain_unknown():
    snapshot, contract = scenario()
    snapshot["principals"][0]["coverage"]["scp"] = "unknown"
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": timing()})["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"


def test_recovery_authority_cannot_also_be_declared_compromised():
    result = assess(timing(initial_attacker_role_arns=[ATTACKER, RECOVERY]))["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert any("overlaps" in r for r in result["unknown_reasons"])


def test_incomplete_session_list_remains_unknown():
    result = assess(timing(sessions_complete=False))["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert any("session" in r for r in result["unknown_reasons"])


def test_uncollected_attacker_role_remains_unknown():
    result = assess(timing(initial_attacker_role_arns=[OTHER]))["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert any(OTHER in r for r in result["unknown_reasons"])


def test_extra_existing_attacker_role_changes_the_strategy():
    snapshot, contract = scenario()
    snapshot["principals"].append(principal(OTHER, ["backup:DeleteRecoveryPoint"]))
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": timing(initial_attacker_role_arns=[ATTACKER, OTHER])})
    assert result["strategy"]["atomic_model_status"] == "winning_within_model"
    assert result["strategy"]["timed_model"]["model_status"] == "no_winning_strategy"


def test_common_deny_can_target_a_role_acquired_in_only_one_hidden_world():
    snapshot, contract = scenario(["sts:AssumeRole"])
    derived = principal(OTHER, ["kms:DisableKey"])
    derived["trust_policy"] = policy("sts:AssumeRole", Principal={"AWS": ATTACKER})
    snapshot["principals"].append(derived)
    profile = timing(1, 1, horizon_ticks=2, observation_fields=["keys"])
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": profile})["strategy"]["timed_model"]
    assert result["model_status"] == "winning_within_model"
    assert result["maximum_belief_size"] > 1
    assert any(n.get("defender_action", {}).get("resource_id") == OTHER for n in result["policy"]["nodes"])


def test_input_and_profile_are_not_mutated_and_evidence_is_serializable():
    snapshot, contract = scenario(["kms:DisableKey"])
    bounds = {**BOUNDS, "containment_timing": timing(1, 2)}
    before = deepcopy((snapshot, contract, bounds))
    result = analyze_inventory(snapshot, contract, bounds)
    assert (snapshot, contract, bounds) == before
    json.dumps(result, allow_nan=False)
    assert result["strategy"]["timed_model"]["profile"] == bounds["containment_timing"]


def test_expired_shared_budget_never_reports_timed_win():
    snapshot, contract = scenario()
    model = Model(snapshot, contract, {**BOUNDS, "containment_timing": timing()})
    model.deadline = 0
    result = synthesize_timed_containment(model)
    assert result["model_status"] == "unknown"
    assert result["synthesis_complete"] is False


def test_absent_profile_has_no_implicit_timing_assumptions():
    snapshot, contract = scenario()
    result = analyze_inventory(snapshot, contract, BOUNDS)["strategy"]["timed_model"]
    assert result["status"] == "not_configured"
    assert result["model_status"] == "unknown"
    assert Bounds().containment_timing is None


@pytest.mark.parametrize("field,value", [
    ("tick_seconds", 0), ("tick_seconds", float("inf")), ("tick_seconds", "1"),
    ("tick_seconds", True), ("horizon_ticks", 0), ("horizon_ticks", "3"),
    ("horizon_ticks", True), ("observation_lag_ticks", 5), ("observation_lag_ticks", 1.0),
    ("max_belief_states", 0), ("sessions_complete", "true"), ("sessions_complete", 1),
    ("observation_fields", []), ("observation_fields", ["keys", "keys"]),
    ("observation_fields", ["unknown"]), ("initial_attacker_role_arns", []),
    ("initial_attacker_role_arns", [ATTACKER, ATTACKER]),
    ("initial_attacker_role_arns", ["arn:aws:sts::123456789012:assumed-role/Production/session"]),
    ("assumptions_reference", " "),
    ("operation_delays", {"iam:PutRolePolicy": {"min_ticks": 2, "max_ticks": 1}}),
    ("operation_delays", {"iam:PutRolePolicy": {"min_ticks": False, "max_ticks": 1}}),
    ("operation_delays", {"unsupported": {"min_ticks": 0, "max_ticks": 1}}),
])
def test_timing_input_refuses_unsupported_or_coerced_assumptions(field, value):
    with pytest.raises(ValidationError):
        ContainmentTiming.model_validate(timing(**{field: value}))


def test_invalid_direct_engine_profile_is_unknown():
    result = assess(timing(horizon_ticks="4"))["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert result["unknown_reasons"] == ["The supplied containment timing profile is invalid"]
