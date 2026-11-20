"""Generated local cases never populate the normal application workspace."""
from copy import deepcopy
from dataclasses import replace
import json

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import Model
from backend.app.engine.common_recovery import Event, Frame, RecoveryGame, RecoveryWorld
from backend.app.engine.timed import synthesize_timed_containment
from backend.tests.test_engine import ATTACKER, RECOVERY, RESTORE, OTHER, KEY, RP, BOUNDS, configuration, policy, principal
from backend.tests.test_timed_containment import timing, scenario


def recovery_profile(**overrides):
    return {"deadline_ticks": 8, "sessions_valid_through_tick": 8,
            "operation_delays": {operation: {"min_ticks": 0, "max_ticks": 0} for operation in
                                 ("sts:AssumeRole", "kms:EnableKey", "kms:CancelKeyDeletion", "backup:StartRestoreJob",
                                  "backup:WaitForRestoreCompletion", "application:Validate")},
            "observation_fields": ["keys", "restore_jobs", "application_validation"],
            "restore_outcomes": ["COMPLETED"], "validation_outcomes": ["passed"],
            "assumptions_reference": "Generated verification assumptions; no actual execution evidence", **overrides}


def assess(recovery=None, *, profile=None, snapshot=None, contract=None, **bounds):
    if snapshot is None:
        snapshot, contract = configuration()
    snapshot = deepcopy(snapshot)
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    return analyze_inventory(snapshot, contract, {**BOUNDS, **bounds,
                             "containment_timing": profile or timing(recovery=recovery or recovery_profile())})["strategy"]["timed_model"]


def test_joint_zero_delay_goal_requires_observed_completion_and_validation():
    result = assess(recovery_profile(deadline_ticks=2))
    assert result["model_status"] == "winning_within_model"
    assert result["goal"] == "containment_and_validated_recovery"
    assert result["model_recovery_strategy_verified"] and result["model_overall_restore_deadline_verified"]
    assert not result["recovery_strategy_verified"] and not result["overall_restore_deadline_verified"]
    assert not result["actual_aws_mode_b_verified"] and not result["automatically_executable"]
    nodes = result["recovery_workflow"]["policy"]["nodes"]
    assert [n.get("defender_action", {}).get("action") for n in nodes] == ["backup:StartRestoreJob", "application:Validate", None]
    assert nodes[-1]["elapsed_ticks"] == 2
    assert nodes[-1]["observation"]["fields"]["application_validation"] == ["passed"]
    json.dumps(result, allow_nan=False)


def test_async_completion_proceeds_on_wait_without_a_wait_api_request():
    profile = recovery_profile(deadline_ticks=5)
    profile["operation_delays"]["backup:WaitForRestoreCompletion"] = {"min_ticks": 3, "max_ticks": 3}
    result = assess(profile)
    assert result["model_winning"]
    nodes = result["recovery_workflow"]["policy"]["nodes"]
    assert any(n.get("defender_action", {}).get("action") == "wait" and n["possible_worlds"][0]["pending_effects"] for n in nodes)
    assert all(n.get("defender_action", {}).get("action") != "backup:WaitForRestoreCompletion" for n in nodes)
    assert max(n["elapsed_ticks"] for n in nodes) == 4


def test_absolute_deadline_includes_time_already_spent_containing():
    snapshot, contract = scenario(["kms:DisableKey"])
    local = recovery_profile(deadline_ticks=4)
    result = assess(profile=timing(3, 3, recovery=local), snapshot=snapshot, contract=contract, attack_depth=0)
    assert result["model_status"] == "no_winning_strategy"
    assert not result["model_overall_restore_deadline_verified"]
    local["deadline_ticks"] = 5
    result = assess(profile=timing(3, 3, recovery=local), snapshot=snapshot, contract=contract, attack_depth=0)
    assert result["model_winning"]
    nodes = result["recovery_workflow"]["policy"]["nodes"]
    assert nodes[0]["elapsed_ticks"] == 3 and max(n["elapsed_ticks"] for n in nodes) == 5
    assert nodes[0]["response_actions_remaining"] == BOUNDS["recovery_depth"] - 1


@pytest.mark.parametrize("restore,validation", [(["FAILED"], ["passed"]), (["ABORTED"], ["passed"]),
                                               (["COMPLETED", "FAILED"], ["passed"]),
                                               (["COMPLETED"], ["passed", "failed"])])
def test_every_supplied_failure_outcome_defeats_a_finite_guarantee(restore, validation):
    result = assess(recovery_profile(deadline_ticks=4, restore_outcomes=restore, validation_outcomes=validation))
    assert result["model_status"] == "no_winning_strategy"
    assert not result["model_recovery_strategy_verified"]


def test_mixed_zero_intervals_check_the_latest_completion():
    profile = recovery_profile(deadline_ticks=3)
    profile["operation_delays"]["backup:StartRestoreJob"] = {"min_ticks": 0, "max_ticks": 2}
    profile["operation_delays"]["backup:WaitForRestoreCompletion"] = {"min_ticks": 0, "max_ticks": 2}
    result = assess(profile)
    assert result["model_status"] == "no_winning_strategy"
    profile["deadline_ticks"] = 5
    assert assess(profile)["model_winning"]


def test_stale_validation_observation_consumes_absolute_deadline():
    profile = recovery_profile(deadline_ticks=2)
    assert assess(profile=timing(observation_lag_ticks=1, recovery=profile))["model_status"] == "no_winning_strategy"
    profile["deadline_ticks"] = 3
    result = assess(profile=timing(observation_lag_ticks=1, recovery=profile))
    assert result["model_winning"]
    assert max(n["elapsed_ticks"] for n in result["recovery_workflow"]["policy"]["nodes"]) == 3


def test_hidden_pointwise_plans_do_not_prove_a_common_recovery_strategy():
    snapshot, contract = scenario(["kms:DisableKey"])
    recovery = recovery_profile(deadline_ticks=6, observation_fields=["restore_jobs", "application_validation"])
    result = assess(profile=timing(1, 1, horizon_ticks=1, observation_fields=["deleted"], recovery=recovery),
                    snapshot=snapshot, contract=contract, attack_depth=1)
    assert result["model_status"] == "no_winning_strategy"
    roots = result["recovery_workflow"]["policy"]["nodes"]
    assert roots and roots[0]["belief_size"] > 1
    assert result["recovery_workflow"]["root_selection"].startswith("Evaluated")
    recovery["observation_fields"].append("keys")
    result = assess(profile=timing(1, 1, horizon_ticks=1, observation_fields=["deleted"], recovery=recovery),
                    snapshot=snapshot, contract=contract, attack_depth=1)
    assert result["model_winning"]
    root = result["recovery_workflow"]["policy"]["nodes"][0]
    assert root["belief_size"] > 1
    assert set(root["observation"]["fields"]) == {"deleted"}
    assert root["defender_action"]["action"] == "wait"
    assert any(n.get("defender_action", {}).get("action") == "kms:EnableKey" for n in result["recovery_workflow"]["policy"]["nodes"])


def test_needed_missing_interval_and_unobservable_validation_remain_unknown():
    profile = recovery_profile(operation_delays={})
    result = assess(profile)
    assert result["model_status"] == "unknown"
    assert any("No declared recovery" in reason for reason in result["unknown_reasons"])
    result = assess(recovery_profile(observation_fields=["keys"]))
    assert result["model_status"] == "unknown"
    assert not result["model_recovery_strategy_verified"]


def test_expired_credential_observation_is_unknown_even_if_job_might_finish():
    result = assess(recovery_profile(sessions_valid_through_tick=1))
    assert result["model_status"] == "unknown"
    assert any("credential-validity" in reason for reason in result["unknown_reasons"])
    assert assess(recovery_profile(sessions_valid_through_tick=2, deadline_ticks=2))["model_winning"]


def test_job_observation_requires_separate_describe_authorization():
    snapshot, contract = configuration()
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": timing(recovery=recovery_profile())})["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"
    assert any("DescribeRestoreJob" in reason for reason in result["unknown_reasons"])
    snapshot["principals"][1]["coverage"]["identity_policies_complete"] = False
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": timing(recovery=recovery_profile())})["strategy"]["timed_model"]
    assert result["model_status"] == "unknown"


def test_service_completion_does_not_recheck_submitters_revoked_permissions():
    snapshot, contract = configuration()
    model = Model(snapshot, contract, BOUNDS)
    state = replace(model.initial, denied_roles=frozenset({RECOVERY}))
    assert model.restore_checks(state, model.inventory.get(RP), model.trusted)[0] == "violation"
    assert model.runtime_restore_checks(state, model.inventory.get(RP))[0] == "holds"
    denied_service = replace(state, denied_roles=frozenset({RECOVERY, RESTORE}))
    assert model.runtime_restore_checks(denied_service, model.inventory.get(RP))[0] == "violation"


def test_assumed_actor_is_available_only_when_credentials_arrive():
    snapshot, contract = configuration()
    snapshot["principals"][1]["identity_policies"] = [policy(["sts:AssumeRole", "backup:DescribeRestoreJob"])]
    derived = principal(OTHER, ["backup:StartRestoreJob", "iam:PassRole", "backup:DescribeRestoreJob"])
    derived["trust_policy"] = policy("sts:AssumeRole", Principal={"AWS": RECOVERY})
    snapshot["principals"].append(derived)
    profile = recovery_profile(deadline_ticks=4)
    profile["operation_delays"]["sts:AssumeRole"] = {"min_ticks": 2, "max_ticks": 2}
    result = assess(profile, snapshot=snapshot, contract=contract)
    assert result["model_winning"]
    nodes = result["recovery_workflow"]["policy"]["nodes"]
    assert nodes[0]["defender_action"]["action"] == "sts:AssumeRole"
    assert OTHER not in nodes[1]["possible_worlds"][0]["available_recovery_actors"]
    submit = next(n for n in nodes if n.get("defender_action", {}).get("action") == "backup:StartRestoreJob")
    assert submit["elapsed_ticks"] == 2 and submit["defender_action"]["actor"] == OTHER


def test_shared_expired_budget_cannot_prove_joint_goal():
    snapshot, contract = configuration()
    model = Model(snapshot, contract, {**BOUNDS, "containment_timing": timing(recovery=recovery_profile())})
    model.deadline = 0
    result = synthesize_timed_containment(model)
    assert result["model_status"] == "unknown" and not result["synthesis_complete"]
    assert not result["model_recovery_strategy_verified"]


def test_deadline_model_flag_is_separate_from_contract_rto_measurements():
    snapshot, contract = configuration()
    contract["rto_minutes"] = 1
    result = assess(snapshot=snapshot, contract=contract)
    assert result["model_status"] == "unknown"  # Existing measured-RTO evidence gate is retained.
    contract["validation"].update(evidence_status="measured", measured_restore_minutes=.1, artifact_reference="local fixture only")
    result = assess(snapshot=snapshot, contract=contract, profile=timing(tick_seconds=10.0, recovery=recovery_profile()))
    assert result["model_winning"] and not result["model_rto_verified"]
    result = assess(snapshot=snapshot, contract=contract, profile=timing(tick_seconds=1.0, recovery=recovery_profile()))
    assert result["model_rto_verified"]
    contract["incident_at"] = "2026-10-10T23:58:00Z"
    result = assess(snapshot=snapshot, contract=contract)
    assert result["model_winning"] and not result["model_rto_verified"]
    assert result["contract_rto_comparison"]["precontainment_seconds"] == 120
