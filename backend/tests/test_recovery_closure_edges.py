"""Generated recovery-prefix obligations; no cloud or normal application data."""
from copy import deepcopy
from dataclasses import replace

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import Model
from backend.app.engine.common_recovery import Event, RecoveryGame, projection
from backend.tests.test_common_recovery import recovery_profile
from backend.tests.test_engine import (
    ATTACKER, BOUNDS, KEY, OTHER, RECOVERY, RESTORE, RP,
    configuration, policy, principal,
)
from backend.tests.test_joint_recovery_edges import (
    SECOND_BACKUP, SECOND_KEY, token_for, two_backups, world_for,
)
from backend.tests.test_timed_containment import timing


def closure_game(snapshot, contract, *, lag=0, recovery=None):
    snapshot = deepcopy(snapshot)
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    profile = timing(observation_lag_ticks=lag, recovery_containment="strategy_specific",
                     recovery=recovery or recovery_profile())
    model = Model(snapshot, contract, {**BOUNDS, "containment_timing": profile})
    return model, RecoveryGame(model, profile)


def closure_result(snapshot, contract, *, mode="strategy_specific", profile=None, **bounds):
    snapshot = deepcopy(snapshot)
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    selected = profile or timing(recovery=recovery_profile())
    if mode is not None:
        selected = {**selected, "recovery_containment": mode}
    return analyze_inventory(snapshot, contract, {**BOUNDS, **bounds, "containment_timing": selected})["strategy"]["timed_model"]


def unused_dangerous_key(state="Disabled"):
    snapshot, contract = two_backups()
    attack = "kms:ScheduleKeyDeletion" if state == "PendingDeletion" else "kms:DisableKey"
    snapshot["principals"][0]["identity_policies"] = [policy(attack, SECOND_KEY)]
    next(resource for resource in snapshot["resources"] if resource["id"] == SECOND_KEY)["properties"]["state"] = state
    return snapshot, contract


@pytest.mark.parametrize("mode", [None, "conservative"])
def test_conservative_default_retains_all_repairable_key_requirement(mode):
    snapshot, contract = unused_dangerous_key()
    result = closure_result(snapshot, contract, mode=mode)
    assert result["model_status"] == "no_winning_strategy"
    assert not result["model_recovery_strategy_verified"]


@pytest.mark.parametrize("unused_state", ["Disabled", "PendingDeletion"])
def test_safe_recovery_can_leave_a_dangerous_unused_key_untouched(unused_state):
    snapshot, contract = unused_dangerous_key(unused_state)
    result = closure_result(snapshot, contract)
    assert result["model_status"] == "winning_within_model"
    nodes = result["recovery_workflow"]["policy"]["nodes"]
    assert nodes[0]["defender_action"]["resource_id"] == RP
    assert all(node.get("defender_action", {}).get("resource_id") != SECOND_KEY for node in nodes)
    assert all({key["resource_id"]: key["state"] for key in world["state"]["key_states"]}[SECOND_KEY] == unused_state
               for node in nodes for world in node["possible_worlds"])
    assert not result["actual_aws_mode_b_verified"]


@pytest.mark.parametrize("initial,attack", [
    ("Disabled", "kms:DisableKey"),
    ("PendingDeletion", "kms:DisableKey"),
    ("PendingDeletion", "kms:ScheduleKeyDeletion"),
])
def test_needed_repair_cannot_reactivate_a_supported_attacker_action(initial, attack):
    snapshot, contract = configuration(attacks=[attack], state=initial)
    model, game = closure_game(snapshot, contract)
    expected_after = "Disabled" if attack == "kms:ScheduleKeyDeletion" else "Enabled"
    assert not model.attacks(model.initial)
    assert any(action["action"] == attack for action, _ in model.attacks(model.initial.key_update(KEY, expected_after)))
    assert game.solve(token_for(game, [world_for(model)])) == "losing"


@pytest.mark.parametrize("interval", [(0, 1), (1, 2)])
def test_every_delayed_repair_arrival_must_preserve_containment(interval):
    snapshot, contract = configuration(attacks=["kms:DisableKey"], state="Disabled")
    recovery = recovery_profile(deadline_ticks=6)
    recovery["operation_delays"]["kms:EnableKey"] = {"min_ticks": interval[0], "max_ticks": interval[1]}
    model, game = closure_game(snapshot, contract, recovery=recovery)
    assert game.solve(token_for(game, [world_for(model)])) == "losing"


def test_safe_delayed_repair_ignores_an_unused_key_that_remains_disabled():
    snapshot, contract = unused_dangerous_key()
    next(resource for resource in snapshot["resources"] if resource["id"] == KEY)["properties"]["state"] = "Disabled"
    recovery = recovery_profile(deadline_ticks=6)
    recovery["operation_delays"]["kms:EnableKey"] = {"min_ticks": 0, "max_ticks": 2}
    model, game = closure_game(snapshot, contract, recovery=recovery)
    token = token_for(game, [world_for(model)])
    assert game.solve(token) == "winning"
    assert game.choices[token]["action"]["resource_id"] == KEY
    exported = game.export([token])
    assert all({key["resource_id"]: key["state"] for key in world["state"]["key_states"]}[SECOND_KEY] == "Disabled"
               for node in exported["policy"]["nodes"] for world in node["possible_worlds"])


def test_observed_completed_validation_cannot_hide_reactivated_attacker_authority():
    snapshot, contract = configuration(attacks=["kms:DisableKey"])
    model, game = closure_game(snapshot, contract)
    completed = world_for(model, job=(RP, "COMPLETED"), validation="passed")
    assert game.solve(token_for(game, [completed])) == "losing"


def test_stale_safe_key_observation_does_not_override_the_actual_unsafe_prefix():
    snapshot, contract = unused_dangerous_key()
    model, game = closure_game(snapshot, contract, lag=1)
    safe = world_for(model)
    unsafe = world_for(model, model.initial.key_update(SECOND_KEY, "Enabled"))
    observed = (0, projection(safe.frame, game.fields))
    assert game.solve(token_for(game, [unsafe], tick=1, observed=observed)) == "losing"


def test_one_unsafe_hidden_world_defeats_a_common_recovery_strategy():
    snapshot, contract = unused_dangerous_key()
    model, game = closure_game(snapshot, contract)
    safe = world_for(model)
    unsafe = world_for(model, model.initial.key_update(SECOND_KEY, "Enabled"))
    observed = (0, (("restore_jobs", ("", "NOT_STARTED")),))
    assert game.solve(token_for(game, [safe, unsafe], observed=observed)) == "losing"


@pytest.mark.parametrize("coverage,value", [
    ("identity_policies_complete", False), ("boundary_complete", False), ("scp", "unknown"),
])
def test_incomplete_held_role_authority_does_not_become_safe_absence(coverage, value):
    snapshot, contract = configuration()
    snapshot["principals"][0]["coverage"][coverage] = value
    model, game = closure_game(snapshot, contract)
    assert game.solve(token_for(game, [world_for(model)])) == "unknown"


def test_unknown_key_state_cannot_suppress_a_potential_supported_attack():
    snapshot, contract = unused_dangerous_key("Unknown")
    model, game = closure_game(snapshot, contract)
    assert model.plan_recovery(model.initial, complete=False)[0] == "holds"
    assert game.solve(token_for(game, [world_for(model)])) == "unknown"


@pytest.mark.parametrize("compromised_trusted", [RECOVERY, RESTORE])
def test_trusted_role_overlap_remains_unknown_during_recovery(compromised_trusted):
    snapshot, contract = configuration()
    model, game = closure_game(snapshot, contract)
    state = replace(model.initial, attacker_roles=model.initial.attacker_roles | {compromised_trusted})
    assert game.solve(token_for(game, [world_for(model, state)])) == "unknown"


def test_denying_the_original_role_does_not_revoke_a_held_derived_session():
    snapshot, contract = configuration()
    snapshot["principals"].append(principal(OTHER, ["kms:DisableKey"]))
    model, game = closure_game(snapshot, contract)
    state = replace(model.initial, attacker_roles=frozenset({ATTACKER, OTHER}), denied_roles=frozenset({ATTACKER}))
    assert game.solve(token_for(game, [world_for(model, state)])) == "losing"


def test_a_harmless_held_role_can_remain_after_the_dangerous_role_is_denied():
    snapshot, contract = configuration(attacks=["kms:DisableKey"])
    snapshot["principals"].append(principal(OTHER, ["ec2:DescribeVolumes"]))
    model, game = closure_game(snapshot, contract)
    state = replace(model.initial, attacker_roles=frozenset({ATTACKER, OTHER}), denied_roles=frozenset({ATTACKER}))
    assert game.solve(token_for(game, [world_for(model, state)])) == "winning"


@pytest.mark.parametrize("initial", ["Disabled", "PendingDeletion"])
def test_failed_early_handoff_backtracks_to_deny_then_safe_recovery(initial):
    snapshot, contract = configuration(attacks=["kms:DisableKey"], state=initial)
    snapshot["principals"][1]["identity_policies"].append(policy("iam:PutRolePolicy"))
    result = closure_result(snapshot, contract)
    assert result["model_status"] == "winning_within_model"
    root = result["policy"]["nodes"][0]
    assert root["defender_action"]["action"] == "iam:PutRolePolicy"
    assert root["defender_action"]["resource_id"] == ATTACKER
    assert all(ATTACKER in world["state"]["effective_denied_roles"]
               for node in result["recovery_workflow"]["policy"]["nodes"]
               for world in node["possible_worlds"])


def test_running_job_checks_its_selected_backup_without_repairing_other_keys():
    snapshot, contract = unused_dangerous_key()
    model, game = closure_game(snapshot, contract, recovery=recovery_profile(deadline_ticks=3))
    event = Event(RESTORE, "backup:WaitForRestoreCompletion", RP, 1, 1)
    running = world_for(model, pending=(event,), job=(RP, "RUNNING"))
    token = token_for(game, [running])
    assert game.solve(token) == "winning"
    exported = game.export([token])
    assert all(world["restore_job"]["backup_id"] == RP
               for node in exported["policy"]["nodes"] for world in node["possible_worlds"])
    assert all(node.get("defender_action", {}).get("resource_id") != SECOND_BACKUP
               for node in exported["policy"]["nodes"])


def test_exhausted_attacker_search_budget_does_not_make_repair_safe():
    snapshot, contract = configuration(attacks=["kms:DisableKey"], state="Disabled")
    result = closure_result(snapshot, contract, attack_depth=0)
    assert result["model_status"] == "no_winning_strategy"
    assert not result["model_recovery_strategy_verified"]
