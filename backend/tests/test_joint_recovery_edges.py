"""Generated edge obligations; no credentials, AWS calls or application DB writes."""
from copy import deepcopy
from dataclasses import replace

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import Model
from backend.app.engine.common_recovery import Event, Frame, RecoveryGame, RecoveryWorld, projection
from backend.app.engine.timed import World
from backend.tests.test_common_recovery import recovery_profile
from backend.tests.test_engine import (
    ATTACKER, BOUNDS, KEY, OTHER, RECOVERY, RESTORE, RP, VAULT, WORKLOAD,
    configuration, policy, principal,
)
from backend.tests.test_timed_containment import scenario, timing


SECOND_KEY = KEY + "-alternative"
SECOND_BACKUP = RP + "-alternative"


def two_backups():
    snapshot, contract = configuration()
    second_key = deepcopy(snapshot["resources"][1])
    second_key["id"] = SECOND_KEY
    second_key["properties"]["key_id"] += "-alternative"
    second_backup = deepcopy(snapshot["resources"][3])
    second_backup["id"] = SECOND_BACKUP
    second_backup["properties"]["arn"] += "-alternative"
    snapshot["resources"].extend([second_key, second_backup])
    snapshot["relationships"].extend([
        {"source": SECOND_BACKUP, "target": SECOND_KEY, "kind": "encrypted_by"},
        {"source": SECOND_BACKUP, "target": VAULT, "kind": "stored_in"},
        {"source": WORKLOAD, "target": SECOND_BACKUP, "kind": "backed_up_by"},
    ])
    contract["backup_ids"].append(SECOND_BACKUP)
    return snapshot, contract


def game_for(snapshot, contract, *, recovery=None, lag=0, **bounds):
    snapshot = deepcopy(snapshot)
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    profile = timing(observation_lag_ticks=lag, recovery=recovery or recovery_profile())
    model = Model(snapshot, contract, {**BOUNDS, **bounds, "containment_timing": profile})
    return model, RecoveryGame(model, profile)


def world_for(model, state=None, *, actors=None, pending=(), job=("", "NOT_STARTED"), validation="not_started"):
    frame = Frame(state or model.initial, job, validation)
    return RecoveryWorld(frame, model.trusted if actors is None else actors, pending, (frame,))


def token_for(game, worlds, *, tick=0, actions=8, observed=None):
    belief = frozenset(worlds)
    # Use only explicitly supplied observable fields. These fixtures do not
    # lend the defender the separate hidden state used in test assertions.
    observation = observed or (tick, projection(next(iter(belief)).frame, game.fields))
    return tick, actions, belief, observation


def joint(snapshot, contract, profile, **bounds):
    snapshot = deepcopy(snapshot)
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    return analyze_inventory(snapshot, contract, {**BOUNDS, **bounds, "containment_timing": profile})["strategy"]["timed_model"]


def test_pointwise_alternatives_do_not_supply_a_uniform_backup_choice():
    snapshot, contract = two_backups()
    model, game = game_for(snapshot, contract, recovery=recovery_profile(
        deadline_ticks=3, observation_fields=["restore_jobs", "application_validation"]))
    first = model.initial.key_update(KEY, "Deleted")
    second = model.initial.key_update(SECOND_KEY, "Deleted")
    # Each world has a complete feasible backup, but the surviving backup is
    # different and no hidden key can be repaired from physical destruction.
    assert model.plan_recovery(first)[0] == model.plan_recovery(second)[0] == "holds"
    belief = [world_for(model, first), world_for(model, second)]
    candidates, unknown = game.candidates(frozenset(belief))
    assert not unknown
    assert not any(action["action"] == "backup:StartRestoreJob" for action in candidates)
    assert game.solve(token_for(game, belief)) == "losing"


def test_a_common_backup_wins_despite_another_hidden_unrecoverable_alternative():
    snapshot, contract = two_backups()
    model, game = game_for(snapshot, contract, recovery=recovery_profile(
        deadline_ticks=2, observation_fields=["restore_jobs", "application_validation"]))
    worlds = [world_for(model), world_for(model, model.initial.key_update(KEY, "Deleted"))]
    token = token_for(game, worlds)
    assert game.solve(token) == "winning"
    assert game.choices[token]["action"] == {
        "actor": RECOVERY, "action": "backup:StartRestoreJob", "resource_id": SECOND_BACKUP}


def test_observing_keys_can_choose_the_surviving_backup_after_a_wait():
    snapshot, contract = two_backups()
    model, game = game_for(snapshot, contract, recovery=recovery_profile(deadline_ticks=3))
    worlds = [world_for(model, model.initial.key_update(KEY, "Deleted")),
              world_for(model, model.initial.key_update(SECOND_KEY, "Deleted"))]
    old_observation = (0, (("restore_jobs", ("", "NOT_STARTED")),
                           ("application_validation", ("not_started",))))
    token = token_for(game, worlds, observed=old_observation)
    assert game.solve(token) == "winning"
    assert game.choices[token]["action"] == {"action": "wait"}
    choices = [game.choices[child]["action"]["resource_id"]
               for child in game.choices[token]["children"].values()]
    assert set(choices) == {RP, SECOND_BACKUP}


@pytest.mark.parametrize("remaining,expected", [(0, "losing"), (1, "losing"), (2, "winning")])
def test_autonomous_completion_uses_no_response_action_but_validation_does(remaining, expected):
    snapshot, contract = configuration()
    model, game = game_for(snapshot, contract, recovery=recovery_profile(deadline_ticks=2))
    token = token_for(game, [world_for(model)], actions=remaining)
    assert game.solve(token) == expected
    if expected == "winning":
        after_start = next(iter(game.choices[token]["children"].values()))
        assert after_start[1] == 1
        assert all(world.frame.job == (RP, "COMPLETED") for world in after_start[2])
        assert game.choices[after_start]["action"]["action"] == "application:Validate"


@pytest.mark.parametrize("absolute_deadline,expected", [(3, "no_winning_strategy"), (4, "winning_within_model")])
def test_deadline_counts_containment_and_the_final_validation_request(absolute_deadline, expected):
    snapshot, contract = scenario(["kms:DisableKey"])
    profile = timing(2, 2, horizon_ticks=2, recovery=recovery_profile(deadline_ticks=absolute_deadline))
    result = joint(snapshot, contract, profile, attack_depth=0)
    assert result["model_status"] == expected
    if result["model_winning"]:
        nodes = result["recovery_workflow"]["policy"]["nodes"]
        assert nodes[0]["elapsed_ticks"] == 2
        assert max(node["elapsed_ticks"] for node in nodes) == 4


def test_phase_entry_does_not_lend_a_fresh_key_observation():
    snapshot, contract = configuration()
    model, game = game_for(snapshot, contract, recovery=recovery_profile(deadline_ticks=5))
    damaged = model.initial.key_update(KEY, "Disabled")
    worlds = frozenset(World(state, (), 0, (state,)) for state in (model.initial, damaged))
    observation = (1, (("deleted", ()),))
    status, entered = game.enter((1, 3, worlds, observation))
    assert entered[3] == observation
    assert status == "winning"
    assert game.choices[entered]["action"] == {"action": "wait"}
    # A key repair cannot be issued until the next actual observation splits
    # Enabled and Disabled worlds; otherwise its precondition is not common.
    assert any(game.choices[child]["action"]["action"] == "kms:EnableKey"
               for child in game.choices[entered]["children"].values())


@pytest.mark.parametrize("operation,original,incompatible", [
    ("kms:EnableKey", "Disabled", "PendingDeletion"),
    ("kms:CancelKeyDeletion", "PendingDeletion", "Enabled"),
    ("kms:EnableKey", "Disabled", "Deleted"),
])
def test_a_delayed_repair_cannot_overwrite_an_incompatible_service_state(operation, original, incompatible):
    snapshot, contract = configuration()
    model, game = game_for(snapshot, contract)
    world = world_for(model, model.initial.key_update(KEY, incompatible))
    event = Event(RECOVERY, operation, KEY, 1, 1, original)
    branches, unknown = game.effect(world, event, 1)
    assert not unknown and len(branches) == 1
    assert branches[0].frame.state.key(KEY) == incompatible


def test_a_role_acquired_by_the_attacker_cannot_be_assumed_for_recovery():
    snapshot, contract = configuration()
    snapshot["principals"][1]["identity_policies"] = [policy(["sts:AssumeRole", "backup:DescribeRestoreJob"])]
    role = principal(OTHER, ["backup:StartRestoreJob", "iam:PassRole", "backup:DescribeRestoreJob"])
    role["trust_policy"] = policy("sts:AssumeRole", Principal={"AWS": RECOVERY})
    snapshot["principals"].append(role)
    model, game = game_for(snapshot, contract, recovery=recovery_profile(deadline_ticks=4))
    ordinary = world_for(model)
    compromised = world_for(model, replace(model.initial, attacker_roles=model.initial.attacker_roles | {OTHER}))
    assert game.solve(token_for(game, [ordinary])) == "winning"
    assert game.solve(token_for(game, [ordinary, compromised])) == "losing"
    assert not any(action["resource_id"] == OTHER
                   for action in game.candidates(frozenset({ordinary, compromised}))[0])


def test_nonservice_validation_actor_must_be_reachable_before_restore():
    snapshot, contract = configuration()
    role = principal(OTHER, ["ec2:DescribeVolumes"])
    snapshot["principals"].append(role)
    contract["validation"]["required_actions"].append({
        "principal_arn": OTHER, "action": "ec2:DescribeVolumes", "resource_arn": "*"})
    model, game = game_for(snapshot, contract, recovery=recovery_profile(deadline_ticks=4))
    assert not game.dependencies_available(world_for(model))
    assert game.solve(token_for(game, [world_for(model)])) == "losing"
    assert game.dependencies_available(world_for(model, actors=model.trusted | {OTHER}))


def test_service_completion_needs_the_execution_role_but_not_the_submitter():
    snapshot, contract = configuration()
    model, game = game_for(snapshot, contract)
    event = Event(RESTORE, "backup:WaitForRestoreCompletion", RP, 1, 1)
    for denied, expected in [({RECOVERY}, "COMPLETED"), ({RESTORE}, "FAILED")]:
        state = replace(model.initial, denied_roles=frozenset(denied))
        world = world_for(model, state, actors=frozenset(), job=(RP, "RUNNING"))
        branches, unknown = game.effect(world, event, 1)
        assert not unknown
        assert [branch.frame.job for branch in branches] == [(RP, expected)]


def test_physical_failure_defeats_an_unknown_observation_branch():
    snapshot, contract = configuration()
    # No actor can poll. A completed branch therefore has unknown observable
    # status, but a possible FAILED branch already refutes a universal win.
    model = Model(snapshot, contract, BOUNDS)
    profile = timing(recovery=recovery_profile(restore_outcomes=["COMPLETED", "FAILED"]))
    game = RecoveryGame(model, profile)
    token = token_for(game, [world_for(model)])
    children, uncertain, bad = game.transition(token, {
        "actor": RECOVERY, "action": "backup:StartRestoreJob", "resource_id": RP})
    assert bad and not children
    assert game.solve(token) == "losing"


def test_known_failure_defeats_credential_expiry_on_the_same_completion_tick():
    snapshot, contract = configuration()
    model, game = game_for(snapshot, contract, recovery=recovery_profile(
        sessions_valid_through_tick=1, restore_outcomes=["COMPLETED", "ABORTED"]))
    children, unknown, bad = game.transition(token_for(game, [world_for(model)], tick=1), {
        "actor": RECOVERY, "action": "backup:StartRestoreJob", "resource_id": RP})
    assert bad and not children


@pytest.mark.parametrize("initial_state", ["Disabled", "PendingDeletion"])
@pytest.mark.parametrize("backup_count", [1, 2])
@pytest.mark.parametrize("can_contain", [False, True])
@pytest.mark.parametrize("attacker_action", ["kms:DisableKey", "kms:ScheduleKeyDeletion"])
def test_repair_must_not_reopen_attacker_authority_after_phase_entry(initial_state, backup_count, can_contain, attacker_action):
    snapshot, contract = two_backups() if backup_count == 2 else configuration()
    snapshot["principals"][0]["identity_policies"] = [policy(attacker_action)]
    for resource in snapshot["resources"]:
        if resource["type"] == "kms_key":
            resource["properties"]["state"] = initial_state
    if can_contain:
        snapshot["principals"][1]["identity_policies"].append(policy("iam:PutRolePolicy"))
    result = joint(snapshot, contract, timing(recovery=recovery_profile(deadline_ticks=8)))
    if not can_contain:
        assert result["model_status"] == "no_winning_strategy"
        assert not result["model_recovery_strategy_verified"]
        assert not result["model_overall_restore_deadline_verified"]
    else:
        assert result["model_status"] == "winning_within_model"
        # A current physical precondition can suppress an attacker request;
        # it cannot establish durable containment after recovery repairs it.
        root = result["policy"]["nodes"][0]
        assert not root.get("containment_complete")
        assert root["defender_action"]["action"] == "iam:PutRolePolicy"
        assert root["defender_action"]["resource_id"] == ATTACKER
        recovery_nodes = result["recovery_workflow"]["policy"]["nodes"]
        assert recovery_nodes
        assert all(ATTACKER in world["state"]["effective_denied_roles"]
                   for node in recovery_nodes for world in node["possible_worlds"])


@pytest.mark.parametrize("initial_state", ["Disabled", "PendingDeletion"])
def test_harmless_attacker_authority_can_remain_undenied_during_repair(initial_state):
    snapshot, contract = configuration(attacks=["ec2:DescribeVolumes"], state=initial_state)
    result = joint(snapshot, contract, timing(recovery=recovery_profile(deadline_ticks=6)))
    assert result["model_status"] == "winning_within_model"
    assert result["policy"]["nodes"][0]["containment_complete"]
    assert not result["policy"]["nodes"][0]["possible_worlds"][0]["state"]["effective_denied_roles"]

