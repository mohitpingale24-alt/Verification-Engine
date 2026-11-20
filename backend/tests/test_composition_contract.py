"""Composition-boundary checks and explicit counterfactual guard removals."""
from dataclasses import replace

import pytest

from backend.app.engine.common_recovery import Frame, RecoveryGame
from backend.app.engine.containment import recovery_containment_status
from backend.app.engine.timed import World
from backend.tests.test_common_recovery import recovery_profile
from backend.tests.test_engine import ATTACKER, KEY, RECOVERY, RP, configuration
from backend.tests.test_joint_recovery_edges import joint, token_for, world_for
from backend.tests.test_recovery_closure_edges import closure_game, unused_dangerous_key
from backend.tests.test_timed_containment import scenario, timing
from scripts.validate_composition import attractor, compare


@pytest.mark.parametrize("mode", ["conservative", "strategy_specific"])
@pytest.mark.parametrize("lag", [0, 1])
def test_actual_handoff_preserves_worlds_history_observation_and_shared_limits(monkeypatch, mode, lag):
    original = RecoveryGame.enter
    observed = []

    def inspect_entry(game, token):
        tick, actions, belief, observation = token
        assert belief and all(not world.pending for world in belief)
        before_deadline, before_work = game.model.deadline, game.model.visited
        outcome, entered = original(game, token)
        assert entered[:2] == (tick, actions)
        assert entered[3] == observation
        expected = {(Frame(world.state), game.model.trusted, (), tuple(Frame(s) for s in world.history))
                    for world in belief}
        actual = {(world.frame, world.actors, world.pending, world.history) for world in entered[2]}
        assert actual == expected
        assert game.model.deadline == before_deadline
        assert game.model.visited >= before_work
        observed.append((tick, actions))
        return outcome, entered

    monkeypatch.setattr(RecoveryGame, "enter", inspect_entry)
    snapshot, contract = scenario(["kms:DisableKey"])
    profile = timing(1, 1, horizon_ticks=2, observation_lag_ticks=lag,
                     recovery_containment=mode, recovery=recovery_profile(deadline_ticks=8))
    result = joint(snapshot, contract, profile, attack_depth=0)
    assert result["model_winning"]
    assert observed and all(tick >= 1 for tick, _ in observed)


def test_selected_recovery_witness_checks_every_actual_effect_prefix(monkeypatch):
    snapshot, contract = unused_dangerous_key()
    next(r for r in snapshot["resources"] if r["id"] == KEY)["properties"]["state"] = "Disabled"
    profile = recovery_profile(deadline_ticks=8)
    profile["operation_delays"]["kms:EnableKey"] = {"min_ticks": 0, "max_ticks": 2}
    model, game = closure_game(snapshot, contract, lag=1, recovery=profile)
    root = token_for(game, [world_for(model)])
    assert game.solve(root) == "winning"
    original = game._effect
    checked = []

    def inspect_effect(world, event, tick):
        assert recovery_containment_status(model, world.frame.state)[0] == "winning"
        successors, unknown = original(world, event, tick)
        assert not unknown
        assert all(recovery_containment_status(model, child.frame.state)[0] == "winning"
                   for child in successors)
        checked.append(event.operation)
        return successors, unknown

    # Inspect only the selected policy after search, including immediate
    # cascades. Losing alternatives explored during synthesis are irrelevant.
    monkeypatch.setattr(game, "_effect", inspect_effect)
    queue, seen = [root], set()
    while queue:
        token = queue.pop()
        if token in seen:
            continue
        seen.add(token)
        assert game.memo[token] == "winning"
        if token not in game.choices:
            assert game.diagnostics[token]["terminal"]
            assert token[0] <= profile["deadline_ticks"]
            continue
        selected = game.choices[token]
        action = selected["action"]
        children, unknown, bad = game.transition(token, None if action["action"] == "wait" else action)
        assert not unknown and not bad and children == selected["children"]
        assert all(child[0] == token[0] + 1 for child in children.values())
        queue.extend(children.values())
    assert {"kms:EnableKey", "backup:WaitForRestoreCompletion", "application:Validate"} <= set(checked)


@pytest.mark.parametrize("delay", [0, 1])
def test_removing_effect_guard_admits_an_unsafe_prefix(monkeypatch, delay):
    snapshot, contract = configuration(attacks=["kms:DisableKey"], state="Disabled")
    profile = recovery_profile()
    profile["operation_delays"]["kms:EnableKey"] = {"min_ticks": delay, "max_ticks": delay}
    model, game = closure_game(snapshot, contract, recovery=profile)
    token = token_for(game, [world_for(model)])
    action = {"actor": RECOVERY, "action": "kms:EnableKey", "resource_id": KEY}
    children, unknown, bad = game.transition(token, action)
    assert bad and not children
    # Counterfactual only: bypass before/after effect safety while keeping
    # normal delivery, grouping and the entry-state check.
    monkeypatch.setattr(game, "effect", game._effect)
    children, unknown, bad = game.transition(token, action)
    assert children and not unknown and not bad
    assert any(recovery_containment_status(model, world.frame.state)[0] == "losing"
               for child in children.values() for world in child[2])


def test_resetting_action_budget_at_handoff_creates_a_false_win():
    snapshot, contract = configuration()
    model, game = closure_game(snapshot, contract, recovery=recovery_profile(deadline_ticks=2))
    world = World(model.initial, (), 0, (model.initial,))
    observation = (0, (("keys", model.initial.keys),))
    exhausted = (0, 0, frozenset({world}), observation)
    assert game.enter(exhausted)[0] == "losing"
    counterfactual = (0, 2, exhausted[2], observation)
    assert game.enter(counterfactual)[0] == "winning"


def test_pointwise_winning_worlds_do_not_supply_an_observation_compatible_action():
    # Two hidden worlds each have a winning action, but the actions conflict.
    per_world = [[[2], [3]], [[3], [2]], [], []]
    assert attractor(per_world, {0, 1, 2, 3}, {2}) == {0, 1, 2}
    # A belief action must union BOTH worlds' successors for that same action.
    belief_game = [[[1, 2], [2, 1]], [], []]
    assert attractor(belief_game, {0, 1, 2}, {1}) == {1}
    case = {"containment": [[]], "recovery": belief_game, "safe_c": [0],
            "safe_r": [0, 1, 2], "terminal": [1], "handoff": [[0]]}
    assert compare(case)["joint"] == []


def test_actual_validated_goal_cannot_override_retained_attacker_authority(monkeypatch):
    from backend.tests.test_engine import OTHER, principal
    snapshot, contract = configuration()
    snapshot["principals"].append(principal(OTHER, ["kms:DisableKey"]))
    model, game = closure_game(snapshot, contract)
    state = replace(model.initial, attacker_roles=frozenset({ATTACKER, OTHER}),
                    denied_roles=frozenset({ATTACKER}))
    world = world_for(model, state, job=(RP, "COMPLETED"), validation="passed")
    token = token_for(game, [world], tick=2)
    assert game.solve(token) == "losing"
    # A terminal-first or unchecked-safety implementation would falsely win.
    game.memo.clear()
    monkeypatch.setattr(game, "containment", lambda state: "winning")
    assert game.solve(token) == "winning"
