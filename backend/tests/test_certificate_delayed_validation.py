"""Completion-only validation observations retain all pending-event obligations."""
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.certificates import (
    CERTIFICATE_VERIFIER_VERSION, _CertificateReference, canonical_sha256,
    verify_strategy_certificate)
from backend.validation.joint_recovery import (
    _JointReference, _joint_fixture, ASSUME, CANCEL, DENY, ENABLE, START, VALIDATE,
    Event, EVENT_OPERATIONS)
from backend.validation.recovery_closure import _RecoveryClosureReference


INTERVALS = ((0, 1), (1, 1), (0, 2), (1, 3))
MATRIX = list(product(INTERVALS, (0, 1, 2), (False, True), (False, True),
                      ("conservative", "strategy_specific")))


def source_inputs(*, interval=(1, 3), lag=0, helper=True, deny=False,
                  objective="strategy_specific", outcomes=None):
    snapshot, contract, bounds = _joint_fixture(2, helper)
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    timing = bounds["containment_timing"]
    timing.update(recovery_containment=objective, observation_lag_ticks=lag)
    timing["recovery"].update(deadline_ticks=16, sessions_valid_through_tick=20)
    timing["recovery"]["operation_delays"]["application:Validate"] = {
        "min_ticks": interval[0], "max_ticks": interval[1]}
    if outcomes:
        timing["recovery"]["validation_outcomes"] = outcomes
    if deny:
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [{
            "Effect": "Allow", "Action": "iam:PutRolePolicy",
            "Resource": contract["destination"]["restore_role_arn"]}]}]
    return snapshot, contract, bounds


def capture(source):
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] == "winning_within_model", timed
    envelope = timed["strategy_certificate"]
    assert envelope["status"] == "available" and envelope["capture_complete"]
    return json.loads(json.dumps(envelope["certificate"]))


def forbid_synthesis(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Selected certificate replay must never solve or synthesize")

    monkeypatch.setattr(_JointReference, "solve", forbidden)
    monkeypatch.setattr(_RecoveryClosureReference, "solve", forbidden)
    monkeypatch.setattr(_CertificateReference, "solve", forbidden)


def assert_verified(result):
    assert result["status"] == "verified", result
    assert all(result[flag] is True for flag in ("verified", "supported", "complete",
        "model_policy_verified", "model_recovery_strategy_verified",
        "model_overall_restore_deadline_verified"))
    assert all(result[flag] is False for flag in ("live_cloud_verified",
        "provider_conformance_verified", "certificate_authenticity_verified"))
    assert result["validation_observation_semantics"] == "completion_only"
    assert result["verifier_version"] == "1.4.0"


@pytest.mark.parametrize("interval,lag,helper,deny,objective", MATRIX)
def test_actual_delayed_validation_policies_replay_all_declared_observations(
        monkeypatch, interval, lag, helper, deny, objective):
    source = source_inputs(interval=interval, lag=lag, helper=helper, deny=deny,
                           objective=objective)
    original = deepcopy(source)
    certificate = capture(source)
    original_certificate = deepcopy(certificate)
    forbid_synthesis(monkeypatch)
    result = verify_strategy_certificate(certificate, *source)
    assert_verified(result)
    assert result["visited_nodes"] == len(certificate["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])
    assert source == original and certificate == original_certificate
    assert VERSION == "1.5.0" and CERTIFICATE_VERIFIER_VERSION == "1.4.0"


def fixed_delayed_controller(source):
    """Prescribed deny, helper, repair, start, validate controller; no search."""
    model = _CertificateReference(*source)
    identities, queue, nodes = {}, [], []

    def name(token):
        if token not in identities:
            identities[token] = "fixed-controller-" + str(len(identities))
            queue.append(token)
        return identities[token]

    def observation(token):
        return json.loads(json.dumps({"observed_tick": token[4][0], "fields": dict(token[4][1])}))

    root = name(model.root)
    while queue:
        token = queue.pop(0)
        elapsed, responses, phase, belief, observed = token
        node = {"id": identities[token], "phase": ("containment", "recovery")[phase],
                "elapsed_ticks": elapsed, "response_actions_remaining": responses,
                "observation": observation(token), "action": None, "branches": []}
        if phase == 1 and model.terminal_recovery(token):
            node["action"] = {"action": "validated_terminal"}
            nodes.append(node)
            continue
        if phase == 0 and model.contained(belief):
            node["action"] = {"action": "enter_recovery"}
            children = {(elapsed, responses, 1,
                         frozenset(replace(world, attacks_left=0) for world in belief), observed)}
        else:
            proposed = model.actions(phase, belief) if responses else [None]
            priorities = (DENY,) if phase == 0 else (ASSUME, CANCEL, ENABLE, START, VALIDATE)
            action = next((action for kind in priorities for action in proposed
                           if action is not None and action[1] == kind), None)
            if action is None:
                node["action"] = {"action": "wait"}
            else:
                actor, kind, target = action
                resource = (model.roles[target] if kind in (DENY, ASSUME)
                            else model.keys[target] if kind in (CANCEL, ENABLE)
                            else model.backups[target] if kind == START else model.workload)
                node["action"] = {"actor": model.roles[actor], "action": EVENT_OPERATIONS[kind],
                                  "resource_id": resource}
            bad, children = model.transition(token, action)
            assert bad is False and children
            assert elapsed < 16, "The prescribed controller must finish within the fixture deadline"
        node["branches"] = [{"observation": observation(child), "target": name(child)}
                            for child in sorted(children, key=repr)]
        nodes.append(node)
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy",
            "engine_version": "untrusted-fixed-controller", "root_node_id": root, "nodes": nodes,
            "inputs_sha256": {key: canonical_sha256(value) for key, value in zip(
                ("snapshot", "contract", "bounds"), source)}}


@pytest.mark.parametrize("interval,lag", list(product(INTERVALS, (0, 1, 2))))
def test_prescribed_controller_replays_without_any_solve(monkeypatch, interval, lag):
    source = source_inputs(interval=interval, lag=lag, deny=True)
    forbid_synthesis(monkeypatch)
    certificate = fixed_delayed_controller(source)
    result = verify_strategy_certificate(certificate, *source)
    assert_verified(result)
    assert result["visited_nodes"] == len(certificate["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])


@pytest.mark.parametrize("interval", INTERVALS)
def test_enqueue_changes_only_private_validation_premark_and_keeps_events(interval):
    source = source_inputs(interval=interval)
    old = _RecoveryClosureReference(*source)
    new = _CertificateReference(*source)
    old_root_world = next(iter(old.root[3]))
    new_root_world = next(iter(new.root[3]))
    old_world = replace(old_root_world, frame=replace(old_root_world.frame, backup=0, job=2, validation=1))
    new_world = replace(new_root_world, frame=replace(new_root_world.frame, backup=0, job=2, validation=1))
    event = Event(VALIDATE, 0, interval[0], interval[1])
    old_children, old_unknown = old.enqueue(old_world, event, 0, 1)
    children, uncertain = new.enqueue(new_world, event, 0, 1)
    assert old_unknown is uncertain is False
    expected = {replace(world, frame=replace(world.frame, validation=0))
                if world.frame.validation == 1 else world for world in old_children}
    assert children == expected
    assert any(world.pending for world in children)
    for world in children:
        if world.pending:
            assert world.frame.validation == 0
            assert dict(new.projection(world.frame, ("application_validation",)))["application_validation"] == ("not_started",)
            assert new.actions(1, frozenset({world})) == [None]
        delivered, lost, unknown = new.deliver(world, interval[1], 1)
        assert not lost and not unknown
        assert all(child.frame.validation == 2 and not child.pending for child in delivered)
    # The historic numeric reference remains unchanged and still reports its
    # internal in-flight running marker for its own independent experiments.
    assert dict(old.projection(old_world.frame, ("application_validation",)))["application_validation"] == ("running",)


def test_hook_does_not_change_other_event_kinds_or_containment_phase():
    source = source_inputs()
    old, new = _RecoveryClosureReference(*source), _CertificateReference(*source)
    old_world, new_world = next(iter(old.root[3])), next(iter(new.root[3]))
    for event, phase in ((Event(DENY, 0, 1, 3), 0), (Event(ASSUME, 3, 1, 3), 1),
                         (Event(VALIDATE, 0, 1, 3), 0)):
        assert new.enqueue(new_world, event, 0, phase) == old.enqueue(old_world, event, 0, phase)


@pytest.fixture(scope="module")
def delayed_bundle():
    source = source_inputs()
    return capture(source), source


def test_running_observation_cannot_be_normalized_in_uploaded_certificate(delayed_bundle):
    certificate, source = deepcopy(delayed_bundle)
    pending = next(node for node in certificate["nodes"] if node["action"] == {"action": "wait"}
                   and node["observation"]["fields"].get("application_validation") == ["not_started"])
    pending["observation"]["fields"]["application_validation"] = ["running"]
    for node in certificate["nodes"]:
        for branch in node["branches"]:
            if branch["target"] == pending["id"]:
                branch["observation"]["fields"]["application_validation"] = ["running"]
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "invalid" and not result["verified"]


def test_all_opposing_validation_delay_branches_are_required(delayed_bundle):
    certificate, source = deepcopy(delayed_bundle)
    node = next(node for node in certificate["nodes"] if node["action"]["action"] == "application:Validate")
    assert len(node["branches"]) == 2
    labels = {tuple(branch["observation"]["fields"]["application_validation"]) for branch in node["branches"]}
    assert labels == {("not_started",), ("passed",)}
    node["branches"] = [branch for branch in node["branches"]
                        if branch["observation"]["fields"]["application_validation"] == ["passed"]]
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "invalid" and "opposing" in result["reason"]


@pytest.mark.parametrize("mutation", ["early_terminal", "resubmit", "skip_wait", "early_tick",
                                      "late_deadline", "response_budget", "session_expiry"])
def test_delayed_policy_cannot_bypass_pending_completion_or_bounds(delayed_bundle, mutation):
    certificate, source = deepcopy(delayed_bundle)
    pending = next(node for node in certificate["nodes"] if node["action"] == {"action": "wait"}
                   and node["observation"]["fields"].get("application_validation") == ["not_started"])
    validation = next(node for node in certificate["nodes"] if node["action"]["action"] == "application:Validate")
    terminal = next(node for node in certificate["nodes"] if node["action"] == {"action": "validated_terminal"})
    if mutation == "early_terminal":
        pending.update(action={"action": "validated_terminal"}, branches=[])
    elif mutation == "resubmit":
        pending["action"] = deepcopy(validation["action"])
    elif mutation == "skip_wait":
        terminal["observation"]["fields"]["application_validation"] = ["not_started"]
    elif mutation == "early_tick":
        terminal["elapsed_ticks"] = validation["elapsed_ticks"]
    else:
        bounds = source[2]
        if mutation == "late_deadline":
            bounds["containment_timing"]["recovery"]["deadline_ticks"] = validation["elapsed_ticks"]
        elif mutation == "response_budget":
            bounds["recovery_depth"] = 1
        else:
            bounds["containment_timing"]["recovery"]["sessions_valid_through_tick"] = validation["elapsed_ticks"]
        certificate["inputs_sha256"]["bounds"] = canonical_sha256(bounds)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] in ("invalid", "unsupported") and not result["verified"], result


@pytest.mark.parametrize("outcomes", [["failed"], ["passed", "failed"]])
def test_adversarial_delayed_validation_failure_is_not_a_model_win(outcomes):
    source = source_inputs(outcomes=outcomes)
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] != "winning_within_model"
    assert timed["strategy_certificate"]["status"] == "unavailable"


@pytest.mark.parametrize("problem", ["deadline", "credentials", "budget"])
def test_impossible_declared_window_does_not_produce_a_winning_certificate(problem):
    source = source_inputs()
    bounds = source[2]
    if problem == "deadline":
        bounds["containment_timing"]["recovery"]["deadline_ticks"] = 3
    elif problem == "credentials":
        bounds["containment_timing"]["recovery"]["sessions_valid_through_tick"] = 3
    else:
        bounds["recovery_depth"] = 2
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] != "winning_within_model"
    assert timed["strategy_certificate"]["status"] == "unavailable"


def test_shared_key_with_unreferenced_physical_key_is_refused(delayed_bundle):
    certificate, source = deepcopy(delayed_bundle)
    snapshot, _, _ = source
    encrypted = [relationship for relationship in snapshot["relationships"] if relationship["kind"] == "encrypted_by"]
    encrypted[1]["target"] = encrypted[0]["target"]
    certificate["inputs_sha256"]["snapshot"] = canonical_sha256(snapshot)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and not result["verified"]


@pytest.mark.parametrize("limit,value", [("max_states", 1), ("max_nodes", 1), ("max_edges", 1),
                                       ("max_certificate_bytes", 1)])
def test_delayed_replay_caps_still_return_unknown(delayed_bundle, limit, value):
    certificate, source = deepcopy(delayed_bundle)
    result = verify_strategy_certificate(certificate, *source, **{limit: value})
    assert result["status"] == "unknown" and not result["verified"]
