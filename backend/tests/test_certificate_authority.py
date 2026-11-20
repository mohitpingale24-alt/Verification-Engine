"""Replay selected policies with persistent independently acquired sessions."""
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.authority_recovery import (
    _AuthorityReference, _authority_fixture, generated_authority_recovery_cases)
from backend.validation.certificates import (
    _AuthorityCertificateReference, _CertificateReference, _SharedKeyCertificateReference,
    _construct_reference, canonical_sha256, verify_strategy_certificate)
from backend.validation.joint_recovery import (
    _JointReference, _joint_fixture, ASSUME, CANCEL, DENY, ENABLE, START, VALIDATE,
    Event, EVENT_OPERATIONS)
from backend.validation.recovery_closure import _RecoveryClosureReference
from backend.validation.reference import UnsupportedFragment
from backend.validation.shared_key_recovery import _SharedKeyReference, _shared_key_fixture


CASES = list(generated_authority_recovery_cases())
STRESSES = ("held-derived-depth0-deny1", "acquire-deny01-visible0-derived-deny1",
            "acquire-deny11-visible1-derived-deny1", "chain-visible0-depth3-final-deny1",
            "held3-deny1-deadline6")


def inputs(identity="acquire-deny01-visible1-derived-deny1", *, objective="strategy_specific",
           lag=None, delay=None):
    case = next(case for case in CASES if case["id"] == identity)
    source = tuple(deepcopy(case[name]) for name in ("snapshot", "contract", "bounds"))
    bounds = source[2]
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10)
    timing = bounds["containment_timing"]
    timing["recovery_containment"] = objective
    if lag is not None:
        timing["observation_lag_ticks"] = lag
    if delay:
        timing["recovery"].update(deadline_ticks=16, sessions_valid_through_tick=32)
        timing["recovery"]["operation_delays"]["application:Validate"] = {
            "min_ticks": delay[0], "max_ticks": delay[1]}
    return source


def capture(source):
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] == "winning_within_model", timed
    envelope = timed["strategy_certificate"]
    assert envelope["status"] == "available" and envelope["capture_complete"]
    return json.loads(json.dumps(envelope["certificate"]))


def forbid_synthesis(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Certificate replay must not call solve")
    for reference in (_AuthorityCertificateReference, _CertificateReference,
                      _RecoveryClosureReference, _AuthorityReference, _JointReference):
        monkeypatch.setattr(reference, "solve", forbidden)


def assert_verified(result):
    assert result["status"] == "verified", result
    assert all(result[flag] is True for flag in ("verified", "complete", "supported",
        "model_policy_verified", "model_recovery_strategy_verified",
        "model_overall_restore_deadline_verified"))
    assert result["reference_fragment"] == "acquired_attacker_roles"
    assert 3 <= result["tracked_role_count"] <= 5
    assert 1 <= result["initial_attacker_role_count"] <= result["possible_attacker_role_count"] <= 3
    assert result["verifier_version"] == "1.4.0" and VERSION == "1.5.0"
    assert result["validation_observation_semantics"] == "completion_only"
    assert all(result[flag] is False for flag in ("live_cloud_verified",
        "provider_conformance_verified", "certificate_authenticity_verified"))


@pytest.mark.parametrize("case,objective", [(case, objective) for case in CASES
                         for objective in ("conservative", "strategy_specific")],
                         ids=[case["id"] + "/" + objective for case in CASES
                              for objective in ("conservative", "strategy_specific")])
def test_complete_generated_authority_grid_replays_actual_selected_policy(case, objective, monkeypatch):
    source = inputs(case["id"], objective=objective)
    original = deepcopy(source)
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    if objective == "conservative":
        assert timed["model_status"] == case["hand_checked_model_status"]
    envelope = timed["strategy_certificate"]
    if timed["model_status"] != "winning_within_model":
        assert envelope["status"] == "unavailable"
    else:
        certificate = json.loads(json.dumps(envelope["certificate"]))
        forbid_synthesis(monkeypatch)
        result = verify_strategy_certificate(certificate, *source)
        assert_verified(result)
        assert result["visited_nodes"] == len(certificate["nodes"])
        assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])
    assert source == original


@pytest.mark.parametrize("identity,lag,delay,objective", list(product(
    STRESSES, (0, 1, 2), ((0, 2), (1, 3)), ("conservative", "strategy_specific"))))
def test_authority_with_stale_observations_and_delayed_validation(identity, lag, delay, objective, monkeypatch):
    source = inputs(identity, objective=objective, lag=lag, delay=delay)
    original = deepcopy(source)
    certificate = capture(source)
    original_certificate = deepcopy(certificate)
    forbid_synthesis(monkeypatch)
    result = verify_strategy_certificate(certificate, *source)
    assert_verified(result)
    assert result["visited_nodes"] == len(certificate["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])
    assert (certificate, source) == (original_certificate, original)


def fixed_controller(source):
    """Prescribed deny-all-held candidates, repair, start, validate; no search."""
    model = _AuthorityCertificateReference(*source)
    names, queue, nodes = {}, [], []

    def identify(token):
        if token not in names:
            names[token] = "fixed-authority-node-" + str(len(names))
            queue.append(token)
        return names[token]

    def observation(token):
        return json.loads(json.dumps({"observed_tick": token[4][0], "fields": dict(token[4][1])}))

    root = identify(model.root)
    while queue:
        token = queue.pop(0)
        elapsed, budget, phase, belief, observed = token
        node = {"id": names[token], "phase": ("containment", "recovery")[phase],
                "elapsed_ticks": elapsed, "response_actions_remaining": budget,
                "observation": observation(token), "action": None, "branches": []}
        if phase == 1 and model.terminal_recovery(token):
            node["action"] = {"action": "validated_terminal"}
            nodes.append(node)
            continue
        proposed = model.actions(phase, belief) if budget else [None]
        denial = next((action for action in proposed if action is not None and action[1] == DENY), None)
        if phase == 0 and denial is None and model.contained(belief):
            node["action"] = {"action": "enter_recovery"}
            children = {(elapsed, budget, 1, frozenset(replace(world, attacks_left=0) for world in belief), observed)}
        else:
            priorities = (DENY, CANCEL, ENABLE) if phase == 0 else (CANCEL, ENABLE, START, VALIDATE)
            action = next((action for kind in priorities for action in proposed
                           if action is not None and action[1] == kind), None)
            if action is None:
                node["action"] = {"action": "wait"}
            else:
                actor, kind, target = action
                resource = (model.roles[target] if kind in (DENY, ASSUME)
                            else model.keys[target] if kind in (CANCEL, ENABLE)
                            else model.backups[target] if kind == START else model.workload)
                node["action"] = {"actor": model.roles[actor], "action": EVENT_OPERATIONS[kind], "resource_id": resource}
            bad, children = model.transition(token, action)
            assert bad is False and children and elapsed < 16
        node["branches"] = [{"observation": observation(child), "target": identify(child)}
                            for child in sorted(children, key=repr)]
        nodes.append(node)
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": "fixed-authority-controller",
            "inputs_sha256": {name: canonical_sha256(value) for name, value in zip(
                ("snapshot", "contract", "bounds"), source)}, "root_node_id": root, "nodes": nodes}


@pytest.mark.parametrize("identity,objective", list(product(STRESSES,
                         ("conservative", "strategy_specific"))))
def test_prescribed_authority_controller_does_not_solve(identity, objective, monkeypatch):
    source = inputs(identity, objective=objective, delay=(1, 3))
    forbid_synthesis(monkeypatch)
    certificate = fixed_controller(source)
    assert_verified(verify_strategy_certificate(certificate, *source))


def test_authority_composition_retains_held_masks_after_parent_denial():
    source = inputs("held-derived-depth0-deny1")
    model = _AuthorityCertificateReference(*source)
    assert _AuthorityCertificateReference.__mro__ == (
        _AuthorityCertificateReference, _CertificateReference, _RecoveryClosureReference,
        _AuthorityReference, _JointReference, object)
    assert model.attack_states.__func__ is _AuthorityReference.attack_states
    assert model.transition.__func__ is _RecoveryClosureReference.transition
    assert model.effect.__func__ is _RecoveryClosureReference.effect
    assert model.enqueue.__func__ is _CertificateReference.enqueue
    world = next(iter(model.root[3]))
    assert world.frame.held == 9 and world.attacks_left == 0
    parent_denied = next(iter(model.effect(world, Event(DENY, 0, 0, 0), 0, 0)[0]))
    assert parent_denied.frame.held == world.frame.held
    assert model.safe(parent_denied.frame) is False
    both_denied = next(iter(model.effect(parent_denied, Event(DENY, 3, 0, 0), 0, 0)[0]))
    assert both_denied.frame.held == world.frame.held
    assert model.safe(both_denied.frame) is True
    assert model.projection(parent_denied.frame, ("attacker_roles",)) == model.projection(both_denied.frame, ("attacker_roles",))


def test_strategy_specific_enable_checks_every_held_role_even_at_zero_attack_budget():
    source = inputs("held-derived-depth0-deny1")
    model = _AuthorityCertificateReference(*source)
    world = next(iter(model.root[3]))
    world = replace(world, frame=replace(world.frame, keys=(1,)), attacks_left=0)
    assert model.safe(world.frame) is True
    observed = 0, model.projection(world.frame, model.recovery_fields)
    token = 0, model.response_limit, 1, frozenset({world}), observed
    bad, successors = model.transition(token, (1, ENABLE, 0))
    assert bad is True and not successors and model.rejected_unsafe_transitions > 0


@pytest.mark.parametrize("target", [1, 2])
def test_protected_held_role_cannot_be_silently_removed_from_transition(target):
    source = inputs(f"acquired-overlap{target}-immediate0")
    model = _AuthorityCertificateReference(*source)
    world = next(iter(model.root[3]))
    with pytest.raises(UnsupportedFragment, match="protected"):
        model.transition(model.root, None)
    protected = replace(world.frame, held=world.frame.held | (1 << target))
    for check in (model.repairable, model.guard_status, model.safe, model.durable_containment):
        with pytest.raises(UnsupportedFragment, match="protected"):
            check(protected)


@pytest.mark.parametrize("objective", ["conservative", "strategy_specific"])
def test_unknown_direct_trust_refuses_handoff_but_immediate_denial_can_close_it(objective):
    source = inputs("caller0-trust1-td0-id0", objective=objective)
    model = _AuthorityCertificateReference(*source)
    world = next(iter(model.root[3]))
    assert model.unknown_acquisition(world.frame)
    assert model.repairable(world.frame)  # containment may still close this route
    with pytest.raises(UnsupportedFragment, match="caller"):
        model.contained(model.root[3])
    denied = replace(world, frame=replace(world.frame, denied=world.frame.denied | 1))
    assert not model.unknown_acquisition(denied.frame)
    assert model.contained(frozenset({denied}))


@pytest.fixture(scope="module")
def bundle():
    source = inputs(delay=(1, 3))
    return capture(source), source


@pytest.mark.parametrize("mutation", ["missing_branch", "held_subset", "invented_holder",
                                      "wrong_denial_target", "wrong_actor", "early_handoff", "early_terminal"])
def test_selected_authority_policy_corruptions_fail_replay(bundle, mutation):
    certificate, source = deepcopy(bundle)
    if mutation == "missing_branch":
        next(node for node in certificate["nodes"] if len(node["branches"]) > 1)["branches"].pop()
    elif mutation in ("held_subset", "invented_holder"):
        node = next(node for node in certificate["nodes"] if "attacker_roles" in node["observation"]["fields"])
        node["observation"]["fields"]["attacker_roles"] = [] if mutation == "held_subset" else ["uncollected-holder"]
    elif mutation == "wrong_denial_target":
        next(node for node in certificate["nodes"] if node["action"]["action"] == "iam:PutRolePolicy")["action"]["resource_id"] = source[1]["recovery_principal_arn"]
    elif mutation == "wrong_actor":
        next(node for node in certificate["nodes"] if "actor" in node["action"])["action"]["actor"] = source[1]["compromised_principal_arn"]
    elif mutation == "early_handoff":
        certificate["nodes"][0]["action"] = {"action": "enter_recovery"}
    else:
        next(node for node in certificate["nodes"] if node["action"] == {"action": "wait"}).update(
            action={"action": "validated_terminal"}, branches=[])
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "invalid" and not result["verified"], result


def rebind(certificate, source):
    certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in zip(
        ("snapshot", "contract", "bounds"), source)}


@pytest.mark.parametrize("mutation", ["protected_initial", "unknown_route", "missing_coverage",
    "boundary", "conditional_trust", "wildcard_action", "caller_context", "unknown_holder",
    "unknown_timing", "protected_branch"])
def test_rebound_unsupported_authority_facts_never_create_a_positive_policy(bundle, mutation):
    certificate, source = deepcopy(bundle)
    snapshot, contract, bounds = source
    if mutation == "protected_initial":
        bounds["containment_timing"]["initial_attacker_role_arns"].append(contract["recovery_principal_arn"])
    elif mutation == "unknown_route":
        snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Action"] = "ec2:DescribeVolumes"
        # This graph denies first, so the input root observation matches but
        # its subsequent modeled graph differs; unknown is never suppressed.
        certificate["nodes"][0]["action"] = {"action": "enter_recovery"}
    elif mutation == "missing_coverage":
        snapshot["principals"][3]["coverage"]["trust_complete"] = False
    elif mutation == "boundary":
        snapshot["principals"][3]["permissions_boundary"] = {"Statement": []}
    elif mutation == "conditional_trust":
        snapshot["principals"][3]["trust_policy"]["Statement"][0]["Condition"] = {"Bool": {"x": "true"}}
    elif mutation == "wildcard_action":
        snapshot["principals"][3]["identity_policies"][0]["Statement"][0]["Action"] = "kms:*"
    elif mutation == "caller_context":
        snapshot["principals"][3]["request_context"] = {"aws:PrincipalTag/x": "y"}
    elif mutation == "unknown_holder":
        bounds["containment_timing"]["initial_attacker_role_arns"].append("uncollected-role")
    elif mutation == "unknown_timing":
        bounds["future_unknown_timing"] = {"renewal": True}
    else:
        target = contract["destination"]["restore_role_arn"]
        snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Resource"] = target
        snapshot["principals"][2]["trust_policy"]["Statement"].append({
            "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": contract["compromised_principal_arn"]}})
    rebind(certificate, source)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] in ("unsupported", "invalid") and not result["verified"]
    assert all(result[flag] is False for flag in ("live_cloud_verified", "provider_conformance_verified", "certificate_authenticity_verified"))


def test_shared_key_and_acquired_roles_combination_replays_actual_policy():
    source = _authority_fixture(auxiliaries=1, alternatives=2)
    snapshot, contract, bounds = source
    keys = [resource["id"] for resource in snapshot["resources"] if resource["type"] == "kms_key"]
    for relation in snapshot["relationships"]:
        if relation["kind"] == "encrypted_by":
            relation["target"] = keys[0]
    snapshot["resources"] = [resource for resource in snapshot["resources"] if resource["id"] != keys[1]]
    bounds["containment_timing"]["initial_attacker_role_arns"].append(snapshot["principals"][3]["arn"])
    bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
    bounds["strategy_certificate"] = True
    certificate = capture(source)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "verified" and result["verified"]
    assert result["reference_fragment"] == "shared_key_and_acquired_attacker_roles"


@pytest.mark.parametrize("helper,design,expected", [(False, "one", _CertificateReference),
    (True, "one", _CertificateReference), (False, "shared", _SharedKeyCertificateReference)])
def test_strict_constructor_union_preserves_established_helper_and_shared_paths(helper, design, expected):
    source = _shared_key_fixture(design, helper)
    source[2]["containment_timing"]["recovery_containment"] = "strategy_specific"
    assert type(_construct_reference(*source)) is expected


def test_timeout_of_first_strict_constructor_never_falls_back(monkeypatch):
    source = _joint_fixture()
    visited = []
    def timeout(*args, **kwargs):
        raise TimeoutError("forced original constructor timeout")
    def forbidden(*args, **kwargs):
        visited.append(True)
        raise AssertionError("Fallback after timeout is forbidden")
    monkeypatch.setattr(_CertificateReference, "__init__", timeout)
    monkeypatch.setattr(_AuthorityCertificateReference, "__init__", forbidden)
    with pytest.raises(TimeoutError):
        _construct_reference(*source)
    assert not visited


def test_fragment_union_does_not_reset_constructor_deadline(monkeypatch):
    from backend.validation import certificates
    source = _joint_fixture()
    source[2]["timeout_seconds"] = 1
    calls = []
    clock = iter((0, 2))
    monkeypatch.setattr(certificates, "monotonic", lambda: next(clock))
    def unsupported(*args, **kwargs):
        raise UnsupportedFragment("first strict fragment refused")
    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("No fresh fallback deadline is allowed")
    monkeypatch.setattr(_CertificateReference, "__init__", unsupported)
    monkeypatch.setattr(_AuthorityCertificateReference, "__init__", forbidden)
    with pytest.raises(TimeoutError):
        _construct_reference(*source)
    assert not calls


@pytest.mark.parametrize("target", [1, 2])
def test_delayed_deny_cannot_drop_an_unsupported_protected_acquisition_branch(target):
    source = inputs(f"acquired-overlap{target}-immediate1")
    certificate = capture(source)
    # Original immediate denial prevented acquisition. The rebound interval
    # now admits both a quiet world and protected-role overlap before arrival.
    # A checker that merely pruned the latter could wrongly accept the policy.
    source[2]["containment_timing"]["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
    rebind(certificate, source)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and "protected" in result["reason"]
    assert not result["complete"] and not result["verified"]


@pytest.mark.parametrize("target", [1, 2])
def test_recomputed_root_observation_with_protected_initial_holder_is_unsupported(bundle, target):
    certificate, source = deepcopy(bundle)
    source[2]["containment_timing"]["initial_attacker_role_arns"].append(
        source[1]["recovery_principal_arn"] if target == 1 else source[1]["destination"]["restore_role_arn"])
    model = _AuthorityCertificateReference(*source)
    root = next(node for node in certificate["nodes"] if node["id"] == certificate["root_node_id"])
    root["observation"] = json.loads(json.dumps({"observed_tick": model.root[4][0], "fields": dict(model.root[4][1])}))
    rebind(certificate, source)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and "protected" in result["reason"]
    assert not result["verified"]


@pytest.mark.parametrize("limit,value", [("max_states", 1), ("max_nodes", 1), ("max_edges", 1),
                                       ("max_certificate_bytes", 1)])
def test_authority_replay_resource_caps_stay_unknown(bundle, limit, value):
    certificate, source = deepcopy(bundle)
    result = verify_strategy_certificate(certificate, *source, **{limit: value})
    assert result["status"] == "unknown" and not result["verified"]


@pytest.mark.parametrize("change", ["deadline", "session", "budget"])
def test_authority_policy_cannot_rebind_more_restrictive_completion_limits(bundle, change):
    certificate, source = deepcopy(bundle)
    if change == "deadline":
        source[2]["containment_timing"]["recovery"]["deadline_ticks"] = 2
    elif change == "session":
        source[2]["containment_timing"]["recovery"]["sessions_valid_through_tick"] = 2
    else:
        source[2]["recovery_depth"] = 1
    rebind(certificate, source)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] in ("invalid", "unsupported") and not result["verified"]
