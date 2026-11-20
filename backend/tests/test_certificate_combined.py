"""Combined selected policies keep physical keys and held sessions separate."""
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.authority_recovery import _AuthorityReference, _authority_fixture
from backend.validation.certificates import (
    _AuthorityCertificateReference, _CertificateReference, _CombinedCertificateReference,
    _SharedKeyCertificateReference, _construct_reference, canonical_sha256,
    verify_strategy_certificate)
from backend.validation.joint_recovery import (
    _JointReference, CANCEL, DENY, ENABLE, START, VALIDATE, Event, EVENT_OPERATIONS)
from backend.validation.recovery_closure import _RecoveryClosureReference
from backend.validation.reference import UnsupportedFragment
from backend.validation.shared_key_recovery import _SharedKeyReference, _shared_key_fixture


def source_inputs(*, mode="held", auxiliaries=1, state="Enabled", lag=0,
                  objective="strategy_specific", visible=True, delay=(1, 3), attack_depth=3):
    snapshot, contract, bounds = _authority_fixture(auxiliaries=auxiliaries, alternatives=2)
    keys = [resource["id"] for resource in snapshot["resources"] if resource["type"] == "kms_key"]
    for relation in snapshot["relationships"]:
        if relation["kind"] == "encrypted_by":
            relation["target"] = keys[0]
    snapshot["resources"] = [resource for resource in snapshot["resources"] if resource["id"] != keys[1]]
    next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = state
    attackers = [snapshot["principals"][index]["arn"] for index in (0, *range(3, 3 + auxiliaries))]
    snapshot["principals"][1]["identity_policies"][0]["Statement"][1]["Resource"] = attackers
    bounds.update(attack_depth=attack_depth, recovery_depth=12, max_states=200000,
                  timeout_seconds=10, strategy_certificate=True)
    timing = bounds["containment_timing"]
    timing.update(horizon_ticks=6, observation_lag_ticks=lag, recovery_containment=objective)
    timing["recovery"].update(deadline_ticks=16, sessions_valid_through_tick=32)
    timing["recovery"]["operation_delays"]["application:Validate"] = {"min_ticks": delay[0], "max_ticks": delay[1]}

    def policy(index, action, resource="*"):
        snapshot["principals"][index]["identity_policies"] = [{"Statement": [{
            "Effect": "Allow", "Action": action, "Resource": resource}]}]

    if mode == "held":
        timing["initial_attacker_role_arns"] = attackers
        for index in (0, *range(3, 3 + auxiliaries)):
            policy(index, "kms:DisableKey", keys[0])
    elif mode in ("acquired", "chain"):
        policy(0, "sts:AssumeRole", attackers[1])
        if mode == "chain":
            assert auxiliaries == 2
            policy(3, "sts:AssumeRole", attackers[2])
            snapshot["principals"][4]["trust_policy"]["Statement"][0]["Principal"] = {"AWS": attackers[1]}
            policy(4, "kms:DisableKey", keys[0])
        else:
            policy(3, "kms:DisableKey", keys[0])
        timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 0, "max_ticks": 1}
    else:
        assert mode == "deletion" and auxiliaries == 1
        policy(0, "ec2:DescribeVolumes")
        policy(3, "backup:DeleteRecoveryPoint")
        timing["initial_attacker_role_arns"] = attackers
        timing["operation_delays"]["iam:PutRolePolicy"] = {"min_ticks": 1, "max_ticks": 1}
        timing["observation_fields"] = ["denied_roles", "attacker_roles"]
        bounds["attack_depth"] = 1
        next(resource for resource in snapshot["resources"] if resource["type"] == "backup_vault")["properties"].update(
            locked=False, lock_mode="none")
        if not visible:
            timing["recovery"]["observation_fields"].remove("deleted")
    if not visible:
        timing["observation_fields"].remove("attacker_roles")
    return snapshot, contract, bounds


def capture(source):
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] == "winning_within_model", timed
    envelope = timed["strategy_certificate"]
    assert envelope["status"] == "available" and envelope["capture_complete"]
    return json.loads(json.dumps(envelope["certificate"]))


def forbid_synthesis(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Certificate replay cannot synthesize a replacement policy")
    for reference in (_CombinedCertificateReference, _AuthorityCertificateReference,
                      _CertificateReference, _RecoveryClosureReference, _AuthorityReference,
                      _SharedKeyReference, _JointReference):
        monkeypatch.setattr(reference, "solve", forbidden)


def assert_verified(result):
    assert result["status"] == "verified", result
    assert all(result[flag] is True for flag in ("verified", "complete", "supported", "model_policy_verified",
        "model_recovery_strategy_verified", "model_overall_restore_deadline_verified"))
    assert result["reference_fragment"] == "shared_key_and_acquired_attacker_roles"
    assert result["physical_key_count"] == 1 and result["backup_count"] == 2
    assert result["backup_key_slots"] == [0, 0]
    assert 4 <= result["tracked_role_count"] <= 5
    assert 1 <= result["initial_attacker_role_count"] <= result["possible_attacker_role_count"] <= 3
    assert result["verifier_version"] == "1.4.0" and VERSION == "1.5.0"
    assert result["validation_observation_semantics"] == "completion_only"
    assert all(result[flag] is False for flag in ("live_cloud_verified",
        "provider_conformance_verified", "certificate_authenticity_verified"))


MATRIX = list(product((1, 2), ("Enabled", "Disabled", "PendingDeletion"), (0, 1, 2),
                      ("conservative", "strategy_specific")))


@pytest.mark.parametrize("auxiliaries,state,lag,objective", MATRIX)
def test_held_sessions_shared_physical_key_delayed_validation_both_objectives(
        auxiliaries, state, lag, objective, monkeypatch):
    source = source_inputs(auxiliaries=auxiliaries, state=state, lag=lag, objective=objective)
    original = deepcopy(source)
    certificate = capture(source)
    original_certificate = deepcopy(certificate)
    forbid_synthesis(monkeypatch)
    result = verify_strategy_certificate(certificate, *source)
    assert_verified(result)
    assert result["initial_attacker_role_count"] == auxiliaries + 1
    assert result["visited_nodes"] == len(certificate["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])
    assert (certificate, source) == (original_certificate, original)


@pytest.mark.parametrize("mode,visible,lag,objective", list(product(
    ("acquired", "chain"), (False, True), (0, 1, 2), ("conservative", "strategy_specific"))))
def test_hidden_and_chained_acquisition_survive_source_denials(mode, visible, lag, objective, monkeypatch):
    source = source_inputs(mode=mode, auxiliaries=2 if mode == "chain" else 1,
                           visible=visible, lag=lag, objective=objective)
    certificate = capture(source)
    forbid_synthesis(monkeypatch)
    result = verify_strategy_certificate(certificate, *source)
    assert_verified(result)
    assert result["initial_attacker_role_count"] == 1
    assert result["possible_attacker_role_count"] == (3 if mode == "chain" else 2)
    assert result["visited_nodes"] == len(certificate["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])


@pytest.mark.parametrize("objective,lag", list(product(("conservative", "strategy_specific"), (0, 1, 2))))
def test_each_backup_remains_a_distinct_observed_deletion_alternative(objective, lag, monkeypatch):
    source = source_inputs(mode="deletion", objective=objective, lag=lag)
    certificate = capture(source)
    forbid_synthesis(monkeypatch)
    result = verify_strategy_certificate(certificate, *source)
    assert_verified(result)
    selected = {node["action"]["resource_id"] for node in certificate["nodes"]
                if node["action"]["action"] == "backup:StartRestoreJob"}
    assert selected == set(source[1]["backup_ids"])


def test_combined_attack_enumeration_separates_physical_keys_and_backup_bits():
    source = source_inputs(mode="deletion")
    source[0]["principals"][3]["identity_policies"][0]["Statement"][0]["Action"] = [
        "kms:DisableKey", "kms:ScheduleKeyDeletion", "backup:DeleteRecoveryPoint"]
    model = _CombinedCertificateReference(*source)
    frame = next(iter(model.root[3])).frame
    assert len(frame.keys) == 1 and model.backup_key_slots == (0, 0)
    successors = model.attack_states(frame)
    assert len(successors) == 4
    disabled = next(child for child in successors if child.keys == (1,))
    pending = next(child for child in successors if child.keys == (2,))
    assert not any(model.runtime_ok(child, alt) for child in (disabled, pending) for alt in (0, 1))
    left = next(child for child in successors if child.deleted == 1)
    right = next(child for child in successors if child.deleted == 2)
    assert [model.runtime_ok(left, alt) for alt in (0, 1)] == [False, True]
    assert [model.runtime_ok(right, alt) for alt in (0, 1)] == [True, False]
    assert {child.held for child in successors} == {frame.held}


def test_combined_cooperative_constructor_preserves_original_role_documents_and_runtime_map():
    source = source_inputs(mode="chain", auxiliaries=2)
    original = deepcopy(source)
    model = _construct_reference(*source)
    assert type(model) is _CombinedCertificateReference
    assert _CombinedCertificateReference.__mro__ == (
        _CombinedCertificateReference, _AuthorityCertificateReference, _CertificateReference,
        _RecoveryClosureReference, _AuthorityReference, _SharedKeyReference, _JointReference, object)
    principal_map = {record["arn"]: record for record in source[0]["principals"]}
    assert model.policies == [principal_map[role]["identity_policies"] for role in model.roles]
    assert model.runtime_ok.__func__ is _SharedKeyReference.runtime_ok
    assert model.transition.__func__ is _RecoveryClosureReference.transition
    assert model.effect.__func__ is _RecoveryClosureReference.effect
    assert model.enqueue.__func__ is _CertificateReference.enqueue
    assert model.backup_key_slots == (0, 0) and len(next(iter(model.root[3])).frame.keys) == 1
    assert source == original


@pytest.mark.parametrize("state,operations", [("Disabled", (ENABLE,)), ("PendingDeletion", (CANCEL, ENABLE))])
def test_one_shared_key_repair_updates_both_backups_once(state, operations):
    source = source_inputs(state=state)
    model = _CombinedCertificateReference(*source)
    world = next(iter(model.root[3]))
    world = replace(world, frame=replace(world.frame, denied=sum(1 << index for index in model.attack_indices)))
    for operation in operations:
        effects, unknown = model.effect(world, Event(operation, 0, 0, 0, world.frame.keys[0]), 0, 1)
        assert not unknown and len(effects) == 1
        world = next(iter(effects))
    assert world.frame.keys == (0,)
    assert all(model.runtime_ok(world.frame, alternative) for alternative in (0, 1))
    assert len(dict(model.projection(world.frame, ("keys",)))["keys"]) == 1


def test_independently_held_sessions_persist_after_parent_denial_at_zero_attack_budget():
    source = source_inputs(state="Disabled", attack_depth=0)
    model = _CombinedCertificateReference(*source)
    world = next(iter(model.root[3]))
    parent_denied = next(iter(model.effect(world, Event(DENY, 0, 0, 0), 0, 0)[0]))
    assert parent_denied.frame.held == world.frame.held == 9
    assert model.safe(parent_denied.frame)
    enabled = replace(parent_denied.frame, keys=(0,))
    assert model.safe(enabled) is False  # the independently held derived role survives
    observed = 0, model.projection(parent_denied.frame, model.recovery_fields)
    bad, children = model.transition((0, model.response_limit, 1, frozenset({parent_denied}), observed), (1, ENABLE, 0))
    assert bad is True and not children


def fixed_controller(source):
    """Fixed deny-all-candidates, repair, start, validate choices, never solve."""
    model = _CombinedCertificateReference(*source)
    names, queue, nodes = {}, [], []
    def identify(token):
        if token not in names:
            names[token] = "fixed-combined-" + str(len(names)); queue.append(token)
        return names[token]
    def observation(token):
        return json.loads(json.dumps({"observed_tick": token[4][0], "fields": dict(token[4][1])}))
    root = identify(model.root)
    while queue:
        token = queue.pop(0)
        tick, budget, phase, belief, observed = token
        node = {"id": names[token], "phase": ("containment", "recovery")[phase], "elapsed_ticks": tick,
                "response_actions_remaining": budget, "observation": observation(token), "action": None, "branches": []}
        if phase == 1 and model.terminal_recovery(token):
            node["action"] = {"action": "validated_terminal"}; nodes.append(node); continue
        proposed = model.actions(phase, belief) if budget else [None]
        denial = next((action for action in proposed if action is not None and action[1] == DENY), None)
        if phase == 0 and denial is None and model.contained(belief):
            node["action"] = {"action": "enter_recovery"}
            children = {(tick, budget, 1, frozenset(replace(world, attacks_left=0) for world in belief), observed)}
        else:
            priorities = (DENY, CANCEL, ENABLE) if phase == 0 else (CANCEL, ENABLE, START, VALIDATE)
            action = next((action for kind in priorities for action in proposed if action is not None and action[1] == kind), None)
            if action is None:
                node["action"] = {"action": "wait"}
            else:
                actor, kind, target = action
                resource = model.roles[target] if kind == DENY else model.keys[target] if kind in (CANCEL, ENABLE) else model.backups[target] if kind == START else model.workload
                node["action"] = {"actor": model.roles[actor], "action": EVENT_OPERATIONS[kind], "resource_id": resource}
            bad, children = model.transition(token, action)
            assert bad is False and children and tick < 16
        node["branches"] = [{"observation": observation(child), "target": identify(child)} for child in sorted(children, key=repr)]
        nodes.append(node)
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": "fixed-combined-controller",
            "inputs_sha256": {name: canonical_sha256(value) for name, value in zip(("snapshot", "contract", "bounds"), source)},
            "root_node_id": root, "nodes": nodes}


@pytest.mark.parametrize("mode,objective", list(product(("held", "acquired", "chain"), ("conservative", "strategy_specific"))))
def test_manual_combined_controller_never_synthesizes(mode, objective, monkeypatch):
    source = source_inputs(mode=mode, auxiliaries=2 if mode == "chain" else 1, objective=objective, state="PendingDeletion")
    forbid_synthesis(monkeypatch)
    assert_verified(verify_strategy_certificate(fixed_controller(source), *source))


@pytest.mark.parametrize("visible", [False, True])
def test_hidden_survivor_and_irreversible_common_failure_cannot_be_fabricated(visible):
    source = source_inputs(mode="deletion", visible=visible)
    if visible:
        next(resource for resource in source[0]["resources"] if resource["type"] == "kms_key")["properties"]["state"] = "Deleted"
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] != "winning_within_model"
    assert timed["strategy_certificate"]["status"] == "unavailable"


@pytest.fixture(scope="module")
def bundle():
    source = source_inputs(mode="acquired")
    return capture(source), source


def rebind(certificate, source):
    certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in zip(("snapshot", "contract", "bounds"), source)}


@pytest.mark.parametrize("mutation", ["branch", "holder", "cloned_key", "actor", "target", "terminal"])
def test_combined_graph_corruptions_are_invalid(bundle, mutation):
    certificate, source = deepcopy(bundle)
    if mutation == "branch":
        next(node for node in certificate["nodes"] if len(node["branches"]) > 1)["branches"].pop()
    elif mutation == "holder":
        next(node for node in certificate["nodes"] if "attacker_roles" in node["observation"]["fields"])["observation"]["fields"]["attacker_roles"] = []
    elif mutation == "cloned_key":
        next(node for node in certificate["nodes"] if "keys" in node["observation"]["fields"])["observation"]["fields"]["keys"].append(["cloned-key-alias", "Enabled"])
    elif mutation == "actor":
        next(node for node in certificate["nodes"] if "actor" in node["action"])["action"]["actor"] = source[1]["compromised_principal_arn"]
    elif mutation == "target":
        next(node for node in certificate["nodes"] if node["action"]["action"] == "iam:PutRolePolicy")["action"]["resource_id"] = source[1]["recovery_principal_arn"]
    else:
        next(node for node in certificate["nodes"] if node["action"] == {"action": "wait"}).update(action={"action": "validated_terminal"}, branches=[])
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "invalid" and not result["verified"]


@pytest.mark.parametrize("mutation", ["duplicate_mapping", "unknown_key", "extra_resource", "extra_relation",
    "missing_coverage", "private_principal", "omitted_authority", "conditional_trust", "boundary", "context"])
def test_original_unsupported_facts_are_not_erased_by_composed_projections(bundle, mutation):
    certificate, source = deepcopy(bundle)
    snapshot, contract, _ = source
    if mutation == "duplicate_mapping":
        snapshot["relationships"].append(deepcopy(next(relation for relation in snapshot["relationships"] if relation["kind"] == "encrypted_by")))
    elif mutation == "unknown_key":
        next(relation for relation in snapshot["relationships"] if relation["kind"] == "encrypted_by")["target"] = "uncollected-key"
    elif mutation == "extra_resource":
        resource = deepcopy(snapshot["resources"][0]); resource["id"] += "-extra"; snapshot["resources"].append(resource)
    elif mutation == "extra_relation":
        snapshot["relationships"].append({"source": contract["backup_ids"][0], "target": contract["workload_id"], "kind": "depends_on"})
    elif mutation == "missing_coverage":
        snapshot["principals"][3]["coverage"]["identity_policies_complete"] = False
    elif mutation == "private_principal":
        snapshot["principals"][3]["_optimistic_permission"] = True
    elif mutation == "omitted_authority":
        snapshot["principals"][3]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "kms:PutKeyPolicy", "Resource": "*"})
    elif mutation == "conditional_trust":
        snapshot["principals"][3]["trust_policy"]["Statement"][0]["Condition"] = {"Bool": {"x": "true"}}
    elif mutation == "boundary":
        snapshot["principals"][3]["permissions_boundary"] = {"Statement": []}
    else:
        snapshot["principals"][3]["request_context"] = {"aws:PrincipalTag/x": "y"}
    rebind(certificate, source)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and not result["verified"], result


@pytest.mark.parametrize("target", [1, 2])
def test_protected_acquisition_branch_raises_instead_of_leaving_quiet_survivor(target):
    source = source_inputs(mode="acquired")
    snapshot, contract, _ = source
    role = contract["recovery_principal_arn"] if target == 1 else contract["destination"]["restore_role_arn"]
    snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Resource"] = role
    snapshot["principals"][target]["trust_policy"]["Statement"].append({
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": contract["compromised_principal_arn"]}})
    model = _CombinedCertificateReference(*source)
    with pytest.raises(UnsupportedFragment, match="protected"):
        model.transition(model.root, None)


def test_unresolved_direct_trust_cannot_be_handoff_even_when_attack_counter_is_zero():
    source = source_inputs(mode="acquired", attack_depth=0)
    source[0]["principals"][0]["identity_policies"][0]["Statement"][0]["Action"] = "ec2:DescribeVolumes"
    model = _CombinedCertificateReference(*source)
    frame = next(iter(model.root[3])).frame
    assert model.repairable(frame)
    for check in (model.safe, model.durable_containment):
        with pytest.raises(UnsupportedFragment, match="caller"):
            check(frame)


@pytest.mark.parametrize("helper", [False, True])
def test_existing_plain_shared_and_helper_still_use_first_strict_validator(helper):
    source = _shared_key_fixture("shared", helper)
    source[2]["containment_timing"]["recovery_containment"] = "strategy_specific"
    assert type(_construct_reference(*source)) is _SharedKeyCertificateReference


def test_shared_constructor_timeout_does_not_fall_back(monkeypatch):
    source = source_inputs()
    visited = []
    def timeout(*args, **kwargs):
        raise TimeoutError("First shared validator exhausted its time")
    def forbidden(*args, **kwargs):
        visited.append(True); raise AssertionError("No fallback after timeout")
    monkeypatch.setattr(_SharedKeyCertificateReference, "__init__", timeout)
    monkeypatch.setattr(_CombinedCertificateReference, "__init__", forbidden)
    with pytest.raises(TimeoutError):
        _construct_reference(*source)
    assert not visited


def test_shared_constructor_fallback_deducts_used_deadline(monkeypatch):
    from backend.validation import certificates
    source = source_inputs()
    source[2]["timeout_seconds"] = 1
    clock = iter((0, 2)); visited = []
    monkeypatch.setattr(certificates, "monotonic", lambda: next(clock))
    def unsupported(*args, **kwargs):
        raise UnsupportedFragment("First complete fragment refused")
    def forbidden(*args, **kwargs):
        visited.append(True); raise AssertionError("No reset deadline")
    monkeypatch.setattr(_SharedKeyCertificateReference, "__init__", unsupported)
    monkeypatch.setattr(_CombinedCertificateReference, "__init__", forbidden)
    with pytest.raises(TimeoutError):
        _construct_reference(*source)
    assert not visited


@pytest.mark.parametrize("limit,value", [("max_states", 1), ("max_nodes", 1), ("max_edges", 1), ("max_certificate_bytes", 1)])
def test_combined_local_limits_refuse_positive_results(bundle, limit, value):
    certificate, source = deepcopy(bundle)
    result = verify_strategy_certificate(certificate, *source, **{limit: value})
    assert result["status"] == "unknown" and not result["verified"]
