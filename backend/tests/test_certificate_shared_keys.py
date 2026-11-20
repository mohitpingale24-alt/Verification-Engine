"""Selected-policy replay retains shared physical key identity and safety."""
from copy import deepcopy
from dataclasses import replace
from itertools import product
import json

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import VERSION
from backend.validation.certificates import (
    _CertificateReference, _SharedKeyCertificateReference, _reference_type,
    canonical_sha256, verify_strategy_certificate)
from backend.validation.joint_recovery import (
    _JointReference, ASSUME, CANCEL, DENY, ENABLE, START, VALIDATE, Event, EVENT_OPERATIONS)
from backend.validation.recovery_closure import _RecoveryClosureReference
from backend.validation.reference import UnsupportedFragment
from backend.validation.shared_key_recovery import (
    _SharedKeyReference, _shared_key_fixture, generated_shared_key_recovery_cases)


CASES = [case for case in generated_shared_key_recovery_cases() if case["design"] == "shared"]
MATRIX = list(product(("Enabled", "Disabled", "PendingDeletion"), (0, 1, 2),
                      (False, True), (False, True), ("conservative", "strategy_specific")))


def source_inputs(*, state="Enabled", lag=0, helper=False, deny=False,
                  objective="strategy_specific", attack_depth=1):
    snapshot, contract, bounds = _shared_key_fixture("shared", helper)
    bounds.update(strategy_certificate=True, max_states=200000, timeout_seconds=10,
                  attack_depth=attack_depth)
    timing = bounds["containment_timing"]
    timing.update(recovery_containment=objective, observation_lag_ticks=lag)
    timing["recovery"].update(deadline_ticks=16, sessions_valid_through_tick=20)
    timing["recovery"]["operation_delays"]["application:Validate"] = {"min_ticks": 1, "max_ticks": 3}
    next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = state
    if deny:
        snapshot["principals"][0]["identity_policies"] = [{"Statement": [{
            "Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]}]
    return snapshot, contract, bounds


def capture(source):
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    assert timed["model_status"] == "winning_within_model", timed
    envelope = timed["strategy_certificate"]
    assert envelope["status"] == "available" and envelope["capture_complete"]
    return json.loads(json.dumps(envelope["certificate"]))


def forbid_synthesis(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Selected-policy verification must not synthesize")

    for reference in (_SharedKeyCertificateReference, _CertificateReference,
                      _RecoveryClosureReference, _SharedKeyReference, _JointReference):
        monkeypatch.setattr(reference, "solve", forbidden)


def assert_shared_verified(result):
    assert result["status"] == "verified", result
    assert all(result[flag] is True for flag in ("verified", "complete", "supported",
        "model_policy_verified", "model_recovery_strategy_verified",
        "model_overall_restore_deadline_verified"))
    assert result["reference_fragment"] == "shared_physical_key"
    assert result["physical_key_count"] == 1 and result["backup_count"] == 2
    assert result["backup_key_slots"] == [0, 0]
    assert result["validation_observation_semantics"] == "completion_only"
    assert result["verifier_version"] == "1.4.0" and VERSION == "1.5.0"
    assert all(result[flag] is False for flag in ("live_cloud_verified",
        "provider_conformance_verified", "certificate_authenticity_verified"))


@pytest.mark.parametrize("case,objective", [(case, objective) for case in CASES
                         for objective in ("conservative", "strategy_specific")],
                         ids=[case["id"] + "/" + objective for case in CASES
                              for objective in ("conservative", "strategy_specific")])
def test_generated_shared_key_obligations_retain_actual_selected_policies(case, objective, monkeypatch):
    source = tuple(deepcopy(case[key]) for key in ("snapshot", "contract", "bounds"))
    source[2]["strategy_certificate"] = True
    source[2]["containment_timing"]["recovery_containment"] = objective
    original = deepcopy(source)
    timed = analyze_inventory(*source)["strategy"]["timed_model"]
    if objective == "conservative" and case["hand_checked_supported"] and case["hand_checked_complete"]:
        assert timed["model_status"] == case["hand_checked_model_status"]
    envelope = timed["strategy_certificate"]
    if timed["model_status"] != "winning_within_model":
        assert envelope["status"] == "unavailable"
    else:
        assert envelope["status"] == "available"
        certificate = json.loads(json.dumps(envelope["certificate"]))
        forbid_synthesis(monkeypatch)
        result = verify_strategy_certificate(certificate, *source)
        assert_shared_verified(result)
        assert result["visited_nodes"] == len(certificate["nodes"])
        assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])
    assert source == original


@pytest.mark.parametrize("state,lag,helper,deny,objective", MATRIX)
def test_shared_repairs_delayed_validation_stale_observations_and_both_objectives(
        state, lag, helper, deny, objective, monkeypatch):
    source = source_inputs(state=state, lag=lag, helper=helper, deny=deny, objective=objective)
    original = deepcopy(source)
    certificate = capture(source)
    original_certificate = deepcopy(certificate)
    forbid_synthesis(monkeypatch)
    result = verify_strategy_certificate(certificate, *source)
    assert_shared_verified(result)
    assert result["visited_nodes"] == len(certificate["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in certificate["nodes"])
    assert source == original and certificate == original_certificate


def fixed_controller(source):
    """Handwritten fixed deny, repair, restore, validate choices without search."""
    model = _SharedKeyCertificateReference(*source)
    queue, names, nodes = [], {}, []

    def identify(token):
        if token not in names:
            names[token] = "fixed-shared-policy-" + str(len(names))
            queue.append(token)
        return names[token]

    def observation(token):
        return json.loads(json.dumps({"observed_tick": token[4][0], "fields": dict(token[4][1])}))

    root = identify(model.root)
    while queue:
        token = queue.pop(0)
        tick, budget, phase, belief, observed = token
        node = {"id": names[token], "phase": ("containment", "recovery")[phase],
                "elapsed_ticks": tick, "response_actions_remaining": budget,
                "observation": observation(token), "action": None, "branches": []}
        if phase == 1 and model.terminal_recovery(token):
            node["action"] = {"action": "validated_terminal"}
            nodes.append(node)
            continue
        # This fixed controller always denies the attacker before handoff,
        # including a disabled key that makes the current attacker harmless.
        # It must not hand off early then reopen authority while repairing.
        if phase == 0 and model.contained(belief) and all(world.frame.denied & 1 for world in belief):
            node["action"] = {"action": "enter_recovery"}
            children = {(tick, budget, 1, frozenset(replace(world, attacks_left=0) for world in belief), observed)}
        else:
            proposed = model.actions(phase, belief) if budget else [None]
            priorities = (DENY, CANCEL, ENABLE) if phase == 0 else (ASSUME, CANCEL, ENABLE, START, VALIDATE)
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
            assert bad is False and children and tick < 16
        node["branches"] = [{"observation": observation(child), "target": identify(child)}
                            for child in sorted(children, key=repr)]
        nodes.append(node)
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": "fixed-shared-controller",
            "inputs_sha256": {name: canonical_sha256(value) for name, value in zip(
                ("snapshot", "contract", "bounds"), source)}, "root_node_id": root, "nodes": nodes}


@pytest.mark.parametrize("objective,lag", list(product(("conservative", "strategy_specific"), (0, 1, 2))))
def test_handwritten_shared_policy_replays_without_any_solve(objective, lag, monkeypatch):
    source = source_inputs(state="PendingDeletion", helper=True, deny=True, objective=objective, lag=lag)
    forbid_synthesis(monkeypatch)
    certificate = fixed_controller(source)
    assert_shared_verified(verify_strategy_certificate(certificate, *source))


def test_composition_routes_constructor_runtime_attacks_prefix_guards_and_events():
    assert _SharedKeyCertificateReference.__mro__ == (
        _SharedKeyCertificateReference, _CertificateReference, _RecoveryClosureReference,
        _SharedKeyReference, _JointReference, object)
    source = source_inputs(state="Disabled")
    assert _reference_type(source[0], source[1]) is _SharedKeyCertificateReference
    model = _SharedKeyCertificateReference(*source)
    assert model.runtime_ok.__func__ is _SharedKeyReference.runtime_ok
    assert model.attack_states.__func__ is _SharedKeyReference.attack_states
    assert model.transition.__func__ is _RecoveryClosureReference.transition
    assert model.effect.__func__ is _RecoveryClosureReference.effect
    assert model.enqueue.__func__ is _CertificateReference.enqueue
    assert model.objective == "strategy_specific" and model.backup_key_slots == (0, 0)


@pytest.mark.parametrize("state,operations", [("Disabled", (ENABLE,)), ("PendingDeletion", (CANCEL, ENABLE))])
def test_one_physical_key_is_repaired_once_for_both_backups(state, operations):
    source = source_inputs(state=state)
    model = _SharedKeyCertificateReference(*source)
    world = next(iter(model.root[3]))
    assert len(world.frame.keys) == 1 and model.backup_key_slots == (0, 0)
    assert not any(model.runtime_ok(world.frame, alternative) for alternative in (0, 1))
    for operation in operations:
        event = Event(operation, 0, 0, 0, world.frame.keys[0])
        effects, unknown = model.effect(world, event, 0, 1)
        assert unknown is False and len(effects) == 1
        world = next(iter(effects))
    assert world.frame.keys == (0,)
    assert all(model.runtime_ok(world.frame, alternative) for alternative in (0, 1))
    assert len(dict(model.projection(world.frame, ("keys",)))["keys"]) == 1
    certificate = capture(source)
    repairs = [node["action"] for node in certificate["nodes"]
               if node["action"]["action"] in ("kms:CancelKeyDeletion", "kms:EnableKey")]
    assert len(repairs) == len(operations)
    assert len({repair["resource_id"] for repair in repairs}) == 1


def test_shared_common_failure_and_distinct_backup_deletion_bits():
    source = source_inputs()
    snapshot, _, _ = source
    snapshot["principals"][0]["identity_policies"] = [{"Statement": [{
        "Effect": "Allow", "Action": ["kms:DisableKey", "backup:DeleteRecoveryPoint"], "Resource": "*"}]}]
    next(resource for resource in snapshot["resources"] if resource["type"] == "backup_vault")["properties"].update(
        locked=False, lock_mode="none")
    model = _SharedKeyCertificateReference(*source)
    states = model.attack_states(next(iter(model.root[3])).frame)
    disabled = next(frame for frame in states if frame.keys == (1,))
    assert not any(model.runtime_ok(disabled, alternative) for alternative in (0, 1))
    left = next(frame for frame in states if frame.deleted == 1)
    right = next(frame for frame in states if frame.deleted == 2)
    assert (model.runtime_ok(left, 0), model.runtime_ok(left, 1)) == (False, True)
    assert (model.runtime_ok(right, 0), model.runtime_ok(right, 1)) == (True, False)


def test_hidden_shared_survivors_require_one_common_backup_choice():
    case = next(case for case in CASES if case["id"] == "backup-survivor-shared-visible0-d4")
    source = tuple(deepcopy(case[name]) for name in ("snapshot", "contract", "bounds"))
    source[2]["containment_timing"]["recovery_containment"] = "conservative"
    model = _SharedKeyCertificateReference(*source)
    assert model.solve() == "no_winning_strategy"
    mixed_entries = [token for _, token in model.phase_entries if len(token[3]) > 1]
    assert mixed_entries
    assert all(not any(action and action[1] == START for action in model.actions(1, token[3])) for token in mixed_entries)


def test_strategy_specific_prefix_guard_ignores_exhausted_attack_budget():
    source = source_inputs(state="Disabled", deny=True, attack_depth=0)
    model = _SharedKeyCertificateReference(*source)
    world = replace(next(iter(model.root[3])), attacks_left=0)
    assert model.safe(world.frame) is True
    enabled = replace(world.frame, keys=(0,))
    assert model.safe(enabled) is False
    denied = replace(enabled, denied=enabled.denied | 1)
    assert model.safe(denied) is True
    observed = 0, model.projection(world.frame, model.recovery_fields)
    token = 0, model.response_limit, 1, frozenset({world}), observed
    bad, successors = model.transition(token, (1, ENABLE, 0))
    assert bad is True and not successors
    assert model.rejected_unsafe_transitions > 0
    certificate = capture(source)
    assert any(node["action"]["action"] == "iam:PutRolePolicy" for node in certificate["nodes"])
    assert_shared_verified(verify_strategy_certificate(certificate, *source))


@pytest.fixture(scope="module")
def bundle():
    source = source_inputs(helper=True)
    return capture(source), source


@pytest.mark.parametrize("mutation", ["remove_branch", "invent_key", "invent_actor", "wrong_backup",
                                      "pending_running", "early_terminal", "wrong_key_state"])
def test_shared_selected_graph_mutations_are_rejected(bundle, mutation):
    certificate, source = deepcopy(bundle)
    if mutation == "remove_branch":
        next(node for node in certificate["nodes"] if len(node["branches"]) > 1)["branches"].pop()
    elif mutation == "invent_key":
        key_node = next(node for node in certificate["nodes"] if "keys" in node["observation"]["fields"])
        key_node["observation"]["fields"]["keys"].append(["invented-second-key", "Enabled"])
    elif mutation == "invent_actor":
        next(node for node in certificate["nodes"] if "actor" in node["action"])["action"]["actor"] = "invented-controller"
    elif mutation == "wrong_backup":
        next(node for node in certificate["nodes"] if node["action"]["action"] == "backup:StartRestoreJob")["action"]["resource_id"] = "invented-backup"
    elif mutation == "pending_running":
        next(node for node in certificate["nodes"] if node["action"] == {"action": "wait"})["observation"]["fields"]["application_validation"] = ["running"]
    elif mutation == "early_terminal":
        next(node for node in certificate["nodes"] if node["action"] == {"action": "wait"}).update(
            action={"action": "validated_terminal"}, branches=[])
    else:
        next(node for node in certificate["nodes"] if "keys" in node["observation"]["fields"])["observation"]["fields"]["keys"][0][1] = "Disabled"
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "invalid" and not result["verified"]


def mutate_source(certificate, source, mutation):
    snapshot, contract, bounds = source
    encrypted = [relation for relation in snapshot["relationships"] if relation["kind"] == "encrypted_by"]
    if mutation == "missing_mapping":
        snapshot["relationships"].remove(encrypted[0])
    elif mutation == "duplicate_mapping":
        snapshot["relationships"].append(deepcopy(encrypted[0]))
    elif mutation == "ambiguous_mapping":
        snapshot["relationships"].append({**encrypted[0], "target": "unobserved-key"})
    elif mutation == "malformed_mapping":
        encrypted[0]["target"] = None
    elif mutation == "dangling_alias":
        encrypted[1]["target"] = "invented-key-alias"
    elif mutation == "orphan_key":
        extra = deepcopy(next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key"))
        extra["id"] += "-unreferenced"
        snapshot["resources"].append(extra)
    elif mutation == "omitted_key_policy_authority":
        snapshot["principals"][1]["identity_policies"][0]["Statement"].append({
            "Effect": "Allow", "Action": "kms:PutKeyPolicy", "Resource": encrypted[0]["target"]})
    elif mutation == "protected_attacker_overlap":
        contract["compromised_principal_arn"] = contract["recovery_principal_arn"]
        bounds["containment_timing"]["initial_attacker_role_arns"] = [contract["recovery_principal_arn"]]
    elif mutation == "extra_relation":
        snapshot["relationships"].append({"source": contract["backup_ids"][0], "target": contract["workload_id"], "kind": "depends_on"})
    elif mutation == "conditional_policy":
        snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Condition"] = {"Bool": {"test": "true"}}
    else:
        contract["validation"]["required_actions"][0]["context"] = {"aws:RequestedRegion": contract["destination"]["region"]}
    certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in zip(
        ("snapshot", "contract", "bounds"), source)}


@pytest.mark.parametrize("mutation", ["missing_mapping", "duplicate_mapping", "ambiguous_mapping",
    "malformed_mapping", "dangling_alias", "orphan_key", "omitted_key_policy_authority",
    "protected_attacker_overlap", "extra_relation", "conditional_policy", "request_context"])
def test_rebound_unsupported_original_facts_are_never_projected_away(bundle, mutation):
    certificate, source = deepcopy(bundle)
    mutate_source(certificate, source, mutation)
    original = deepcopy((certificate, source))
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and not result["verified"], result
    assert not result["complete"]
    assert (certificate, source) == original


@pytest.mark.parametrize("mutation", ["missing_mapping", "duplicate_mapping", "ambiguous_mapping", "malformed_mapping"])
def test_topology_dispatch_refuses_ambiguity_before_distinct_fallback(bundle, mutation):
    certificate, source = deepcopy(bundle)
    mutate_source(certificate, source, mutation)
    with pytest.raises(UnsupportedFragment):
        _reference_type(source[0], source[1])


@pytest.mark.parametrize("design,slots", [("one", [0]), ("distinct", [0, 1])])
def test_existing_distinct_dispatch_and_metadata_stay_exact(design, slots):
    source = _shared_key_fixture(design)
    source[2]["strategy_certificate"] = True
    source[2]["containment_timing"]["recovery_containment"] = "strategy_specific"
    assert _reference_type(source[0], source[1]) is _CertificateReference
    result = verify_strategy_certificate(capture(source), *source)
    assert result["status"] == "verified"
    assert result["reference_fragment"] == "distinct_physical_keys"
    assert result["physical_key_count"] == result["backup_count"] == len(slots)
    assert result["backup_key_slots"] == slots


@pytest.mark.parametrize("limit,value", [("max_states", 1), ("max_nodes", 1), ("max_edges", 1),
                                       ("max_certificate_bytes", 1)])
def test_shared_reference_resource_caps_fail_unknown(bundle, limit, value):
    certificate, source = deepcopy(bundle)
    result = verify_strategy_certificate(certificate, *source, **{limit: value})
    assert result["status"] == "unknown" and not result["verified"]
