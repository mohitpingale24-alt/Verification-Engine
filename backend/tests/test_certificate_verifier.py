"""Selected-policy replay tests; fixtures issue a fixed controller, never solve."""
import ast
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path

import pytest

from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.joint_recovery import (
    _JointReference, _joint_fixture, ASSUME, CANCEL, DENY, ENABLE, START, VALIDATE,
    EVENT_OPERATIONS)
from backend.validation.recovery_closure import _RecoveryClosureReference, generated_recovery_closure_cases


PRODUCTION_CASES = [(case, objective) for case in generated_recovery_closure_cases()
                    for objective in ("conservative", "strategy_specific")
                    if case["comparable"] and case["hand_checked_statuses"][objective] == "winning_within_model"]


def inputs(*, alternatives=1, helper=False, objective="strategy_specific", lag=0, delay=0):
    snapshot, contract, bounds = _joint_fixture(alternatives, helper)
    bounds["containment_timing"]["recovery_containment"] = objective
    bounds["containment_timing"]["observation_lag_ticks"] = lag
    bounds["strategy_certificate"] = True
    bounds["containment_timing"]["recovery"]["deadline_ticks"] = 12
    if delay:
        interval = {"min_ticks": 0, "max_ticks": delay}
        bounds["containment_timing"]["operation_delays"]["iam:PutRolePolicy"] = deepcopy(interval)
        for operation in ("sts:AssumeRole", "kms:EnableKey", "kms:CancelKeyDeletion", "backup:StartRestoreJob", "backup:WaitForRestoreCompletion"):
            bounds["containment_timing"]["recovery"]["operation_delays"][operation] = deepcopy(interval)
    return snapshot, contract, bounds


def handcrafted_certificate(snapshot, contract, bounds):
    """A prescribed deny/repair/restore/check controller, not policy search.

    Use independent transitions to enumerate every opposing response to this
    fixed controller.  There is no backward selection, solve call or winning
    strategy synthesis in this fixture or in the verifier.
    """
    model = _RecoveryClosureReference(snapshot, contract, bounds)
    nodes = []
    identities = {}
    queue = []

    def name(token):
        if token not in identities:
            identities[token] = "opaque-selected-node-" + str(len(identities))
            queue.append(token)
        return identities[token]

    def observation(token):
        tick, visible = token[4]
        return json.loads(json.dumps({"observed_tick": tick, "fields": dict(visible)}))

    root_id = name(model.root)
    while queue:
        token = queue.pop(0)
        tick, actions, phase, belief, obs = token
        node = {"id": identities[token], "phase": ("containment", "recovery")[phase],
                "elapsed_ticks": tick, "response_actions_remaining": actions,
                "observation": observation(token), "action": None, "branches": []}
        if phase == 1 and model.terminal_recovery(token):
            node["action"] = {"action": "validated_terminal"}
            nodes.append(node)
            continue
        if phase == 0 and model.contained(belief):
            node["action"] = {"action": "enter_recovery"}
            children = {(tick, actions, 1, frozenset(replace(world, attacks_left=0) for world in belief), obs)}
        else:
            available = model.actions(phase, belief) if actions else [None]
            # The one hand-written controller always denies first, waits for
            # queued events, then acquires its helper, repairs, restores, and
            # validates. All keys here are recoverable, so no strategy choice
            # or search is needed to construct these positive fixtures.
            priorities = (DENY,) if phase == 0 else (ASSUME, CANCEL, ENABLE, START, VALIDATE)
            action = next((action for kind in priorities for action in available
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
            assert bad is False and children, (tick, node["action"], bad)
            assert tick < 16, "The prescribed fixture controller should finish"
        node["branches"] = [{"observation": observation(child), "target": name(child)}
                            for child in sorted(children, key=repr)]
        nodes.append(node)
    return {"schema_version": 1, "kind": "cloudsentinel_joint_strategy", "engine_version": "untrusted-producer",
            "inputs_sha256": {key: canonical_sha256(value) for key, value in
                              (("snapshot", snapshot), ("contract", contract), ("bounds", bounds))},
            "root_node_id": root_id, "nodes": nodes}


@pytest.mark.parametrize("alternatives,helper,objective,lag,delay", [
    (1, False, "strategy_specific", 0, 0),
    (2, False, "strategy_specific", 1, 0),
    (1, True, "strategy_specific", 0, 0),
    (2, True, "conservative", 0, 0),
    (1, False, "strategy_specific", 0, 1),
])
def test_supplied_controller_replays_without_synthesis(monkeypatch, alternatives, helper, objective, lag, delay):
    source = inputs(alternatives=alternatives, helper=helper, objective=objective, lag=lag, delay=delay)
    certificate = handcrafted_certificate(*source)
    original = deepcopy((certificate, source))

    def forbidden(*args, **kwargs):
        raise AssertionError("Certificate verification may not synthesize a policy")

    monkeypatch.setattr(_RecoveryClosureReference, "solve", forbidden)
    monkeypatch.setattr(_JointReference, "solve", forbidden)
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "verified", result
    assert result["complete"] and result["supported"] and result["model_policy_verified"]
    assert result["model_recovery_strategy_verified"] and result["model_overall_restore_deadline_verified"]
    assert result["validated_terminals"] > 0 and result["visited_nodes"] == len(certificate["nodes"])
    assert not result["live_cloud_verified"] and not result["provider_conformance_verified"]
    assert not result["certificate_authenticity_verified"]
    assert (certificate, source) == original


def test_producer_version_is_metadata_and_node_ids_are_opaque():
    source = inputs()
    certificate = handcrafted_certificate(*source)
    certificate["engine_version"] = "untrusted-signed-by-nobody"
    renamed = {node["id"]: "producer-arbitrary-id-" + str(index) for index, node in enumerate(certificate["nodes"])}
    certificate["root_node_id"] = renamed[certificate["root_node_id"]]
    for node in certificate["nodes"]:
        node["id"] = renamed[node["id"]]
        for branch in node["branches"]:
            branch["target"] = renamed[branch["target"]]
    assert verify_strategy_certificate(certificate, *source)["status"] == "verified"


@pytest.mark.parametrize("case,objective", PRODUCTION_CASES,
                         ids=[case["id"] + "/" + objective for case, objective in PRODUCTION_CASES])
def test_actual_production_selected_policy_replays_independently(monkeypatch, case, objective):
    from backend.app.engine import analyze_inventory

    source = deepcopy({key: case[key] for key in ("snapshot", "contract", "bounds")})
    source["bounds"]["strategy_certificate"] = True
    source["bounds"]["containment_timing"]["recovery_containment"] = objective
    original = deepcopy(source)
    timed = analyze_inventory(**source)["strategy"]["timed_model"]
    assert timed["model_status"] == "winning_within_model"
    capture = timed["strategy_certificate"]
    assert capture["status"] == "available" and capture["capture_complete"]

    def forbidden(*args, **kwargs):
        raise AssertionError("Independent selected-policy replay may not invoke policy synthesis")

    monkeypatch.setattr(_JointReference, "solve", forbidden)
    monkeypatch.setattr(_RecoveryClosureReference, "solve", forbidden)
    result = verify_strategy_certificate(capture["certificate"], **source)
    assert result["status"] == "verified", (case["id"], objective, result)
    assert result["certificate_sha256"] == capture["certificate_sha256"]
    assert result["visited_nodes"] == capture["node_count"]
    assert result["verified_edges"] == capture["edge_count"]
    assert source == original


@pytest.mark.parametrize("helper,lag,delay", [(True, 0, 0), (True, 0, 1), (False, 1, 1)])
def test_actual_production_optional_helper_and_delayed_observations(helper, lag, delay):
    from backend.app.engine import analyze_inventory

    source = inputs(helper=helper, lag=lag, delay=delay)
    result = analyze_inventory(*source)
    capture = result["strategy"]["timed_model"]["strategy_certificate"]
    assert capture["status"] == "available", capture
    actual = verify_strategy_certificate(capture["certificate"], *source)
    assert actual["status"] == "verified", actual


@pytest.mark.parametrize("changed_input", ["snapshot", "contract", "bounds"])
def test_external_input_binding_rejects_changed_expected_input(changed_input):
    source = inputs()
    certificate = handcrafted_certificate(*source)
    changed = list(deepcopy(source))
    index = ("snapshot", "contract", "bounds").index(changed_input)
    changed[index]["externally_changed"] = "Input changed after synthesis"
    result = verify_strategy_certificate(certificate, *changed)
    assert result["status"] == "invalid" and "bind" in result["reason"]


@pytest.mark.parametrize("field,value", [("max_nodes", 1), ("max_edges", 1),
                                         ("max_certificate_bytes", 1), ("max_states", 1),
                                         ("timeout_seconds", 0.000001)])
def test_local_verifier_exhaustion_is_unknown(field, value):
    source = inputs()
    certificate = handcrafted_certificate(*source)
    result = verify_strategy_certificate(certificate, *source, **{field: value})
    assert result["status"] == "unknown" and result["complete"] is False
    assert not result["verified"] and not result["model_policy_verified"]


@pytest.mark.parametrize("field,value", [("max_nodes", True), ("max_edges", 0), ("max_states", -1),
                                         ("max_certificate_bytes", "large"), ("timeout_seconds", float("inf")),
                                         ("timeout_seconds", True), ("timeout_seconds", 0)])
def test_invalid_verifier_limits_fail_closed(field, value):
    source = inputs()
    result = verify_strategy_certificate(handcrafted_certificate(*source), *source, **{field: value})
    assert result["status"] == "invalid" and not result["verified"]


def test_nonempty_validation_context_is_explicitly_unsupported():
    source = inputs()
    certificate = handcrafted_certificate(*source)
    source[1]["validation"]["required_actions"][0]["context"] = {"aws:RequestedRegion": source[1]["destination"]["region"]}
    certificate["inputs_sha256"]["contract"] = canonical_sha256(source[1])
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported"
    assert not result["verified"] and not result["complete"]


def test_source_policy_outside_reference_fragment_is_refused():
    source = inputs()
    certificate = handcrafted_certificate(*source)
    source[0]["principals"][0]["identity_policies"][0]["Statement"][0]["Condition"] = {"Bool": {"aws:SecureTransport": "true"}}
    certificate["inputs_sha256"]["snapshot"] = canonical_sha256(source[0])
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and not result["verified"]


@pytest.mark.parametrize("field,value", [("max_states", True), ("max_states", 0), ("timeout_seconds", 0),
                                         ("timeout_seconds", True)])
def test_invalid_external_resource_limits_cannot_be_hidden_by_local_override(field, value):
    source = inputs()
    certificate = handcrafted_certificate(*source)
    source[2][field] = value
    certificate["inputs_sha256"]["bounds"] = canonical_sha256(source[2])
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and not result["verified"]


def test_unknown_externally_pinned_bound_is_not_silently_ignored():
    source = inputs()
    certificate = handcrafted_certificate(*source)
    source[2]["future_game_semantics"] = {"attacker_moves_during_recovery": True}
    certificate["inputs_sha256"]["bounds"] = canonical_sha256(source[2])
    result = verify_strategy_certificate(certificate, *source)
    assert result["status"] == "unsupported" and not result["verified"]


@pytest.mark.parametrize("certificate", [None, [], {}, True, "{}", {"schema_version": float("nan")}])
def test_malformed_certificates_return_structured_refusal(certificate):
    result = verify_strategy_certificate(certificate, *inputs())
    assert result["status"] == "invalid" and not result["verified"]
    assert result["live_cloud_verified"] is False


def test_transitive_reference_imports_do_not_use_production_engine_or_schemas():
    root = Path(__file__).resolve().parents[1] / "validation"
    pending = ["certificates"]
    checked = set()
    while pending:
        module = pending.pop()
        if module in checked:
            continue
        checked.add(module)
        tree = ast.parse((root / (module + ".py")).read_text())
        for item in ast.walk(tree):
            if isinstance(item, ast.Import):
                assert not any("app" in alias.name.split(".") for alias in item.names)
            if isinstance(item, ast.ImportFrom):
                assert not item.module or "app" not in item.module.split(".")
                assert item.level <= 1
                if item.level == 1:
                    pending.append(item.module)
    assert {"certificates", "recovery_closure", "joint_recovery", "reference"} <= checked
