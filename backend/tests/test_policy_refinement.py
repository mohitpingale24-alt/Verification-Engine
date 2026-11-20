"""Whole selected policies against a separate committed-time interpreter."""
import ast
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation import policy_kernel as kernel
from scripts.validate_policy_refinement import bindings, compare, configurations, inputs, omission_cases


CONFIGS = list(configurations())


@pytest.fixture(scope="module")
def policies():
    results = []
    for config in CONFIGS:
        source, spec = inputs(config)
        model = analyze_inventory(**source)["strategy"]["timed_model"]
        assert model["model_status"] == "winning_within_model"
        results.append((source, spec, model["strategy_certificate"]["certificate"]))
    return results


@pytest.mark.parametrize("index", range(8))
def test_every_selected_branch_agrees_with_both_independent_replays(policies, index):
    source, spec, certificate = policies[index]
    result = compare(certificate, source, spec)
    assert result["agreed"] and result["independent"]["status"] == "verified", result
    assert result["independent"]["visited_nodes"] == len(certificate["nodes"])
    assert result["independent"]["terminals"] > 0
    if spec.delay:
        assert result["independent"]["max_committed_belief"] > 1
        assert any(branch["observation"]["observed_tick"] < node["elapsed_ticks"] + 1
                   for node in certificate["nodes"] if node["action"]["action"] != "enter_recovery"
                   for branch in node["branches"])


@pytest.mark.parametrize("index", range(8))
@pytest.mark.parametrize("mutation", ("branch", "action", "budget", "terminal"))
def test_both_replays_reject_corrupt_complete_policy(policies, index, mutation):
    source, spec, certificate = policies[index]
    damaged = deepcopy(certificate)
    if mutation == "branch":
        next(node for node in damaged["nodes"] if node["branches"])["branches"].pop()
    elif mutation == "action":
        next(node for node in damaged["nodes"] if node["action"]["action"] == "iam:PutRolePolicy")["action"] = {"action": "wait"}
    elif mutation == "budget":
        damaged["nodes"][-1]["response_actions_remaining"] += 1
    else:
        damaged["nodes"][0]["action"] = {"action": "validated_terminal"}
    result = compare(damaged, source, spec)
    assert result["agreed"] and result["independent"]["status"] == "invalid", result


@pytest.mark.parametrize("case", list(omission_cases()), ids=lambda case: case[0])
def test_false_approval_from_omitting_a_semantic_dependency_is_detected(case):
    name, source, actual, weak, certificate = case
    assert kernel.check(certificate, weak, bindings(source))["status"] == "verified"
    result = compare(certificate, source, actual)
    assert result["independent"]["status"] == "invalid", result
    if name == "shared_key":
        # The older checker excludes an unused physical key. Its unsupported
        # result is neither agreement nor evidence of detecting this mistake.
        assert result["existing_replay"]["status"] == "unsupported"
        assert result["existing_replay"]["reason"] == "Every original resource/relationship must belong to the validated slices"
        assert result["independent"]["reason"] == "backup is not uniformly usable"
        assert not result["agreed"]
    else:
        assert result["agreed"] and result["existing_replay"]["status"] == "invalid"


def small_spec(**changes):
    return replace(kernel.Spec(("key",), ("parent", "child"), "responder", "app", ("b0", "b1"), (0, 0)), **changes)


def recovery_token(spec, frame, *, tick=2, budget=3, pending=(), observed=None):
    world = kernel.World(frame, 0, pending, (frame,))
    obs = observed or {"observed_tick": tick, "fields": kernel.observation(spec, frame, 1)}
    return tick, budget, 1, frozenset({world}), kernel.obs_key(obs)


@pytest.mark.parametrize("delay", (0, 1))
def test_repair_cannot_reopen_child_authority_even_with_spent_attack_budget(delay):
    spec = small_spec(delay=delay)
    frame = kernel.Frame((False,), held=3, denied=1)
    token = recovery_token(spec, frame)
    assert not kernel.attacks(spec, frame)
    with pytest.raises(kernel.InvalidPolicy, match="reopens attacker authority"):
        kernel.advance(spec, token, {"actor": "responder", "action": "kms:EnableKey", "resource_id": "key"})


def test_denying_parent_does_not_revoke_child_session():
    spec = small_spec(held=3)
    children, terminal = kernel.advance(spec, kernel.root(spec),
        {"actor": "responder", "action": "iam:PutRolePolicy", "resource_id": "parent"})
    assert not terminal
    frames = {w.frame for token in children.values() for w in token[3]}
    assert all(f.held == 3 and f.denied == 1 for f in frames)
    assert {f.keys for f in frames} == {(True,), (False,)}


def test_retained_history_and_budget_survive_handoff():
    spec = small_spec(lag=1)
    frame = kernel.Frame((True,), held=3, denied=3)
    older = replace(frame, denied=1)
    world = kernel.World(frame, 0, history=(older, frame))
    observation = kernel.obs_key({"observed_tick": 1, "fields": kernel.observation(spec, older, 0)})
    token = 2, 6, 0, frozenset({world}), observation
    successors, _ = kernel.advance(spec, token, {"action": "enter_recovery"})
    after = successors[observation]
    assert after[:2] == token[:2] and after[2] == 1 and after[3:] == token[3:]


def test_terminal_requires_observed_completion_and_original_deadline():
    spec = small_spec()
    frame = kernel.Frame((True,), held=3, denied=3, job=0, status="COMPLETED", validation="passed")
    at_deadline = recovery_token(spec, frame, tick=spec.deadline)
    assert kernel.advance(spec, at_deadline, {"action": "validated_terminal"}) == ({}, True)
    stale = {"observed_tick": 0, "fields": kernel.observation(spec, replace(frame, validation="not_started"), 1)}
    for token in (recovery_token(spec, frame, observed=stale), recovery_token(spec, frame, tick=spec.deadline + 1)):
        with pytest.raises(kernel.InvalidPolicy, match="terminal"):
            kernel.advance(spec, token, {"action": "validated_terminal"})


def test_handoff_requires_drained_effects_even_when_currently_safe():
    spec = small_spec()
    frame = kernel.Frame((True,), held=1, denied=1)
    token = recovery_token(spec, frame, pending=(("deny", 1, 3),))
    token = token[:2] + (0,) + token[3:]
    with pytest.raises(kernel.InvalidPolicy, match="undrained"):
        kernel.advance(spec, token, {"action": "enter_recovery"})


@pytest.mark.parametrize("mutation", ("binding", "schema", "duplicate", "unreachable", "malformed_action"))
def test_policy_structure_and_binding_fail_closed(policies, mutation):
    source, spec, certificate = policies[0]
    bad = deepcopy(certificate)
    if mutation == "binding":
        bad["inputs_sha256"]["snapshot"] = "wrong"
    elif mutation == "schema":
        bad["kind"] = "not-a-policy"
    elif mutation == "duplicate":
        bad["nodes"].append(deepcopy(bad["nodes"][0]))
    elif mutation == "unreachable":
        extra = deepcopy(bad["nodes"][-1])
        extra["id"] = "unreachable"
        bad["nodes"].append(extra)
    else:
        bad["nodes"][0]["action"] = []
    assert kernel.check(bad, spec, bindings(source))["status"] == "invalid"


def test_semantic_kernel_imports_no_engine_or_other_reference():
    tree = ast.parse(Path(kernel.__file__).read_text())
    modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    modules |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert modules == {"dataclasses", "collections", "json"}
