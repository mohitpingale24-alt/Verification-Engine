"""Production selected policies face independent replay and altered witnesses."""
from copy import deepcopy
import json

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.joint_recovery import _JointReference
from backend.validation.recovery_closure import _RecoveryClosureReference
from scripts.validate_strategy_certificates import (
    certificate_mutations, generated_certificate_cases, POSITIVE_FLAGS, PROVIDER_FLAGS)

CASES = list(generated_certificate_cases())


@pytest.fixture(scope="module")
def records():
    collected = {}
    for case in CASES:
        inputs = deepcopy(case["inputs"])
        original = canonical_sha256(inputs)
        result = analyze_inventory(**inputs)
        timed = result["strategy"]["timed_model"]
        assert timed["model_status"] == "winning_within_model", (case["id"], timed)
        certificate = timed["strategy_certificate"]["certificate"]
        assert isinstance(certificate, dict) and canonical_sha256(inputs) == original
        collected[case["id"]] = {"certificate": certificate, "inputs": inputs}
    return collected


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_production_selected_policy_independently_replays_every_branch(case, records):
    record = records[case["id"]]
    original = deepcopy(record)
    result = verify_strategy_certificate(record["certificate"], **record["inputs"])
    assert result["status"] == "verified" and result["supported"] and result["complete"], (case["id"], result)
    assert all(result[flag] is True for flag in POSITIVE_FLAGS)
    assert all(result[flag] is False for flag in PROVIDER_FLAGS)
    assert result["visited_nodes"] == len(record["certificate"]["nodes"])
    assert result["verified_edges"] == sum(len(node["branches"]) for node in record["certificate"]["nodes"])
    assert record == original


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_corrupted_graph_metadata_actions_bindings_and_permissions_are_rejected(case, records):
    record = records[case["id"]]
    original = deepcopy(record)
    mutations = list(certificate_mutations(record["certificate"], record["inputs"]))
    assert len(mutations) >= 22
    for mutation in mutations:
        result = verify_strategy_certificate(mutation["certificate"], **mutation["inputs"])
        assert result["status"] == "invalid", (case["id"], mutation["id"], result)
        assert all(result[flag] is False for flag in (*POSITIVE_FLAGS, *PROVIDER_FLAGS))
    assert record == original


def test_replay_never_solves_or_searches_for_a_replacement_policy(records, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Independent selected-policy replay must never synthesize")
    monkeypatch.setattr(_RecoveryClosureReference, "solve", forbidden)
    monkeypatch.setattr(_JointReference, "solve", forbidden)
    record = records["async-helper1-lag1-mixed1"]
    result = verify_strategy_certificate(record["certificate"], **record["inputs"])
    assert result["verified"], result


def test_async_and_stale_observation_cases_retain_all_genuine_opposing_branches(records):
    for identity in ("async-helper0-lag0-mixed0", "async-helper1-lag1-mixed1"):
        record = records[identity]
        nodes = record["certificate"]["nodes"]
        assert any(len(node["branches"]) > 1 for node in nodes)
        observations = [branch["observation"] for node in nodes for branch in node["branches"]]
        assert any(observation["fields"].get("restore_jobs", ["", ""])[1] == "RUNNING" for observation in observations)
    record = records["async-helper1-lag1-mixed1"]
    assert any(node["observation"]["observed_tick"] < node["elapsed_ticks"] for node in record["certificate"]["nodes"])


def test_node_order_and_identifiers_are_not_trusted_world_evidence(records):
    record = records[CASES[0]["id"]]
    certificate = deepcopy(record["certificate"])
    certificate["nodes"].reverse()
    renamed = {node["id"]: "controller-" + str(index) for index, node in enumerate(certificate["nodes"])}
    certificate["root_node_id"] = renamed[certificate["root_node_id"]]
    for node in certificate["nodes"]:
        node["id"] = renamed[node["id"]]
        for branch in node["branches"]:
            branch["target"] = renamed[branch["target"]]
    certificate["engine_version"] = "untrusted-producer-metadata"
    result = verify_strategy_certificate(json.loads(json.dumps(certificate)), **record["inputs"])
    assert result["verified"] and not result["certificate_authenticity_verified"]


def test_legitimate_rebinding_of_descriptive_input_is_not_producer_authentication(records):
    record = records[CASES[0]["id"]]
    inputs = deepcopy(record["inputs"])
    inputs["contract"]["validation"]["description"] = "A newly described unchanged application predicate"
    assert verify_strategy_certificate(record["certificate"], **inputs)["status"] == "invalid"
    certificate = deepcopy(record["certificate"])
    certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in inputs.items()}
    result = verify_strategy_certificate(certificate, **inputs)
    assert result["verified"] and result["certificate_authenticity_verified"] is False


def test_changed_recovery_permissions_fail_even_after_every_input_hash_is_recomputed(records):
    record = records["async-helper1-lag1-mixed1"]
    mutation = next(mutation for mutation in certificate_mutations(record["certificate"], record["inputs"])
                    if mutation["id"] == "rebind_inputs_after_removing_recovery_authority")
    assert mutation["certificate"]["inputs_sha256"] == {name: canonical_sha256(value) for name, value in mutation["inputs"].items()}
    result = verify_strategy_certificate(mutation["certificate"], **mutation["inputs"])
    assert result["status"] == "invalid"
    assert "recovery capability" in result["reason"]


@pytest.mark.parametrize("limit", [{"max_states": 1}, {"max_nodes": 1}, {"max_edges": 1},
                                    {"max_certificate_bytes": 1}, {"timeout_seconds": 1e-12}])
def test_independent_replay_resource_limits_cannot_become_verified(records, limit):
    record = records["async-helper1-lag1-mixed1"]
    result = verify_strategy_certificate(record["certificate"], **record["inputs"], **limit)
    assert result["status"] == "unknown" and result["complete"] is False
    assert all(result[flag] is False for flag in (*POSITIVE_FLAGS, *PROVIDER_FLAGS))


@pytest.mark.parametrize("change", ["conditional-policy", "nonempty-validation-context"])
def test_reference_scope_refusal_is_explicit_and_never_a_positive_certificate(records, change):
    record = records[CASES[0]["id"]]
    inputs, certificate = deepcopy(record["inputs"]), deepcopy(record["certificate"])
    if change == "conditional-policy":
        inputs["snapshot"]["principals"][0]["identity_policies"][0]["Statement"][0]["Condition"] = {"Bool": {"test": "true"}}
    else:
        inputs["contract"]["validation"]["required_actions"][0]["context"] = {"aws:RequestedRegion": inputs["contract"]["destination"]["region"]}
    certificate["inputs_sha256"] = {name: canonical_sha256(value) for name, value in inputs.items()}
    result = verify_strategy_certificate(certificate, **inputs)
    assert result["status"] == "unsupported" and not result["complete"]
    assert all(result[flag] is False for flag in (*POSITIVE_FLAGS, *PROVIDER_FLAGS))
