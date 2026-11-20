from copy import deepcopy

import pytest

from backend.tests.test_requalification import fixture, oracle
from backend.validation.certificates import _CertificateReference, verify_strategy_certificate
from backend.validation.requalification import ModelRequalificationSession


def test_reuse_skips_actual_transitions_and_rebinds_candidate(monkeypatch):
    source, certificate = fixture(alternatives=2, lag=1, delay=1)
    original = _CertificateReference.transition
    calls = []

    def count(model, token, action):
        calls.append(action)
        return original(model, token, action)

    monkeypatch.setattr(_CertificateReference, "transition", count)
    session = ModelRequalificationSession(certificate, *source, dependency_mode="branch_dependencies")
    assert session.baseline_result["verified"] and calls
    calls.clear()
    changed = deepcopy(source)
    changed[1]["name"] = "Revised label"
    result = session.requalify(*changed)
    assert result["status"] == "verified"
    assert not calls
    assert result["branch_replay"] == {
        "reused_nodes": len(certificate["nodes"]), "recomputed_nodes": 0,
        "reused_edges": sum(len(node["branches"]) for node in certificate["nodes"]), "recomputed_edges": 0,
    }
    assert verify_strategy_certificate(result["candidate_certificate"], *changed)["verified"]
    assert calls


@pytest.mark.parametrize("mutation", ["unused_delay", "new_failure", "missing_completion",
                                     "removed_permissions", "deleted_relationship", "invalid_outcomes",
                                     "changed_initial_state"])
def test_changed_models_agree_with_complete_replay(mutation):
    source, certificate = fixture(alternatives=2, lag=1, delay=1)
    snapshot, _, bounds = changed = deepcopy(source)
    timing = bounds["containment_timing"]
    recovery = timing["recovery"]
    if mutation == "unused_delay":
        recovery["operation_delays"]["kms:EnableKey"]["max_ticks"] += 1
    elif mutation == "new_failure":
        recovery["validation_outcomes"].append("failed")
    elif mutation == "missing_completion":
        recovery["operation_delays"].pop("backup:WaitForRestoreCompletion")
    elif mutation == "removed_permissions":
        snapshot["principals"][1]["identity_policies"] = []
    elif mutation == "deleted_relationship":
        snapshot["relationships"].pop()
    elif mutation == "changed_initial_state":
        key = next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")
        key["properties"]["state"] = "Disabled"
    else:
        recovery["validation_outcomes"] = [17]

    session = ModelRequalificationSession(certificate, *source, dependency_mode="branch_dependencies")
    result, expected = session.requalify(*changed), oracle(certificate, changed)
    assert result["status"] == expected["status"]
    assert result["model_policy_verified"] == expected["verified"]
    assert (result["candidate_certificate"] is not None) == expected["verified"]
    if mutation == "unused_delay":
        assert expected["verified"]
        assert result["branch_replay"]["reused_nodes"] > 0
        assert result["branch_replay"]["recomputed_nodes"] > 0
    elif mutation == "new_failure":
        assert expected["status"] == "invalid"
        assert result["branch_replay"]["reused_edges"] > 0
        assert result["branch_replay"]["recomputed_nodes"] > 0
    elif mutation == "changed_initial_state":
        assert expected["status"] == "invalid"
        assert result["branch_replay"]["reused_nodes"] == 0
    assert session.requalify(*source)["branch_replay"]["recomputed_nodes"] == 0


def test_damaged_baseline_and_clock_change_cannot_reuse_branches():
    source, certificate = fixture(delay=1)
    session = ModelRequalificationSession(certificate, *source, dependency_mode="branch_dependencies")
    changed = deepcopy(source)
    changed[2]["containment_timing"]["recovery"]["deadline_ticks"] += 1
    assert session.requalify(*changed)["status"] == "reanalysis_required"
    next(node for node in certificate["nodes"] if node["branches"])["branches"].pop()
    corrupt = ModelRequalificationSession(certificate, *source, dependency_mode="branch_dependencies")
    result = corrupt.requalify(*source)
    assert result["status"] == "baseline_unverified"
    assert result["candidate_certificate"] is None
    assert result["branch_replay"]["reused_nodes"] == 0


def test_implementation_replacement_falls_back_to_replay(monkeypatch):
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source, dependency_mode="branch_dependencies")
    original = _CertificateReference.transition

    def equivalent(model, token, action):
        return original(model, token, action)

    monkeypatch.setattr(_CertificateReference, "transition", equivalent)
    result = session.requalify(*source)
    assert result["status"] == "verified"
    assert result["branch_replay"]["reused_nodes"] == 0
    assert result["branch_replay"]["recomputed_nodes"] == len(certificate["nodes"])
