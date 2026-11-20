"""Immutable evidence qualification, distinct from schedule/execution approval."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json

import pytest

from backend.app import evidence_reviews
from backend.app.engine import analyze_inventory
from backend.app.evidence_reviews import qualify_evidence
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.joint_recovery import _joint_fixture


@pytest.fixture(scope="module")
def saved_inputs():
    snapshot, contract, bounds = _joint_fixture(2, True)
    bounds["strategy_certificate"] = True
    bounds["containment_timing"]["recovery_containment"] = "strategy_specific"
    captured = analyze_inventory(snapshot, contract, bounds)["strategy"]["timed_model"]["strategy_certificate"]
    assert captured["status"] == "available"
    # A durable JSON record, matching the application's saved certificates.
    certificate = json.loads(json.dumps(captured["certificate"]))
    assert verify_strategy_certificate(certificate, snapshot, contract, bounds)["status"] == "verified"
    return certificate, snapshot, contract, bounds


def review(saved_inputs, *, comparison=None, current=None, **kwargs):
    certificate, snapshot, contract, bounds = deepcopy(saved_inputs)
    params = {"saved_contract_version": 1, "current_contract_version": 1,
              "checked_at": datetime.fromisoformat(snapshot["collected_at"]) + timedelta(seconds=1),
              "max_snapshot_age_seconds": 60}
    params.update(kwargs)
    return qualify_evidence(certificate, snapshot, contract, bounds,
                            snapshot if comparison is None else comparison,
                            contract if current is None else current, **params)


def test_complete_independent_replay_and_exact_evidence_are_review_only(saved_inputs, monkeypatch):
    calls = []
    real = evidence_reviews.verify_strategy_certificate

    def observed(certificate, snapshot, contract, bounds, **limits):
        calls.append(deepcopy((certificate, snapshot, contract, bounds)))
        return real(certificate, snapshot, contract, bounds, **limits)

    monkeypatch.setattr(evidence_reviews, "verify_strategy_certificate", observed)
    original = deepcopy(saved_inputs)
    result = review(saved_inputs)
    assert result["status"] == "evidence_matches", result
    assert result["independent_verification"]["status"] == "verified"
    assert result["schema_version"] == 1 and result["reviewer_version"] == "1.0.0"
    assert result["review_only"] is True
    assert result["execution_authorized"] is False
    assert result["live_cloud_verified"] is result["provider_conformance_verified"] is False
    assert result["certificate_authenticity_verified"] is False
    assert result["freshness"]["status"] == "fresh"
    assert result["freshness"]["comparison_age_seconds"] == 1
    assert result["original_timing"]["original_window_elapsed"] is False
    assert result["drift"]["total_changes"] == 0
    assert len(calls) == 1 and calls[0] == original
    assert saved_inputs == original
    fingerprints = result["input_fingerprints"]
    assert fingerprints["baseline_snapshot"] == fingerprints["comparison_snapshot"] == canonical_sha256(original[1])
    assert fingerprints["frozen_contract"] == fingerprints["current_contract"] == canonical_sha256(original[2])
    assert fingerprints["bounds"] == canonical_sha256(original[3])
    assert fingerprints["certificate"] == canonical_sha256(original[0])


@pytest.mark.parametrize("age,maximum,expected", [(1, 1, "evidence_matches"), (2, 1, "reanalysis_required")])
def test_explicit_snapshot_age_boundary_is_inclusive(saved_inputs, age, maximum, expected):
    origin = datetime.fromisoformat(saved_inputs[1]["collected_at"])
    result = review(saved_inputs, checked_at=origin + timedelta(seconds=age), max_snapshot_age_seconds=maximum)
    assert result["status"] == expected
    assert result["freshness"]["status"] == ("fresh" if age <= maximum else "stale")
    assert ("comparison_stale" in result["reason_codes"]) is (age > maximum)


def test_timestamp_only_changes_require_reanalysis_and_preserve_original_clock(saved_inputs):
    changed = deepcopy(saved_inputs[1])
    origin = datetime.fromisoformat(changed["collected_at"])
    changed["collected_at"] = (origin + timedelta(seconds=1)).isoformat()
    result = review(saved_inputs, comparison=changed, checked_at=origin + timedelta(seconds=2))
    assert result["status"] == "reanalysis_required"
    assert "inventory_changed" in result["reason_codes"]
    assert result["freshness"]["comparison_age_seconds"] == 1
    assert result["original_timing"]["origin"] == origin.isoformat()
    assert result["original_timing"]["deadline_at"] == (origin + timedelta(seconds=8)).isoformat()
    assert result["drift"]["inventory_metadata"]["changed"] == ["collected_at"]
    assert result["independent_verification"]["status"] == "verified"


@pytest.mark.parametrize("which", ["comparison", "both"])
def test_future_collection_never_matches_even_with_established_drift(saved_inputs, which):
    certificate, original, contract, bounds = deepcopy(saved_inputs)
    checked_at = datetime.fromisoformat(original["collected_at"]) + timedelta(seconds=1)
    comparison = deepcopy(original)
    comparison["collected_at"] = (checked_at + timedelta(microseconds=1)).isoformat()
    if which == "both":
        original["collected_at"] = comparison["collected_at"]
        certificate["inputs_sha256"]["snapshot"] = canonical_sha256(original)
    result = qualify_evidence(certificate, original, contract, bounds, comparison, contract,
                              saved_contract_version=1, current_contract_version=1,
                              checked_at=checked_at, max_snapshot_age_seconds=10)
    assert result["status"] == "unknown"
    assert result["freshness"]["status"] == "future"
    assert "collection_in_future" in result["reason_codes"]


def test_older_comparison_cannot_match(saved_inputs):
    comparison = deepcopy(saved_inputs[1])
    comparison["collected_at"] = (datetime.fromisoformat(comparison["collected_at"]) - timedelta(seconds=1)).isoformat()
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "reanalysis_required"
    assert result["freshness"]["status"] == "older_than_baseline"
    assert "comparison_older_than_baseline" in result["reason_codes"]


@pytest.mark.parametrize("timestamp", [None, 1, "not-a-time", "2026-10-11", "2026-10-11T00:00:00", "99999-10-11T00:00:00+00:00"])
def test_malformed_and_naive_collection_times_are_unknown(saved_inputs, timestamp):
    comparison = deepcopy(saved_inputs[1])
    comparison["collected_at"] = timestamp
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "unknown" and "malformed_evidence" in result["reason_codes"]
    assert result["independent_verification"]["status"] == "verified"


@pytest.mark.parametrize("kwargs", [
    {"max_snapshot_age_seconds": 0}, {"max_snapshot_age_seconds": -1},
    {"max_snapshot_age_seconds": True}, {"max_snapshot_age_seconds": 1.0},
    {"checked_at": datetime(2026, 10, 11)}, {"checked_at": "2026-10-11T00:00:00Z"},
    {"saved_contract_version": True}, {"current_contract_version": 0},
    {"max_states": True}, {"max_changes": 0}, {"timeout_seconds": float("nan")},
])
def test_invalid_review_metadata_is_unknown_but_still_replays_original(saved_inputs, kwargs):
    result = review(saved_inputs, **kwargs)
    assert result["status"] == "unknown" and "malformed_evidence" in result["reason_codes"]
    assert result["independent_verification"] is not None


def mutate_key_policy(snapshot):
    key = next(record for record in snapshot["resources"] if record["type"] == "kms_key")
    key["properties"]["key_policy"]["Statement"][0]["Action"] = "kms:Decrypt"


def mutate_identity(snapshot):
    snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Action"] = "*"


def mutate_boundary(snapshot):
    snapshot["principals"][1]["permissions_boundary"] = {"Statement": []}


def mutate_session(snapshot):
    snapshot["principals"][1]["session_policies"].append({"Statement": []})


def mutate_trust(snapshot):
    snapshot["principals"][1]["trust_policy"]["Statement"].append({"Effect": "Deny", "Action": "*"})


def mutate_dependency(snapshot):
    snapshot["relationships"][0]["target"] = snapshot["resources"][0]["id"]


def mutate_gap(snapshot):
    snapshot["gaps"].append({"service": "inventory", "operation": "metadata", "message": "Incomplete evidence"})


@pytest.mark.parametrize("mutation,group", [
    (mutate_key_policy, "resources"), (mutate_identity, "principals"),
    (mutate_boundary, "principals"), (mutate_session, "principals"),
    (mutate_trust, "principals"), (mutate_dependency, "relationships"), (mutate_gap, "gaps"),
])
def test_security_and_dependency_drift_replays_original_inputs(saved_inputs, mutation, group, monkeypatch):
    comparison = deepcopy(saved_inputs[1])
    mutation(comparison)
    calls = []
    real = evidence_reviews.verify_strategy_certificate

    def observed(certificate, snapshot, contract, bounds, **limits):
        calls.append(deepcopy((snapshot, contract, bounds)))
        return real(certificate, snapshot, contract, bounds, **limits)

    monkeypatch.setattr(evidence_reviews, "verify_strategy_certificate", observed)
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "reanalysis_required"
    assert result["independent_verification"]["status"] == "verified"
    assert result["drift"][group]["total_changes"] > 0
    assert calls == [saved_inputs[1:]]


def test_resource_and_principal_addition_deletion_changes_count_identifiers(saved_inputs):
    comparison = deepcopy(saved_inputs[1])
    removed_resource = comparison["resources"].pop(0)["id"]
    added_resource = deepcopy(comparison["resources"][0])
    added_resource["id"] = "new-test-resource"
    comparison["resources"].append(added_resource)
    removed_principal = comparison["principals"].pop()["arn"]
    added_principal = deepcopy(comparison["principals"][0])
    added_principal["arn"] = "new-test-principal"
    comparison["principals"].append(added_principal)
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "reanalysis_required"
    assert result["drift"]["resources"]["added"] == ["new-test-resource"]
    assert result["drift"]["resources"]["removed"] == [removed_resource]
    assert result["drift"]["principals"]["added"] == ["new-test-principal"]
    assert result["drift"]["principals"]["removed"] == [removed_principal]


def test_relationship_and_gap_multisets_retain_duplicate_occurrences(saved_inputs):
    comparison = deepcopy(saved_inputs[1])
    comparison["relationships"].extend([deepcopy(comparison["relationships"][0])] * 3)
    gap = {"service": "inventory", "operation": "metadata", "message": "Private free-form message"}
    comparison["gaps"].extend([gap, deepcopy(gap)])
    result = review(saved_inputs, comparison=comparison)
    assert result["drift"]["relationships"]["counts"]["added"] == 3
    assert len(set(result["drift"]["relationships"]["added"])) == 1
    assert result["drift"]["gaps"]["counts"]["added"] == 2
    assert len(set(result["drift"]["gaps"]["added"])) == 1
    assert "Private free-form" not in json.dumps(result["drift"])


@pytest.mark.parametrize("group", ["resources", "principals", "relationships"])
def test_order_only_changes_are_full_input_drift(saved_inputs, group):
    comparison = deepcopy(saved_inputs[1])
    comparison[group].reverse()
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "reanalysis_required"
    assert group in result["drift"]["ordering_changed"]
    assert result["drift"][group]["total_changes"] == 0


@pytest.mark.parametrize("field", ["collector_version", "regions", "source"])
def test_top_level_metadata_and_unknown_fields_are_hash_bound(saved_inputs, field):
    comparison = deepcopy(saved_inputs[1])
    comparison[field] = ["different-region"] if field == "regions" else "changed metadata"
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "reanalysis_required"
    assert field in result["drift"]["inventory_metadata"]["added"] + result["drift"]["inventory_metadata"]["changed"]


@pytest.mark.parametrize("field,value", [("rpo_minutes", 59), ("name", "Changed contract"), ("new_field", {"nested": True})])
def test_full_contract_body_changes_require_reanalysis(saved_inputs, field, value):
    current = deepcopy(saved_inputs[2])
    current[field] = value
    result = review(saved_inputs, current=current)
    assert result["status"] == "reanalysis_required"
    assert "contract_changed" in result["reason_codes"]
    assert field in result["drift"]["contract"]["changed"] + result["drift"]["contract"]["added"]
    assert result["independent_verification"]["status"] == "verified"


def test_contract_version_change_even_with_identical_body_requires_reanalysis(saved_inputs):
    result = review(saved_inputs, current_contract_version=2)
    assert result["status"] == "reanalysis_required"
    assert result["reason_codes"] == ["contract_version_changed"]
    assert result["drift"]["contract"]["total_changes"] == 0


@pytest.mark.parametrize("seconds,elapsed", [(8, False), (8.000001, True)])
def test_original_deadline_is_inclusive_and_never_reset(saved_inputs, seconds, elapsed):
    origin = datetime.fromisoformat(saved_inputs[1]["collected_at"])
    result = review(saved_inputs, checked_at=origin + timedelta(seconds=seconds))
    assert result["original_timing"]["original_window_elapsed"] is elapsed
    assert result["status"] == ("reanalysis_required" if elapsed else "evidence_matches")
    assert ("original_deadline_elapsed" in result["reason_codes"]) is elapsed


def test_expired_session_window_requires_reanalysis_even_with_valid_certificate(saved_inputs):
    changed = list(deepcopy(saved_inputs))
    changed[3]["containment_timing"]["recovery"]["sessions_valid_through_tick"] = 5
    captured = analyze_inventory(*changed[1:])["strategy"]["timed_model"]["strategy_certificate"]
    assert captured["status"] == "available"
    changed[0] = json.loads(json.dumps(captured["certificate"]))
    origin = datetime.fromisoformat(changed[1]["collected_at"])
    at_end = review(tuple(changed), checked_at=origin + timedelta(seconds=5))
    after_end = review(tuple(changed), checked_at=origin + timedelta(seconds=5, microseconds=1))
    assert at_end["status"] == "evidence_matches"
    assert after_end["status"] == "reanalysis_required"
    assert "original_sessions_elapsed" in after_end["reason_codes"]
    assert "original_deadline_elapsed" not in after_end["reason_codes"]


def test_invalid_original_certificate_requires_reanalysis(saved_inputs):
    changed = list(deepcopy(saved_inputs))
    changed[0]["nodes"][0]["branches"] = []
    result = review(tuple(changed))
    assert result["status"] == "reanalysis_required"
    assert result["independent_verification"]["status"] == "invalid"
    assert "certificate_invalid" in result["reason_codes"]


def test_independent_resource_exhaustion_is_unknown_and_known_drift_still_reanalysis(saved_inputs):
    result = review(saved_inputs, max_states=1)
    assert result["status"] == "unknown"
    assert result["independent_verification"]["status"] == "unknown"
    comparison = deepcopy(saved_inputs[1])
    comparison["source"] = "new source declaration"
    changed = review(saved_inputs, comparison=comparison, max_states=1)
    assert changed["status"] == "reanalysis_required"
    assert "inventory_changed" in changed["reason_codes"]


def test_actual_unsupported_independent_fragment_is_unknown(saved_inputs):
    changed = list(deepcopy(saved_inputs))
    changed[2]["validation"]["required_actions"][0]["context"] = {"aws:RequestedRegion": changed[2]["destination"]["region"]}
    changed[0]["inputs_sha256"]["contract"] = canonical_sha256(changed[2])
    result = review(tuple(changed))
    assert result["status"] == "unknown"
    assert result["independent_verification"]["status"] == "unsupported"
    assert "certificate_unsupported" in result["reason_codes"]


@pytest.mark.parametrize("field,value", [("resources", {}), ("principals", [None]), ("relationships", [1]),
                                         ("gaps", [{"service": "missing fields"}])])
def test_malformed_inventory_collections_fail_unknown(saved_inputs, field, value):
    comparison = deepcopy(saved_inputs[1])
    comparison[field] = value
    assert review(saved_inputs, comparison=comparison)["status"] == "unknown"


@pytest.mark.parametrize("field", ["resources", "principals"])
def test_duplicate_resource_or_principal_identifiers_fail_unknown(saved_inputs, field):
    comparison = deepcopy(saved_inputs[1])
    comparison[field].append(deepcopy(comparison[field][0]))
    assert review(saved_inputs, comparison=comparison)["status"] == "unknown"


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), {1: "non-string key"}, {1, 2}])
def test_non_json_unknown_metadata_is_not_coerced_or_ignored(saved_inputs, bad_value):
    comparison = deepcopy(saved_inputs[1])
    comparison["unknown_metadata"] = bad_value
    assert review(saved_inputs, comparison=comparison)["status"] == "unknown"


def test_cyclic_metadata_returns_unknown_without_mutating_inputs(saved_inputs):
    comparison = deepcopy(saved_inputs[1])
    comparison["cycle"] = comparison
    result = review(saved_inputs, comparison=comparison)
    assert result["status"] == "unknown"
    assert comparison["cycle"] is comparison


def test_summary_has_global_bounded_disclosure_and_complete_counts(saved_inputs):
    comparison = deepcopy(saved_inputs[1])
    for index in range(40):
        record = deepcopy(comparison["resources"][0])
        record["id"] = "generated-resource-" + str(index)
        comparison["resources"].append(record)
    for index in range(30):
        principal = deepcopy(comparison["principals"][0])
        principal["arn"] = "generated-principal-" + str(index)
        comparison["principals"].append(principal)
    comparison["relationships"].extend([deepcopy(comparison["relationships"][0])] * 20)
    result = review(saved_inputs, comparison=comparison, max_changes=7)
    drift = result["drift"]
    assert result["status"] == "reanalysis_required"
    assert drift["total_changes"] == 90
    assert drift["reported_changes"] == 7 and drift["truncated"] is True
    assert drift["resources"]["counts"]["added"] == 40
    assert drift["principals"]["counts"]["added"] == 30
    assert drift["relationships"]["counts"]["added"] == 20
    assert sum(len(drift[group][kind]) for group in (
        "resources", "principals", "relationships", "gaps", "inventory_metadata", "contract")
        for kind in ("added", "removed", "changed")) == 7


def test_elapsed_total_review_budget_overrides_verified_and_drift(saved_inputs, monkeypatch):
    real = evidence_reviews.verify_strategy_certificate
    finished = False

    def slow(*args, **kwargs):
        nonlocal finished
        result = real(*args, **kwargs)
        finished = True
        return result

    monkeypatch.setattr(evidence_reviews, "verify_strategy_certificate", slow)
    monkeypatch.setattr(evidence_reviews, "monotonic", lambda: 100 if not finished else 103)
    comparison = deepcopy(saved_inputs[1])
    comparison["source"] = "changed source declaration"
    result = review(saved_inputs, comparison=comparison, timeout_seconds=2)
    assert result["independent_verification"]["status"] == "verified"
    assert result["status"] == "unknown"
    assert "review_budget_exhausted" in result["reason_codes"]


def test_no_forged_verified_flag_can_replace_complete_independent_result(saved_inputs, monkeypatch):
    monkeypatch.setattr(evidence_reviews, "verify_strategy_certificate", lambda *a, **kw: {"status": "verified", "verified": True})
    result = review(saved_inputs)
    assert result["status"] == "unknown" and "certificate_unknown" in result["reason_codes"]


def test_json_output_has_no_nonfinite_values_or_non_json_objects(saved_inputs):
    result = review(saved_inputs, checked_at=datetime.fromisoformat(saved_inputs[1]["collected_at"]).astimezone(
        timezone(timedelta(hours=5, minutes=30))))
    assert result["checked_at"].endswith("+00:00")
    assert json.loads(json.dumps(result, allow_nan=False)) == result
