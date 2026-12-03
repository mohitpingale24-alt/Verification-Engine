"""Persisted evidence reviews use server-held inputs and the server clock."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest
from sqlalchemy import select

from backend.app import main
from backend.app.database import Analysis, Audit
from backend.app.worker import Worker
from backend.tests.test_application import workspace
from backend.tests.test_certificate_application import saved_assessment
from backend.validation.certificates import canonical_sha256


def _instant(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _original_snapshot(client, saved):
    return client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]


def _clock(monkeypatch, snapshot, offset=0):
    instant = _instant(snapshot["collected_at"]) + timedelta(seconds=offset)
    monkeypatch.setattr(main, "evidence_review_time", lambda: instant)
    return instant


def _review(client, saved, comparison=None, age=60, **extra):
    body = {"comparison_snapshot_id": comparison or saved["snapshot_id"],
            "max_snapshot_age_seconds": age, **extra}
    return client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json=body)


def _import_comparison(client, snapshot):
    response = client.post("/api/inventories/import", json={
        "name": "Generated explicit evidence comparison", "payload": snapshot})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _export(client, saved, review):
    return client.get(f"/api/analyses/{saved['id']}/evidence-reviews/{review['id']}/export")


def _second_assessment(client, app, settings, saved):
    queued = client.post("/api/jobs/analyze", json={
        "contract_id": saved["contract_id"], "bounds": saved["bounds"]})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    return client.get(f"/api/analyses/{job['result_id']}").json()


def test_fresh_exact_evidence_is_replayed_persisted_and_exported(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, _ = workspace
    snapshot = _original_snapshot(client, saved)
    checked = _clock(monkeypatch, snapshot)
    clock_reads = []

    def server_clock():
        clock_reads.append(checked)
        return checked

    monkeypatch.setattr(main, "evidence_review_time", server_clock)
    from backend.app import evidence_reviews
    real_verify = evidence_reviews.verify_strategy_certificate
    calls = []

    def recording_verify(certificate, original, contract, bounds, **limits):
        calls.append(deepcopy((certificate, original, contract, bounds)))
        return real_verify(certificate, original, contract, bounds, **limits)

    monkeypatch.setattr(evidence_reviews, "verify_strategy_certificate", recording_verify)
    created = _review(client, saved, age=1)
    assert created.status_code == 201, created.text
    review = created.json()
    assert review["analysis_id"] == saved["id"]
    assert review["comparison_snapshot_id"] == saved["snapshot_id"]
    assert review["contract_version"] == saved["contract_version"]
    assert _instant(review["checked_at"]) == checked
    assert review["status"] == "evidence_matches"
    report = review["report"]
    assert report["independent_verification"]["status"] == "verified"
    assert report["freshness"]["status"] == "fresh"
    assert report["freshness"]["baseline_age_seconds"] == 0
    assert report["freshness"]["comparison_age_seconds"] == 0
    assert report["max_snapshot_age_seconds"] == 1
    assert report["original_timing"]["original_window_elapsed"] is False
    assert report["input_fingerprints"]["baseline_snapshot"] == canonical_sha256(snapshot)
    assert report["input_fingerprints"]["comparison_snapshot"] == canonical_sha256(snapshot)
    assert clock_reads == [checked]
    certificate = saved["result"]["strategy"]["timed_model"]["strategy_certificate"]["certificate"]
    assert calls == [(certificate, snapshot, saved["contract_snapshot"], saved["bounds"])]
    assert report["independent_verification"]["live_cloud_verified"] is False
    assert report["independent_verification"]["provider_conformance_verified"] is False
    assert report["independent_verification"]["certificate_authenticity_verified"] is False
    listing = client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()
    assert listing["items"] == [review]
    assert listing["has_more"] is False and listing["next_cursor"] is None
    download = _export(client, saved, review)
    assert download.status_code == 200
    assert "attachment" in download.headers["content-disposition"]
    exported = download.json()
    for key, value in review.items():
        assert exported[key] == value
    expected = exported["expected_inputs"]
    assert expected["certificate"] == certificate
    assert expected["original_snapshot"] == expected["comparison_snapshot"] == snapshot
    assert expected["frozen_contract"] == expected["current_contract"] == saved["contract_snapshot"]
    assert expected["bounds"] == saved["bounds"]
    assert _instant(expected["checked_at"]) == checked
    assert expected["max_snapshot_age_seconds"] == 1
    without_digest = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert exported["report_sha256"] == hashlib.sha256(
        json.dumps(without_digest, sort_keys=True).encode()).hexdigest()
    from backend.app.database import EvidenceReview
    with app.state.session_factory() as db:
        stored = db.get(EvidenceReview, review["id"])
        assert stored.report == report
        assert db.get(Analysis, saved["id"]).result == saved["result"]
        assert db.scalar(select(Audit).where(Audit.target_id == review["id"])) is not None


@pytest.mark.parametrize("offset,age,freshness,status", [
    (2, 1, "stale", "reanalysis_required"), (-1, 60, "future", "unknown"),
    (9, 60, "fresh", "reanalysis_required")])
def test_stale_future_or_elapsed_original_window_requires_reanalysis(
        workspace, monkeypatch, offset, age, freshness, status):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved), offset)
    response = _review(client, saved, age=age)
    assert response.status_code == 201, response.text
    review = response.json()
    assert review["status"] == status
    assert review["report"]["freshness"]["status"] == freshness
    assert review["report"]["independent_verification"]["status"] == "verified"
    if offset == 9:
        assert review["report"]["original_timing"]["original_window_elapsed"] is True


def test_age_threshold_is_explicit_and_inclusive_at_boundary(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved), 1)
    response = _review(client, saved, age=1)
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "evidence_matches"
    assert response.json()["report"]["freshness"]["baseline_age_seconds"] == 1


def test_new_collection_time_does_not_rebase_certificate_or_deadline(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _original_snapshot(client, saved)
    checked = _clock(monkeypatch, original, 1)
    comparison = deepcopy(original)
    comparison["collected_at"] = checked.isoformat()
    comparison_id = _import_comparison(client, comparison)
    response = _review(client, saved, comparison_id)
    assert response.status_code == 201, response.text
    review = response.json()
    assert review["status"] == "reanalysis_required"
    report = review["report"]
    assert report["freshness"]["status"] == "fresh"
    assert report["freshness"]["baseline_age_seconds"] == 1
    assert report["freshness"]["comparison_age_seconds"] == 0
    assert report["input_fingerprints"]["baseline_snapshot"] != report["input_fingerprints"]["comparison_snapshot"]
    assert _instant(report["original_timing"]["origin"]) == _instant(original["collected_at"])
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


@pytest.mark.parametrize("change", ["deleted_resource", "policy", "trust", "coverage", "relationship", "gap"])
def test_configuration_or_coverage_drift_is_never_ignored(workspace, monkeypatch, change):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _original_snapshot(client, saved)
    _clock(monkeypatch, original)
    comparison = deepcopy(original)
    if change == "deleted_resource":
        comparison["resources"].pop()
    elif change == "policy":
        comparison["principals"][0]["identity_policies"].append({
            "Statement": [{"Effect": "Allow", "Action": "kms:DisableKey", "Resource": "*"}]})
    elif change == "trust":
        comparison["principals"][0]["trust_policy"] = {
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "*"}}]}
    elif change == "coverage":
        comparison["principals"][0]["coverage"]["identity_policies_complete"] = False
    elif change == "relationship":
        comparison["relationships"].pop()
    else:
        comparison["gaps"].append({"service": "iam", "operation": "ListRolePolicies",
                                   "message": "Generated unknown policy coverage"})
    comparison_id = _import_comparison(client, comparison)
    response = _review(client, saved, comparison_id)
    assert response.status_code == 201, response.text
    review = response.json()
    assert review["status"] == "reanalysis_required"
    assert review["report"]["input_fingerprints"]["baseline_snapshot"] != review["report"]["input_fingerprints"]["comparison_snapshot"]
    assert review["report"]["independent_verification"]["status"] == "verified"


def test_contract_edits_do_not_rewrite_prior_review_history_or_exports(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    snapshot = _original_snapshot(client, saved)
    _clock(monkeypatch, snapshot)
    first_response = _review(client, saved)
    assert first_response.status_code == 201, first_response.text
    first = first_response.json()
    first_export = _export(client, saved, first).json()
    changed_contract = deepcopy(saved["contract_snapshot"])
    changed_contract["name"] += " revised"
    update = client.put(f"/api/contracts/{saved['contract_id']}", json=changed_contract,
                        headers={"If-Match": str(saved["contract_version"])})
    assert update.status_code == 200, update.text
    second_response = _review(client, saved)
    assert second_response.status_code == 201, second_response.text
    second = second_response.json()
    assert second["status"] == "reanalysis_required"
    assert second["contract_version"] == saved["contract_version"] + 1
    assert second["report"]["input_fingerprints"]["frozen_contract"] != second["report"]["input_fingerprints"]["current_contract"]
    assert _export(client, saved, first).json() == first_export
    second_export = _export(client, saved, second).json()
    assert second_export["expected_inputs"]["current_contract"] == changed_contract
    assert second_export["expected_inputs"]["frozen_contract"] == saved["contract_snapshot"]
    # Step 2a (P1): a contract update flags prior analyses stale by adding
    # exactly three summary keys (reassessment_needed / stale_as_of_run_id /
    # stale_reason) while leaving the analysis row — status, result,
    # contract snapshot — untouched, so the prior review history is
    # preserved apart from that deliberate staleness annotation.
    fetched = client.get(f"/api/analyses/{saved['id']}").json()
    assert fetched["summary"].pop("reassessment_needed") is True
    assert fetched["summary"].pop("stale_as_of_run_id") == f"contract-update:{saved['contract_id']}"
    assert fetched["summary"].pop("stale_reason") == (
        "The recovery contract was updated to a new version after "
        "this assessment; reassess before relying on this result.")
    assert fetched == saved


def test_contract_subject_is_frozen_before_replay_even_when_contract_changes_during_review(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    from backend.app import evidence_reviews
    from backend.app.database import RecoveryContract
    real_qualify = evidence_reviews.qualify_evidence

    def edit_during_review(*args, **kwargs):
        with app.state.session_factory() as db:
            contract = db.get(RecoveryContract, saved["contract_id"])
            changed = deepcopy(contract.body)
            changed["name"] += " changed during independent replay"
            contract.body = changed
            contract.name = changed["name"]
            contract.version += 1
            db.commit()
        return real_qualify(*args, **kwargs)

    monkeypatch.setattr(evidence_reviews, "qualify_evidence", edit_during_review)
    created = _review(client, saved)
    assert created.status_code == 201, created.text
    review = created.json()
    assert review["status"] == "evidence_matches"
    assert review["contract_version"] == saved["contract_version"]
    assert review["report"]["anchors"]["current_contract_version"] == saved["contract_version"]
    latest = client.get(f"/api/contracts/{saved['contract_id']}").json()
    assert latest["version"] == saved["contract_version"] + 1
    exported = _export(client, saved, review).json()
    assert exported["expected_inputs"]["current_contract"] == saved["contract_snapshot"]
    assert exported["expected_inputs"]["current_contract_version"] == saved["contract_version"]


def test_review_history_is_paginated_and_scoped_to_assessment(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, settings = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    reviews = []
    for age in (10, 20, 30):
        response = _review(client, saved, age=age)
        assert response.status_code == 201, response.text
        reviews.append(response.json())
    second = _second_assessment(client, app, settings, saved)
    other_response = _review(client, second)
    assert other_response.status_code == 201, other_response.text
    other_review = other_response.json()
    path = f"/api/analyses/{saved['id']}/evidence-reviews"
    page = client.get(path, params={"limit": 1}).json()
    collected = list(page["items"])
    first_cursor = page["next_cursor"]
    while page["next_cursor"]:
        page = client.get(path, params={"limit": 1, "cursor": page["next_cursor"]}).json()
        collected.extend(page["items"])
    assert {record["id"] for record in collected} == {record["id"] for record in reviews}
    assert len(collected) == 3
    assert other_review["id"] not in {record["id"] for record in collected}
    assert client.get(f"/api/analyses/{second['id']}/evidence-reviews", params={
        "limit": 1, "cursor": first_cursor}).status_code == 422
    assert _export(client, second, reviews[0]).status_code == 404
    assert _export(client, saved, other_review).status_code == 404
    for params in ({"limit": 0}, {"limit": 501}, {"cursor": "not-a-cursor"}):
        assert client.get(path, params=params).status_code == 422


def test_comparison_inventory_cannot_be_deleted_after_review(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    original = _original_snapshot(client, saved)
    _clock(monkeypatch, original)
    comparison_id = _import_comparison(client, original)
    created = _review(client, saved, comparison_id)
    assert created.status_code == 201, created.text
    assert client.delete(f"/api/inventories/{comparison_id}").status_code == 409
    assert _export(client, saved, created.json()).json()["expected_inputs"]["comparison_snapshot"] == original


def test_evidence_routes_require_session_csrf_and_existing_records(workspace, monkeypatch):
    client, _, _ = workspace
    path = "/api/analyses/missing/evidence-reviews"
    assert client.get(path).status_code == 401
    assert client.get(path + "/missing/export").status_code == 401
    body = {"comparison_snapshot_id": "missing", "max_snapshot_age_seconds": 60}
    assert client.post(path, json=body).status_code in {401, 403}
    saved = saved_assessment(workspace)
    _clock(monkeypatch, _original_snapshot(client, saved))
    token = client.headers.pop("X-CSRF-Token")
    assert _review(client, saved).status_code == 403
    client.headers["X-CSRF-Token"] = token
    assert client.get(path).status_code == 404
    assert client.get(path + "/missing/export").status_code == 404
    assert client.post(path, json=body).status_code == 404
    assert _review(client, saved, comparison="missing").status_code == 404
    assert client.get(f"/api/analyses/{saved['id']}/evidence-reviews/missing/export").status_code == 404


@pytest.mark.parametrize("bad_age", [True, False, 1.0, "60", 0, -1, 31_536_001, None])
def test_age_policy_requires_bounded_strict_positive_integer(workspace, monkeypatch, bad_age):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    assert _review(client, saved, age=bad_age).status_code == 422


@pytest.mark.parametrize("extra", [
    {"checked_at": "2026-10-17T00:00:00Z"}, {"current_contract": {}},
    {"status": "evidence_matches"}, {"report": {"verified": True}},
    {"certificate": {}}, {"expected_inputs": {}}])
def test_client_cannot_supply_clock_facts_or_claimed_review_result(workspace, monkeypatch, extra):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    assert _review(client, saved, **extra).status_code == 422
    path = f"/api/analyses/{saved['id']}/evidence-reviews"
    assert client.post(path, json={"comparison_snapshot_id": saved["snapshot_id"]}).status_code == 422
    assert client.post(path, json={"max_snapshot_age_seconds": 60}).status_code == 422
    assert client.get(path).json()["items"] == []


@pytest.mark.parametrize("requested,failing", [(False, False), (True, True)])
def test_unavailable_certificate_cannot_be_reviewed(workspace, monkeypatch, requested, failing):
    saved = saved_assessment(workspace, certificate=requested, failing=failing)
    client, _, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    assert _review(client, saved).status_code == 409


def test_unsupported_replay_cannot_qualify_even_when_original_inputs_match(workspace, monkeypatch):
    saved = saved_assessment(workspace, validation_context={"aws:SecureTransport": "true"})
    client, _, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    response = _review(client, saved)
    assert response.status_code == 201, response.text
    review = response.json()
    assert review["status"] == "unknown"
    assert review["report"]["independent_verification"]["status"] == "unsupported"


def test_saved_verification_flag_does_not_substitute_for_replay(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    with app.state.session_factory() as db:
        record = db.get(Analysis, saved["id"])
        changed = deepcopy(record.result)
        changed["strategy"]["timed_model"]["strategy_certificate"]["verification"] = {
            "status": "invalid", "verified": False}
        record.result = changed
        db.commit()
    response = _review(client, saved)
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "evidence_matches"
    assert response.json()["report"]["independent_verification"]["status"] == "verified"
    current = client.get(f"/api/analyses/{saved['id']}").json()
    assert current["result"]["strategy"]["timed_model"]["strategy_certificate"]["verification"] == {
        "status": "invalid", "verified": False}


def test_false_saved_verified_flag_cannot_hide_invalid_certificate(workspace, monkeypatch):
    saved = saved_assessment(workspace)
    client, app, _ = workspace
    _clock(monkeypatch, _original_snapshot(client, saved))
    with app.state.session_factory() as db:
        record = db.get(Analysis, saved["id"])
        changed = deepcopy(record.result)
        envelope = changed["strategy"]["timed_model"]["strategy_certificate"]
        assert envelope["verification"]["verified"]
        envelope["certificate"]["nodes"][0]["branches"] = []
        record.result = changed
        db.commit()
    response = _review(client, saved)
    assert response.status_code == 201, response.text
    review = response.json()
    assert review["status"] != "evidence_matches"
    assert review["report"]["independent_verification"]["status"] == "invalid"
