"""Shared physical-key certificates cross the real saved-evidence boundary.

Generated inventories exist only in isolated test workspaces. Replaying a
certificate never establishes live provider behavior or execution authority.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest
from sqlalchemy import select

from backend.app import main
from backend.app.database import Analysis, EvidenceReview
from backend.app.worker import Worker
from backend.tests.test_application import sign_in, workspace
from backend.validation.certificates import canonical_sha256
from backend.validation.shared_key_recovery import _shared_key_fixture, generated_shared_key_recovery_cases


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts/verify_strategy_certificate.py"


def _save_shared(workspace, *, mode="strategy_specific", state="Disabled", helper=False,
                 validation_delay=(0, 2), lag=1, case_id=None):
    client, app, settings = workspace
    sign_in(client)
    if case_id:
        case = next(case for case in generated_shared_key_recovery_cases() if case["id"] == case_id)
        snapshot, contract, bounds = (deepcopy(case[name]) for name in ("snapshot", "contract", "bounds"))
    else:
        snapshot, contract, bounds = _shared_key_fixture("shared", helper)
        next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = state
        profile = bounds["containment_timing"]
        profile["observation_lag_ticks"] = lag
        profile["recovery"].update(deadline_ticks=12, sessions_valid_through_tick=12)
        profile["recovery"]["operation_delays"]["application:Validate"] = {
            "min_ticks": validation_delay[0], "max_ticks": validation_delay[1]}
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Generated shared-key certificate integration", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    bounds.update(strategy_certificate=True, max_states=20000, timeout_seconds=10)
    bounds["containment_timing"]["recovery_containment"] = mode
    queued = client.post("/api/jobs/analyze", json={"contract_id": created.json()["id"], "bounds": bounds})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    response = client.get(f"/api/analyses/{job['result_id']}")
    assert response.status_code == 200, response.text
    return response.json()


def _timed(saved):
    return saved["result"]["strategy"]["timed_model"]


def _model_only_verified(verification):
    assert verification["status"] == "verified", verification
    for field in ("verified", "complete", "supported", "model_policy_verified",
                  "model_recovery_strategy_verified", "model_overall_restore_deadline_verified"):
        assert verification[field] is True, (field, verification)
    for field in ("live_cloud_verified", "provider_conformance_verified", "certificate_authenticity_verified"):
        assert verification[field] is False, (field, verification)


def _no_proof(verification):
    for field in ("verified", "model_policy_verified", "model_recovery_strategy_verified",
                  "model_overall_restore_deadline_verified", "live_cloud_verified",
                  "provider_conformance_verified", "certificate_authenticity_verified"):
        assert verification[field] is False, (field, verification)


def _snapshot(client, saved):
    return client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]


def _freeze_clock(monkeypatch, snapshot):
    original = datetime.fromisoformat(snapshot["collected_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
    instant = original + timedelta(seconds=1)
    monkeypatch.setattr(main, "evidence_review_time", lambda: instant)
    return instant


def _review(client, saved, comparison=None):
    response = client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json={
        "comparison_snapshot_id": comparison or saved["snapshot_id"], "max_snapshot_age_seconds": 60})
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.parametrize("mode,state,helper,validation_delay,lag", [
    ("conservative", "Disabled", False, (0, 0), 0),
    ("strategy_specific", "PendingDeletion", False, (0, 2), 1),
    ("conservative", "PendingDeletion", True, (1, 1), 1),
])
def test_public_shared_key_policies_are_saved_replayed_and_downloaded(
        workspace, mode, state, helper, validation_delay, lag):
    saved = _save_shared(workspace, mode=mode, state=state, helper=helper,
                         validation_delay=validation_delay, lag=lag)
    client, app, _ = workspace
    timed = _timed(saved)
    assert timed["model_status"] == "winning_within_model", timed
    assert timed["actual_aws_mode_b_verified"] is False
    capture = timed["strategy_certificate"]
    assert capture["status"] == "available" and capture["capture_complete"]
    _model_only_verified(capture["verification"])
    certificate = client.get(f"/api/analyses/{saved['id']}/certificate")
    assert certificate.status_code == 200 and "attachment" in certificate.headers["content-disposition"]
    assert certificate.json() == capture["certificate"]
    bundle = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert bundle.status_code == 200 and "attachment" in bundle.headers["content-disposition"]
    inputs = bundle.json()["expected_inputs"]
    assert bundle.json()["certificate"] == capture["certificate"]
    assert inputs["contract"] == saved["contract_snapshot"] and inputs["bounds"] == saved["bounds"]
    keys = [resource["id"] for resource in inputs["snapshot"]["resources"] if resource["type"] == "kms_key"]
    key_relations = [relation for relation in inputs["snapshot"]["relationships"] if relation["kind"] == "encrypted_by"]
    assert len(keys) == 1 and len(key_relations) == 2
    assert {relation["target"] for relation in key_relations} == set(keys)
    assert {name: canonical_sha256(value) for name, value in inputs.items()} == capture["certificate"]["inputs_sha256"]
    replay = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={})
    assert replay.status_code == 200
    _model_only_verified(replay.json())
    exported = client.get(f"/api/analyses/{saved['id']}/export").json()
    assert exported["result"]["strategy"]["timed_model"]["strategy_certificate"] == capture
    payload = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() == exported["report_sha256"]
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_invented_physical_key_observation_cannot_rewrite_saved_shared_policy(workspace):
    saved = _save_shared(workspace)
    client, app, _ = workspace
    capture = _timed(saved)["strategy_certificate"]
    _model_only_verified(capture["verification"])
    certificate = deepcopy(capture["certificate"])
    for node in certificate["nodes"]:
        for observation in [node["observation"], *[branch["observation"] for branch in node["branches"]]]:
            if "keys" in observation["fields"]:
                observation["fields"]["keys"].append(["invented-independent-physical-key", "Enabled"])
    rejected = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={"certificate": certificate})
    assert rejected.status_code == 200 and rejected.json()["status"] == "invalid", rejected.text
    _no_proof(rejected.json())
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_downloaded_shared_policy_cli_pins_actual_inputs_and_rejects_repointed_mapping(workspace, tmp_path):
    saved = _save_shared(workspace, state="PendingDeletion")
    client, _, _ = workspace
    response = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert response.status_code == 200
    bundle = response.json()
    bundle_path = tmp_path / "downloaded-shared-policy.json"
    pinned_path = tmp_path / "separately-pinned-server-facts.json"
    bundle_path.write_text(response.text, encoding="utf-8")
    pinned = {"snapshot": _snapshot(client, saved), "contract": saved["contract_snapshot"], "bounds": saved["bounds"]}
    pinned_path.write_text(json.dumps(pinned), encoding="utf-8")
    command = [sys.executable, str(CLI), "--bundle", str(bundle_path), "--expected-inputs", str(pinned_path)]
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 0 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    _model_only_verified(checked)
    assert checked["input_anchor"] == "external_expected_inputs"
    assert checked["expected_inputs_independently_supplied"] and not checked["input_authenticity_verified"]
    # Rehashing the bundle's own invented mapping cannot bypass separately
    # pinned original facts or turn one physical key into independent copies.
    altered = bundle["expected_inputs"]["snapshot"]
    relation = next(relation for relation in altered["relationships"] if relation["kind"] == "encrypted_by")
    relation["target"] = "invented-independent-key-target"
    bundle["certificate"]["inputs_sha256"]["snapshot"] = canonical_sha256(altered)
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 2 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    assert checked["status"] == "invalid"
    _no_proof(checked)
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


def test_exact_shared_key_evidence_review_replays_original_policy_and_keeps_deadline(workspace, monkeypatch):
    saved = _save_shared(workspace, state="PendingDeletion")
    client, app, _ = workspace
    snapshot = _snapshot(client, saved)
    instant = _freeze_clock(monkeypatch, snapshot)
    review = _review(client, saved)
    assert review["status"] == "evidence_matches"
    report = review["report"]
    _model_only_verified(report["independent_verification"])
    assert report["freshness"]["status"] == "fresh"
    assert report["freshness"]["baseline_age_seconds"] == report["freshness"]["comparison_age_seconds"] == 1
    assert report["original_timing"]["original_window_elapsed"] is False
    assert datetime.fromisoformat(report["checked_at"].replace("Z", "+00:00")) == instant
    assert report["input_fingerprints"]["baseline_snapshot"] == report["input_fingerprints"]["comparison_snapshot"] == canonical_sha256(snapshot)
    assert report["execution_authorized"] is False and report["review_only"] is True
    exported = client.get(f"/api/analyses/{saved['id']}/evidence-reviews/{review['id']}/export")
    assert exported.status_code == 200
    export = exported.json()
    assert export["expected_inputs"]["original_snapshot"] == export["expected_inputs"]["comparison_snapshot"] == snapshot
    assert export["expected_inputs"]["bounds"] == saved["bounds"]
    payload = {key: value for key, value in export.items() if key != "report_sha256"}
    assert hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() == export["report_sha256"]
    with app.state.session_factory() as db:
        assert db.get(EvidenceReview, review["id"]).report == report
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_changed_shared_key_mapping_deletion_and_gap_require_reanalysis_of_comparison_only(workspace, monkeypatch):
    saved = _save_shared(workspace)
    client, app, _ = workspace
    original = _snapshot(client, saved)
    _freeze_clock(monkeypatch, original)
    reviews = []
    for change in ("distinct_mapping", "deleted_key", "gap"):
        comparison = deepcopy(original)
        if change == "distinct_mapping":
            key = deepcopy(next(resource for resource in comparison["resources"] if resource["type"] == "kms_key"))
            original_id = key["id"]
            key["id"] = original_id[:-1] + "6"
            comparison["resources"].append(key)
            relation = next(relation for relation in comparison["relationships"] if relation["kind"] == "encrypted_by")
            relation["target"] = key["id"]
        elif change == "deleted_key":
            next(resource for resource in comparison["resources"] if resource["type"] == "kms_key")["properties"]["state"] = "Deleted"
        else:
            comparison["gaps"].append({"service": "kms", "operation": "DescribeKey", "message": "Generated missing shared-key evidence"})
        imported = client.post("/api/inventories/import", json={"name": f"Generated shared-key change {change}", "payload": comparison})
        assert imported.status_code == 201, imported.text
        stored_comparison = client.get(f"/api/inventories/{imported.json()['id']}").json()["payload"]
        review = _review(client, saved, imported.json()["id"])
        assert review["status"] == "reanalysis_required", review
        report = review["report"]
        assert "inventory_changed" in report["reason_codes"]
        _model_only_verified(report["independent_verification"])
        assert report["input_fingerprints"]["baseline_snapshot"] == canonical_sha256(original)
        assert report["input_fingerprints"]["comparison_snapshot"] == canonical_sha256(stored_comparison)
        assert report["original_timing"]["original_window_elapsed"] is False
        assert report["execution_authorized"] is False
        reviews.append(review)
    assert len(client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"]) == 3
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert len(db.scalars(select(EvidenceReview).where(EvidenceReview.analysis_id == saved["id"])).all()) == len(reviews)


@pytest.mark.parametrize("case_id", [
    "permanent-common-failure-shared", "backup-survivor-shared-visible0-d4",
    "universal-shared-restore", "universal-shared-validation",
])
def test_common_dependency_hidden_choice_or_failure_cannot_promote_shared_certificate(workspace, case_id):
    saved = _save_shared(workspace, case_id=case_id)
    timed = _timed(saved)
    assert timed["model_status"] != "winning_within_model"
    for field in ("model_recovery_strategy_verified", "model_overall_restore_deadline_verified", "actual_aws_mode_b_verified"):
        assert timed[field] is False
    capture = timed["strategy_certificate"]
    assert capture["status"] == "unavailable" and not capture["capture_complete"]
    assert "certificate" not in capture and "verification" not in capture
    client, _, _ = workspace
    for suffix in ("/certificate", "/certificate/bundle"):
        assert client.get(f"/api/analyses/{saved['id']}{suffix}").status_code == 409
    assert client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={}).status_code == 409
    assert client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json={
        "comparison_snapshot_id": saved["snapshot_id"], "max_snapshot_age_seconds": 60}).status_code == 409
