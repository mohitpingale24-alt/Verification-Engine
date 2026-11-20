"""Persisted authority-aware certificates retain independently held sessions.

All inputs are generated inside isolated test databases. Independent replay is
a finite-model check and supplies no live-provider or execution authorization.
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
from backend.validation.authority_recovery import _authority_fixture, generated_authority_recovery_cases
from backend.validation.certificates import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts/verify_strategy_certificate.py"


def _save_authority(workspace, case_id="held2-deny1-deadline6", *, mode="strategy_specific",
                    lag=0, validation_delay=1, extend_window=True, incomplete_trust=False):
    client, app, settings = workspace
    sign_in(client)
    if case_id is None:
        snapshot, contract, bounds = _authority_fixture()
    else:
        case = next(case for case in generated_authority_recovery_cases() if case["id"] == case_id)
        snapshot, contract, bounds = (deepcopy(case[name]) for name in ("snapshot", "contract", "bounds"))
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    if incomplete_trust:
        snapshot["principals"][3]["coverage"]["trust_complete"] = False
    imported = client.post("/api/inventories/import", json={"name": "Generated authority certificate integration", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    bounds.update(strategy_certificate=True, max_states=20000, timeout_seconds=10)
    profile = bounds["containment_timing"]
    profile["recovery_containment"] = mode
    if lag is not None:
        profile["observation_lag_ticks"] = lag
    if validation_delay is not None:
        profile["recovery"]["operation_delays"]["application:Validate"] = {
            "min_ticks": validation_delay, "max_ticks": validation_delay}
    if extend_window:
        profile["recovery"].update(deadline_ticks=16, sessions_valid_through_tick=16)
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
    collected = datetime.fromisoformat(snapshot["collected_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
    instant = collected + timedelta(seconds=1)
    monkeypatch.setattr(main, "evidence_review_time", lambda: instant)
    return instant


def _review(client, saved, comparison=None):
    response = client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json={
        "comparison_snapshot_id": comparison or saved["snapshot_id"], "max_snapshot_age_seconds": 60})
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.parametrize("case_id,mode,lag,validation_delay", [
    (None, "strategy_specific", 1, 2),
    ("held2-deny1-deadline6", "conservative", 0, 1),
    ("held3-deny1-deadline6", "strategy_specific", 1, 3),
    ("acquire-deny01-visible0-derived-deny1", "conservative", 1, 2),
    ("chain-visible0-depth3-final-deny1", "strategy_specific", 1, 1),
])
def test_public_held_hidden_or_chained_authority_certificate_is_persisted_and_downloaded(
        workspace, case_id, mode, lag, validation_delay):
    saved = _save_authority(workspace, case_id, mode=mode, lag=lag, validation_delay=validation_delay)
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
    bundle_response = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert bundle_response.status_code == 200 and "attachment" in bundle_response.headers["content-disposition"]
    bundle = bundle_response.json()
    inputs = bundle["expected_inputs"]
    assert bundle["certificate"] == capture["certificate"]
    assert inputs["contract"] == saved["contract_snapshot"] and inputs["bounds"] == saved["bounds"]
    if case_id is None:
        # Merely collecting a role is not evidence of an existing attacker
        # session. The standalone fixture intentionally leaves it unheld.
        derived = inputs["snapshot"]["principals"][3]["arn"]
        assert derived not in inputs["bounds"]["containment_timing"]["initial_attacker_role_arns"]
        assert all(derived not in node["observation"]["fields"].get("attacker_roles", [])
                   for node in capture["certificate"]["nodes"])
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


def test_primary_denial_preserves_the_independently_held_derived_session_in_saved_observations(workspace):
    saved = _save_authority(workspace)
    capture = _timed(saved)["strategy_certificate"]
    _model_only_verified(capture["verification"])
    primary, derived = saved["bounds"]["containment_timing"]["initial_attacker_role_arns"]
    observations = [node["observation"]["fields"] for node in capture["certificate"]["nodes"]]
    primary_only_denied = [observation for observation in observations if primary in observation.get("denied_roles", [])
                           and derived not in observation.get("denied_roles", []) and "attacker_roles" in observation]
    assert primary_only_denied
    assert all(set(observation["attacker_roles"]) == {primary, derived} for observation in primary_only_denied)
    assert any(node["action"].get("action") == "iam:PutRolePolicy" and node["action"].get("resource_id") == derived
               for node in capture["certificate"]["nodes"])


def test_deleting_held_derived_observations_is_rejected_without_rewriting_original(workspace):
    saved = _save_authority(workspace)
    client, app, _ = workspace
    capture = _timed(saved)["strategy_certificate"]
    _model_only_verified(capture["verification"])
    primary, derived = saved["bounds"]["containment_timing"]["initial_attacker_role_arns"]
    altered = deepcopy(capture["certificate"])
    changed = 0
    for node in altered["nodes"]:
        for observation in [node["observation"], *[branch["observation"] for branch in node["branches"]]]:
            fields = observation["fields"]
            if primary in fields.get("denied_roles", []) and derived in fields.get("attacker_roles", []):
                fields["attacker_roles"].remove(derived)
                changed += 1
    assert changed > 1  # Both edge and matching node observations are changed.
    rejected = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={"certificate": altered})
    assert rejected.status_code == 200 and rejected.json()["status"] == "invalid", rejected.text
    _no_proof(rejected.json())
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_authority_cli_uses_separately_pinned_facts_despite_rehashed_bundled_session_list(workspace, tmp_path):
    saved = _save_authority(workspace, "chain-visible0-depth3-final-deny1", lag=1, validation_delay=3)
    client, _, _ = workspace
    response = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert response.status_code == 200
    bundle = response.json()
    bundle_path = tmp_path / "downloaded-authority-policy.json"
    pinned_path = tmp_path / "separately-pinned-authority-facts.json"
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
    bounds = bundle["expected_inputs"]["bounds"]
    bounds["containment_timing"]["initial_attacker_role_arns"].append(bundle["expected_inputs"]["snapshot"]["principals"][3]["arn"])
    bundle["certificate"]["inputs_sha256"]["bounds"] = canonical_sha256(bounds)
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 2 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    assert checked["status"] == "invalid"
    _no_proof(checked)
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


def test_exact_authority_evidence_review_replays_held_sessions_with_original_deadline(workspace, monkeypatch):
    saved = _save_authority(workspace, "held3-deny1-deadline6", lag=1, validation_delay=3)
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
    response = client.get(f"/api/analyses/{saved['id']}/evidence-reviews/{review['id']}/export")
    assert response.status_code == 200
    exported = response.json()
    assert exported["expected_inputs"]["original_snapshot"] == exported["expected_inputs"]["comparison_snapshot"] == snapshot
    assert exported["expected_inputs"]["bounds"] == saved["bounds"]
    payload = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() == exported["report_sha256"]
    with app.state.session_factory() as db:
        assert db.get(EvidenceReview, review["id"]).report == report
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_trust_identity_and_session_policy_comparison_changes_require_reanalysis(workspace, monkeypatch):
    saved = _save_authority(workspace)
    client, app, _ = workspace
    original = _snapshot(client, saved)
    _freeze_clock(monkeypatch, original)
    for change in ("trust", "identity", "session_policy"):
        comparison = deepcopy(original)
        derived = comparison["principals"][3]
        if change == "trust":
            derived["trust_policy"]["Statement"].append({"Effect": "Deny", "Action": "sts:AssumeRole", "Principal": {"AWS": saved["contract_snapshot"]["compromised_principal_arn"]}})
        elif change == "identity":
            derived["identity_policies"].append({"Statement": [{"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": saved["contract_snapshot"]["recovery_principal_arn"]}]})
        else:
            derived["session_policies"] = [{"Statement": [{"Effect": "Deny", "Action": "kms:DisableKey", "Resource": "*"}]}]
        imported = client.post("/api/inventories/import", json={"name": f"Generated authority drift {change}", "payload": comparison})
        assert imported.status_code == 201, imported.text
        stored = client.get(f"/api/inventories/{imported.json()['id']}").json()["payload"]
        review = _review(client, saved, imported.json()["id"])
        assert review["status"] == "reanalysis_required", review
        report = review["report"]
        assert "inventory_changed" in report["reason_codes"]
        _model_only_verified(report["independent_verification"])
        assert report["input_fingerprints"]["baseline_snapshot"] == canonical_sha256(original)
        assert report["input_fingerprints"]["comparison_snapshot"] == canonical_sha256(stored)
        assert report["original_timing"]["original_window_elapsed"] is False
        assert report["execution_authorized"] is False
    assert len(client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"]) == 3
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert len(db.scalars(select(EvidenceReview).where(EvidenceReview.analysis_id == saved["id"])).all()) == 3


@pytest.mark.parametrize("case_id,expected,incomplete_trust", [
    ("initial-overlap1", "unknown", False),
    ("caller0-trust1-td0-id0", "unknown", False),
    ("caller1-trust1-td0-id0", "unknown", True),
    ("held-derived-depth0-deny0", "no_winning_strategy", False),
    ("acquired-universal-validation-failure", "no_winning_strategy", False),
])
def test_unknown_authority_insufficient_denial_or_failed_validation_never_promotes_certificate(
        workspace, case_id, expected, incomplete_trust):
    saved = _save_authority(workspace, case_id, lag=None, validation_delay=None,
                            extend_window=False, incomplete_trust=incomplete_trust)
    timed = _timed(saved)
    assert timed["model_status"] == expected, timed
    for field in ("model_recovery_strategy_verified", "model_overall_restore_deadline_verified", "actual_aws_mode_b_verified"):
        assert timed[field] is False
    capture = timed["strategy_certificate"]
    assert capture["status"] == "unavailable" and not capture["capture_complete"]
    assert "certificate" not in capture and "verification" not in capture
    client, _, _ = workspace
    if incomplete_trust:
        assert _snapshot(client, saved)["principals"][3]["coverage"]["trust_complete"] is False
    for suffix in ("/certificate", "/certificate/bundle"):
        assert client.get(f"/api/analyses/{saved['id']}{suffix}").status_code == 409
    assert client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={}).status_code == 409
    assert client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json={
        "comparison_snapshot_id": saved["snapshot_id"], "max_snapshot_age_seconds": 60}).status_code == 409
