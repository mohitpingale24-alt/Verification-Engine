"""Public saved-policy replay combines shared keys and acquired authority.

Generated evidence stays in isolated test workspaces. These checks establish
bounded model replay, never cloud execution or the authenticity of cloud facts.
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


def _combined_facts(case_id):
    case = next(case for case in generated_authority_recovery_cases() if case["id"] == case_id)
    snapshot, contract, bounds = (deepcopy(case[name]) for name in ("snapshot", "contract", "bounds"))
    template, template_contract, _ = _authority_fixture(len(snapshot["principals"]) - 3, alternatives=2)
    identifiers = {resource["id"] for resource in snapshot["resources"]}
    snapshot["resources"].extend(deepcopy(resource) for resource in template["resources"] if resource["id"] not in identifiers)
    relationships = {tuple(sorted(relation.items())) for relation in snapshot["relationships"]}
    snapshot["relationships"].extend(deepcopy(relation) for relation in template["relationships"]
                                     if tuple(sorted(relation.items())) not in relationships)
    contract["backup_ids"] = template_contract["backup_ids"]
    keys = [resource["id"] for resource in snapshot["resources"] if resource["type"] == "kms_key"]
    assert len(keys) == 2
    for relation in snapshot["relationships"]:
        if relation["kind"] == "encrypted_by":
            relation["target"] = keys[0]
    snapshot["resources"] = [resource for resource in snapshot["resources"] if resource["id"] != keys[1]]
    return snapshot, contract, bounds


def _save_combined(workspace, case_id="held2-deny1-deadline6", *, mode="strategy_specific",
                   state="Disabled", lag=1, validation_delay=1):
    client, app, settings = workspace
    sign_in(client)
    snapshot, contract, bounds = _combined_facts(case_id)
    next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")["properties"]["state"] = state
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Generated combined policy integration", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    bounds.update(strategy_certificate=True, recovery_depth=10, max_states=20000, timeout_seconds=10)
    profile = bounds["containment_timing"]
    profile.update(recovery_containment=mode, observation_lag_ticks=lag)
    profile["recovery"].update(deadline_ticks=16, sessions_valid_through_tick=20)
    profile["recovery"]["operation_delays"]["application:Validate"] = {
        "min_ticks": validation_delay, "max_ticks": validation_delay}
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


def _model_only_verified(verification, *, roles=None, initial=None):
    assert verification["status"] == "verified", verification
    for field in ("verified", "complete", "supported", "model_policy_verified",
                  "model_recovery_strategy_verified", "model_overall_restore_deadline_verified"):
        assert verification[field] is True, (field, verification)
    for field in ("live_cloud_verified", "provider_conformance_verified", "certificate_authenticity_verified"):
        assert verification[field] is False, (field, verification)
    assert verification["reference_fragment"] == "shared_key_and_acquired_attacker_roles"
    assert verification["physical_key_count"] == 1 and verification["backup_count"] == 2
    assert verification["backup_key_slots"] == [0, 0]
    if roles is not None:
        assert verification["tracked_role_count"] == roles
    if initial is not None:
        assert verification["initial_attacker_role_count"] == initial


def _no_proof(verification):
    for field in ("verified", "model_policy_verified", "model_recovery_strategy_verified",
                  "model_overall_restore_deadline_verified", "live_cloud_verified",
                  "provider_conformance_verified", "certificate_authenticity_verified"):
        assert verification[field] is False, (field, verification)


def _snapshot(client, saved):
    return client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]


def _clock(monkeypatch, snapshot):
    collected = datetime.fromisoformat(snapshot["collected_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
    instant = collected + timedelta(seconds=1)
    monkeypatch.setattr(main, "evidence_review_time", lambda: instant)
    return instant


def _review(client, saved, comparison=None):
    response = client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json={
        "comparison_snapshot_id": comparison or saved["snapshot_id"], "max_snapshot_age_seconds": 60})
    assert response.status_code == 201, response.text
    return response.json()


def _repoint_second_key(snapshot):
    original = next(resource for resource in snapshot["resources"] if resource["type"] == "kms_key")
    distinct = deepcopy(original)
    distinct["id"] = original["id"][:-1] + "6"
    snapshot["resources"].append(distinct)
    edges = [relation for relation in snapshot["relationships"] if relation["kind"] == "encrypted_by"]
    assert len(edges) == 2 and edges[0]["target"] == edges[1]["target"]
    edges[1]["target"] = distinct["id"]


@pytest.mark.parametrize("case_id,mode,state,validation_delay,roles,initial", [
    ("held2-deny1-deadline6", "conservative", "Disabled", 1, 4, 2),
    ("held3-deny1-deadline6", "strategy_specific", "PendingDeletion", 3, 5, 3),
    ("acquire-deny01-visible0-derived-deny1", "conservative", "PendingDeletion", 2, 4, 1),
    ("chain-visible0-depth3-final-deny1", "strategy_specific", "Disabled", 1, 5, 1),
])
def test_combined_public_policy_worker_storage_downloads_and_replay(
        workspace, case_id, mode, state, validation_delay, roles, initial):
    saved = _save_combined(workspace, case_id, mode=mode, state=state, validation_delay=validation_delay)
    client, app, _ = workspace
    timed = _timed(saved)
    assert timed["model_status"] == "winning_within_model", timed
    assert timed["actual_aws_mode_b_verified"] is False
    capture = timed["strategy_certificate"]
    assert capture["status"] == "available" and capture["capture_complete"]
    _model_only_verified(capture["verification"], roles=roles, initial=initial)
    response = client.get(f"/api/analyses/{saved['id']}/certificate")
    assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
    assert response.json() == capture["certificate"]
    response = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
    bundle = response.json()
    inputs = bundle["expected_inputs"]
    assert bundle["certificate"] == capture["certificate"]
    assert inputs["contract"] == saved["contract_snapshot"] and inputs["bounds"] == saved["bounds"]
    assert len([resource for resource in inputs["snapshot"]["resources"] if resource["type"] == "kms_key"]) == 1
    assert {name: canonical_sha256(value) for name, value in inputs.items()} == capture["certificate"]["inputs_sha256"]
    response = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={})
    assert response.status_code == 200
    _model_only_verified(response.json(), roles=roles, initial=initial)
    exported = client.get(f"/api/analyses/{saved['id']}/export").json()
    assert exported["result"]["strategy"]["timed_model"]["strategy_certificate"] == capture
    payload = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() == exported["report_sha256"]
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_shared_key_does_not_merge_backup_deletion_bits_or_erase_second_survivor_choice(workspace):
    saved = _save_combined(workspace, "derived-two-survivors-visible1-deny1-deadline5", validation_delay=2)
    timed = _timed(saved)
    assert timed["model_status"] == "winning_within_model", timed
    capture = timed["strategy_certificate"]
    _model_only_verified(capture["verification"], roles=4, initial=2)
    first, second = saved["contract_snapshot"]["backup_ids"]
    choices = [node for node in capture["certificate"]["nodes"] if node["action"].get("action") == "backup:StartRestoreJob"]
    assert any(node["action"]["resource_id"] == second and node["observation"]["fields"].get("deleted") == [first] for node in choices)
    assert any(node["action"]["resource_id"] == first and node["observation"]["fields"].get("deleted") == [second] for node in choices)
    assert all(node["action"]["resource_id"] not in node["observation"]["fields"].get("deleted", []) for node in choices)


@pytest.mark.parametrize("mutation", ["erase_held_role", "invent_second_key", "rehashed_mapping"])
def test_combined_policy_tampering_cannot_replace_pinned_original_evidence(workspace, mutation):
    saved = _save_combined(workspace, lag=0)
    client, app, _ = workspace
    capture = _timed(saved)["strategy_certificate"]
    _model_only_verified(capture["verification"], roles=4, initial=2)
    certificate = deepcopy(capture["certificate"])
    primary, derived = saved["bounds"]["containment_timing"]["initial_attacker_role_arns"]
    changed = 0
    if mutation == "rehashed_mapping":
        altered = _snapshot(client, saved)
        _repoint_second_key(altered)
        certificate["inputs_sha256"]["snapshot"] = canonical_sha256(altered)
        changed = 1
    else:
        for node in certificate["nodes"]:
            for observation in [node["observation"], *[branch["observation"] for branch in node["branches"]]]:
                fields = observation["fields"]
                if mutation == "erase_held_role" and primary in fields.get("denied_roles", []) and derived in fields.get("attacker_roles", []):
                    fields["attacker_roles"].remove(derived)
                    changed += 1
                elif mutation == "invent_second_key" and "keys" in fields:
                    fields["keys"].append(["invented-independent-physical-key", "Enabled"])
                    changed += 1
    assert changed
    response = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={"certificate": certificate})
    assert response.status_code == 200 and response.json()["status"] == "invalid", response.text
    _no_proof(response.json())
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_combined_offline_cli_replays_download_using_separately_pinned_server_inputs(workspace, tmp_path):
    saved = _save_combined(workspace, "chain-visible0-depth3-final-deny1", state="PendingDeletion", validation_delay=3)
    client, _, _ = workspace
    response = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert response.status_code == 200
    bundle = response.json()
    bundle_path = tmp_path / "downloaded-combined-policy.json"
    pinned_path = tmp_path / "separately-pinned-combined-facts.json"
    bundle_path.write_text(response.text, encoding="utf-8")
    pinned = {"snapshot": _snapshot(client, saved), "contract": saved["contract_snapshot"], "bounds": saved["bounds"]}
    pinned_path.write_text(json.dumps(pinned), encoding="utf-8")
    command = [sys.executable, str(CLI), "--bundle", str(bundle_path), "--expected-inputs", str(pinned_path)]
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 0 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    _model_only_verified(checked, roles=5, initial=1)
    assert checked["input_anchor"] == "external_expected_inputs"
    assert checked["expected_inputs_independently_supplied"] and not checked["input_authenticity_verified"]
    _repoint_second_key(bundle["expected_inputs"]["snapshot"])
    bundle["certificate"]["inputs_sha256"]["snapshot"] = canonical_sha256(bundle["expected_inputs"]["snapshot"])
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 2 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    assert checked["status"] == "invalid"
    _no_proof(checked)
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved


def test_combined_exact_evidence_review_keeps_original_deadline_and_replays_policy(workspace, monkeypatch):
    saved = _save_combined(workspace, "held3-deny1-deadline6", state="PendingDeletion", validation_delay=3)
    client, app, _ = workspace
    snapshot = _snapshot(client, saved)
    instant = _clock(monkeypatch, snapshot)
    review = _review(client, saved)
    assert review["status"] == "evidence_matches", review
    report = review["report"]
    _model_only_verified(report["independent_verification"], roles=5, initial=3)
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


def test_combined_comparison_trust_mapping_backup_deletion_and_gap_drift_require_reanalysis(workspace, monkeypatch):
    saved = _save_combined(workspace)
    client, app, _ = workspace
    original = _snapshot(client, saved)
    _clock(monkeypatch, original)
    for change in ("trust", "key_mapping", "deleted_secondary_backup", "gap"):
        comparison = deepcopy(original)
        if change == "trust":
            comparison["principals"][3]["trust_policy"]["Statement"].append({
                "Effect": "Deny", "Action": "sts:AssumeRole", "Principal": {"AWS": saved["contract_snapshot"]["compromised_principal_arn"]}})
        elif change == "key_mapping":
            _repoint_second_key(comparison)
        elif change == "deleted_secondary_backup":
            second = saved["contract_snapshot"]["backup_ids"][1]
            comparison["resources"] = [resource for resource in comparison["resources"] if resource["id"] != second]
            comparison["relationships"] = [relation for relation in comparison["relationships"] if relation["source"] != second and relation["target"] != second]
        else:
            comparison["gaps"].append({"service": "iam", "operation": "GetRole", "message": "Generated missing combined authority evidence"})
        imported = client.post("/api/inventories/import", json={"name": f"Generated combined drift {change}", "payload": comparison})
        assert imported.status_code == 201, imported.text
        stored = client.get(f"/api/inventories/{imported.json()['id']}").json()["payload"]
        review = _review(client, saved, imported.json()["id"])
        assert review["status"] == "reanalysis_required", review
        report = review["report"]
        assert "inventory_changed" in report["reason_codes"]
        _model_only_verified(report["independent_verification"], roles=4, initial=2)
        assert report["input_fingerprints"]["baseline_snapshot"] == canonical_sha256(original)
        assert report["input_fingerprints"]["comparison_snapshot"] == canonical_sha256(stored)
        assert report["original_timing"]["original_window_elapsed"] is False
        assert report["execution_authorized"] is False
    assert len(client.get(f"/api/analyses/{saved['id']}/evidence-reviews").json()["items"]) == 4
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert len(db.scalars(select(EvidenceReview).where(EvidenceReview.analysis_id == saved["id"])).all()) == 4


@pytest.mark.parametrize("case_id,state,expected", [
    ("held2-deny1-deadline6", "Deleted", "no_winning_strategy"),
    ("derived-two-survivors-visible0-deny1-deadline5", "Disabled", "no_winning_strategy"),
    ("held-derived-depth0-deny0", "Disabled", "no_winning_strategy"),
    ("acquired-universal-validation-failure", "Disabled", "no_winning_strategy"),
    ("initial-overlap1", "Disabled", "unknown"),
])
def test_combined_deleted_dependency_hidden_choice_or_unsafe_authority_never_promotes_certificate(
        workspace, case_id, state, expected):
    saved = _save_combined(workspace, case_id, state=state)
    timed = _timed(saved)
    assert timed["model_status"] == expected, timed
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
