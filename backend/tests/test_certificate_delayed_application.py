"""Delayed application checks survive real saved-assessment and offline flows.

The generated inputs stay inside isolated test workspaces. These checks replay
the selected policy and never contact AWS or claim provider conformance.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from backend.app.database import Analysis
from backend.app.main import create_app
from backend.app.worker import Worker
from backend.tests.test_application import workspace
from backend.tests.test_certificate_application import saved_assessment
from backend.validation.certificates import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts/verify_strategy_certificate.py"


def _timed(saved):
    return saved["result"]["strategy"]["timed_model"]


def _rerun(workspace, saved, *, minimum=0, maximum=2, lag=1, deadline=8, session_end=8):
    client, app, settings = workspace
    bounds = deepcopy(saved["bounds"])
    profile = bounds["containment_timing"]
    profile["observation_lag_ticks"] = lag
    recovery = profile["recovery"]
    recovery["operation_delays"]["application:Validate"] = {"min_ticks": minimum, "max_ticks": maximum}
    recovery.update(deadline_ticks=deadline, sessions_valid_through_tick=session_end)
    queued = client.post("/api/jobs/analyze", json={"contract_id": saved["contract_id"], "bounds": bounds})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    loaded = client.get(f"/api/analyses/{job['result_id']}")
    assert loaded.status_code == 200, loaded.text
    return loaded.json()


def _assert_model_only_verified(verification):
    assert verification["status"] == "verified", verification
    for field in ("verified", "complete", "supported", "model_policy_verified",
                  "model_recovery_strategy_verified", "model_overall_restore_deadline_verified"):
        assert verification[field] is True, (field, verification)
    for field in ("live_cloud_verified", "provider_conformance_verified", "certificate_authenticity_verified"):
        assert verification[field] is False, (field, verification)


def _assert_no_proof(verification):
    for field in ("verified", "model_policy_verified", "model_recovery_strategy_verified",
                  "model_overall_restore_deadline_verified", "live_cloud_verified",
                  "provider_conformance_verified", "certificate_authenticity_verified"):
        assert verification[field] is False, (field, verification)


def _invent_running_observation(certificate):
    altered = deepcopy(certificate)
    validation = next(node for node in altered["nodes"] if node["action"]["action"] == "application:Validate"
                      and any(branch["observation"]["fields"].get("application_validation") == ["not_started"]
                              for branch in node["branches"]))
    branch = next(branch for branch in validation["branches"]
                  if branch["observation"]["fields"].get("application_validation") == ["not_started"])
    branch["observation"]["fields"]["application_validation"] = ["running"]
    # Keep the edge and destination observation coherent. Rejection must still
    # follow from the independently reconstructed completion-only observations.
    target = next(node for node in altered["nodes"] if node["id"] == branch["target"])
    target["observation"] = deepcopy(branch["observation"])
    return altered


def test_delayed_validation_is_verified_persisted_downloaded_and_exported(workspace):
    saved = saved_assessment(workspace, validation_delay=1)
    client, app, settings = workspace
    timed = _timed(saved)
    assert timed["model_status"] == "winning_within_model"
    capture = timed["strategy_certificate"]
    assert capture["status"] == "available" and capture["capture_complete"]
    _assert_model_only_verified(capture["verification"])
    assert timed["actual_aws_mode_b_verified"] is False
    identity = saved["id"]
    certificate = client.get(f"/api/analyses/{identity}/certificate")
    assert certificate.status_code == 200 and "attachment" in certificate.headers["content-disposition"]
    assert certificate.json() == capture["certificate"]
    bundle_response = client.get(f"/api/analyses/{identity}/certificate/bundle")
    assert bundle_response.status_code == 200 and "attachment" in bundle_response.headers["content-disposition"]
    bundle = bundle_response.json()
    assert bundle["analysis_id"] == identity and bundle["certificate"] == capture["certificate"]
    assert bundle["expected_inputs"]["contract"] == saved["contract_snapshot"]
    assert bundle["expected_inputs"]["bounds"] == saved["bounds"]
    assert {name: canonical_sha256(value) for name, value in bundle["expected_inputs"].items()} == capture["certificate"]["inputs_sha256"]
    checked = client.post(f"/api/analyses/{identity}/certificate/verify", json={})
    assert checked.status_code == 200
    _assert_model_only_verified(checked.json())
    exported = client.get(f"/api/analyses/{identity}/export").json()
    assert exported["result"]["strategy"]["timed_model"]["strategy_certificate"] == capture
    payload = {key: value for key, value in exported.items() if key != "report_sha256"}
    assert hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() == exported["report_sha256"]
    with app.state.session_factory() as db:
        assert db.get(Analysis, identity).result == saved["result"]
    # Restarting the public application preserves the same certificate and
    # independent conclusion rather than manufacturing a new execution result.
    with TestClient(create_app(settings, worker_enabled=False)) as restarted:
        restarted.cookies.update(client.cookies)
        assert restarted.get(f"/api/analyses/{identity}").json()["result"] == saved["result"]


@pytest.mark.parametrize("minimum,maximum,lag", [(0, 2, 0), (0, 2, 1), (2, 2, 1)])
def test_pending_delayed_validation_observations_remain_not_started(workspace, minimum, maximum, lag):
    original = saved_assessment(workspace, validation_delay=1)
    saved = _rerun(workspace, original, minimum=minimum, maximum=maximum, lag=lag)
    timed = _timed(saved)
    assert timed["model_status"] == "winning_within_model"
    capture = timed["strategy_certificate"]
    assert capture["status"] == "available"
    _assert_model_only_verified(capture["verification"])
    nodes = capture["certificate"]["nodes"]
    observations = [node["observation"] for node in nodes] + [branch["observation"] for node in nodes for branch in node["branches"]]
    assert all(observation["fields"].get("application_validation") != ["running"] for observation in observations)
    validation_children = [branch["observation"] for node in nodes if node["action"]["action"] == "application:Validate" for branch in node["branches"]]
    assert any(observation["fields"].get("application_validation") == ["not_started"] for observation in validation_children)
    assert any(node["action"]["action"] == "wait" and node["observation"]["fields"].get("application_validation") == ["not_started"] for node in nodes)
    assert all(node["observation"]["fields"].get("application_validation") == ["passed"] for node in nodes if node["action"]["action"] == "validated_terminal")
    client, _, _ = workspace
    checked = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={})
    assert checked.status_code == 200
    _assert_model_only_verified(checked.json())


def test_invented_running_observation_is_rejected_without_changing_saved_result(workspace):
    original = saved_assessment(workspace, validation_delay=1)
    saved = _rerun(workspace, original)
    client, app, _ = workspace
    capture = _timed(saved)["strategy_certificate"]
    _assert_model_only_verified(capture["verification"])
    altered = _invent_running_observation(capture["certificate"])
    response = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={"certificate": altered})
    assert response.status_code == 200
    assert response.json()["status"] == "invalid", response.json()
    _assert_no_proof(response.json())
    assert client.get(f"/api/analyses/{saved['id']}").json() == saved
    with app.state.session_factory() as db:
        assert db.get(Analysis, saved["id"]).result == saved["result"]


def test_downloaded_delayed_bundle_replays_with_pinned_inputs_and_rejects_corruption(workspace, tmp_path):
    original = saved_assessment(workspace, validation_delay=1)
    saved = _rerun(workspace, original)
    client, _, _ = workspace
    download = client.get(f"/api/analyses/{saved['id']}/certificate/bundle")
    assert download.status_code == 200
    bundle = download.json()
    bundle_path = tmp_path / "downloaded-delayed-validation.json"
    pinned_path = tmp_path / "independently-pinned-saved-inputs.json"
    bundle_path.write_text(download.text, encoding="utf-8")
    # Obtain exact immutable facts through their independent API routes, rather
    # than trusting a replacement expected_inputs object in the bundle.
    snapshot = client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]
    pinned = {"snapshot": snapshot, "contract": saved["contract_snapshot"], "bounds": saved["bounds"]}
    pinned_path.write_text(json.dumps(pinned), encoding="utf-8")
    command = [sys.executable, str(CLI), "--bundle", str(bundle_path), "--expected-inputs", str(pinned_path)]
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 0 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    _assert_model_only_verified(checked)
    assert checked["input_anchor"] == "external_expected_inputs"
    assert checked["expected_inputs_independently_supplied"] and not checked["input_authenticity_verified"]
    bundle["certificate"] = _invent_running_observation(bundle["certificate"])
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    actual = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert actual.returncode == 2 and actual.stderr == "", (actual.stdout, actual.stderr)
    checked = json.loads(actual.stdout)
    assert checked["status"] == "invalid"
    _assert_no_proof(checked)


@pytest.mark.parametrize("deadline,session_end", [(2, 8), (8, 1)])
def test_insufficient_validation_deadline_or_session_never_promotes_certificate(workspace, deadline, session_end):
    original = saved_assessment(workspace, validation_delay=1)
    saved = _rerun(workspace, original, minimum=3, maximum=3, lag=0, deadline=deadline, session_end=session_end)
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
