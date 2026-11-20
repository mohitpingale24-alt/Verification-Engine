"""Saved certificates are checked against server-held frozen assessment facts."""
from copy import deepcopy
import hashlib
import json

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from backend.app.database import Analysis, Audit
from backend.app.schemas import Bounds
from backend.app.worker import Worker
from backend.tests.test_application import workspace, sign_in
from backend.validation.joint_recovery import _joint_fixture


def saved_assessment(workspace, *, certificate=True, validation_delay=0, failing=False, validation_context=None):
    client, app, settings = workspace
    sign_in(client)
    snapshot, contract, bounds = _joint_fixture(2, False)
    for record in snapshot["resources"]:
        record["name"] = record["id"].rsplit("/", 1)[-1]
    for record in snapshot["principals"]:
        record["name"] = record["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Generated certificate integration", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    if validation_context is not None:
        contract["validation"]["required_actions"][0]["context"] = validation_context
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    bounds.update(timeout_seconds=10, max_states=20000)
    if certificate:
        bounds["strategy_certificate"] = True
    profile = bounds["containment_timing"]
    profile["recovery_containment"] = "strategy_specific"
    profile["recovery"]["operation_delays"]["application:Validate"] = {
        "min_ticks": validation_delay, "max_ticks": validation_delay}
    profile["recovery"].update(deadline_ticks=8, sessions_valid_through_tick=8)
    if failing:
        profile["recovery"]["restore_outcomes"] = ["FAILED"]
    queued = client.post("/api/jobs/analyze", json={"contract_id": created.json()["id"], "bounds": bounds})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    saved = client.get(f"/api/analyses/{job['result_id']}").json()
    return saved


def test_available_certificate_verified_by_worker_and_downloaded_with_pinned_inputs(workspace):
    saved = saved_assessment(workspace)
    client, app, _ = workspace
    identity = saved["id"]
    envelope = saved["result"]["strategy"]["timed_model"]["strategy_certificate"]
    assert envelope["status"] == "available" and envelope["capture_complete"]
    assert envelope["verification"]["status"] == "verified"
    assert envelope["verification"]["certificate_authenticity_verified"] is False
    assert envelope["verification"]["live_cloud_verified"] is False
    assert envelope["verification"]["provider_conformance_verified"] is False
    download = client.get(f"/api/analyses/{identity}/certificate")
    assert download.status_code == 200
    assert "attachment" in download.headers["content-disposition"]
    assert download.json() == envelope["certificate"]
    bundle = client.get(f"/api/analyses/{identity}/certificate/bundle")
    assert bundle.status_code == 200
    assert "attachment" in bundle.headers["content-disposition"]
    assert bundle.json()["analysis_id"] == identity
    assert bundle.json()["certificate"] == envelope["certificate"]
    expected = bundle.json()["expected_inputs"]
    assert expected["contract"] == saved["contract_snapshot"]
    assert expected["bounds"] == saved["bounds"]
    assert client.post(f"/api/analyses/{identity}/certificate/verify", json={}).json()["status"] == "verified"
    exported = client.get(f"/api/analyses/{identity}/export").json()
    assert exported["result"]["strategy"]["timed_model"]["strategy_certificate"] == envelope
    payload = {k: v for k, v in exported.items() if k != "report_sha256"}
    assert hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest() == exported["report_sha256"]
    with app.state.session_factory() as db:
        record = db.get(Analysis, identity)
        assert record.result["strategy"]["timed_model"]["strategy_certificate"] == envelope
        event = db.scalar(select(Audit).where(Audit.action == "analysis.certificate.checked"))
        assert event.details["status"] == "verified"


def test_uploaded_mutation_cannot_replace_frozen_server_inputs_or_saved_status(workspace):
    saved = saved_assessment(workspace)
    client, _, _ = workspace
    envelope = saved["result"]["strategy"]["timed_model"]["strategy_certificate"]
    certificate = deepcopy(envelope["certificate"])
    certificate["nodes"][0]["branches"] = []
    result = client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={"certificate": certificate})
    assert result.status_code == 200
    assert result.json()["status"] == "invalid" and not result.json()["model_policy_verified"]
    certificate = deepcopy(envelope["certificate"])
    certificate["inputs_sha256"]["bounds"] = "0" * 64
    assert client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={"certificate": certificate}).json()["status"] == "invalid"
    # A client cannot upload replacement expected facts or a forged result.
    assert client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={
        "certificate": certificate, "expected_inputs": {}, "verification": {"verified": True}}).status_code == 422
    current = client.get(f"/api/analyses/{saved['id']}").json()
    assert current["result"]["strategy"]["timed_model"]["strategy_certificate"] == envelope


def test_certificate_routes_require_session_csrf_and_existing_assessment(workspace):
    client, _, _ = workspace
    for path in ("/certificate", "/certificate/bundle"):
        assert client.get("/api/analyses/missing" + path).status_code == 401
    assert client.post("/api/analyses/missing/certificate/verify", json={}).status_code in {401, 403}
    saved = saved_assessment(workspace)
    csrf = client.headers.pop("X-CSRF-Token")
    assert client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={}).status_code == 403
    client.headers["X-CSRF-Token"] = csrf
    for path in ("/certificate", "/certificate/bundle"):
        assert client.get("/api/analyses/missing" + path).status_code == 404
    assert client.post("/api/analyses/missing/certificate/verify", json={}).status_code == 404


@pytest.mark.parametrize("requested,failing", [(False, False), (True, True)])
def test_absent_or_nonwinning_certificates_never_offer_incomplete_downloads(workspace, requested, failing):
    saved = saved_assessment(workspace, certificate=requested, failing=failing)
    client, _, _ = workspace
    envelope = saved["result"]["strategy"]["timed_model"].get("strategy_certificate")
    if requested:
        assert envelope["status"] == "unavailable" and "certificate" not in envelope
    else:
        assert envelope is None
    for path in ("/certificate", "/certificate/bundle"):
        assert client.get(f"/api/analyses/{saved['id']}" + path).status_code == 409
    assert client.post(f"/api/analyses/{saved['id']}/certificate/verify", json={}).status_code == 409


def test_winning_production_policy_can_remain_unsupported_by_independent_fragment(workspace):
    saved = saved_assessment(workspace, validation_context={"aws:SecureTransport": "true"})
    timed = saved["result"]["strategy"]["timed_model"]
    assert timed["model_status"] == "winning_within_model"
    assert timed["strategy_certificate"]["status"] == "available"
    checked = timed["strategy_certificate"]["verification"]
    assert checked["status"] == "unsupported" and not checked["verified"]
    assert checked["reason"]
    assert timed["actual_aws_mode_b_verified"] is False


def test_certificate_request_is_explicit_strict_and_requires_joint_recovery():
    assert "strategy_certificate" not in Bounds().model_dump(exclude_none=True)
    assert Bounds.model_validate({"strategy_certificate": False}).model_dump()["strategy_certificate"] is False
    for value in (True, "true", 1, None):
        with pytest.raises(ValidationError):
            Bounds.model_validate({"strategy_certificate": value})
