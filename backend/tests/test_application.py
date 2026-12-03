from copy import deepcopy
from dataclasses import replace
import hashlib
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import Analysis, Inventory, Job, LoginSession
from backend.app.main import create_app
from backend.app.schemas import Harden, Validation
from backend.app.secrets import seal, unseal
from backend.app.worker import Worker
from backend.tests.test_engine import configuration


@pytest.fixture
def workspace(tmp_path):
    with auth._lock:
        auth._attempts.clear()
    settings = Settings(tmp_path, f"sqlite:///{tmp_path / 'workspace.db'}", "test-secret-" * 4,
                        ("http://testserver",), frontend_dist=tmp_path / "frontend", cloud_access_enabled=True)
    app = create_app(settings, worker_enabled=False)
    with TestClient(app) as client:
        yield client, app, settings


def sign_in(client):
    result = client.post("/api/auth/setup", json={"name": "Test administrator", "email": "admin@example.test",
                                                 "password": "Strong test passphrase 42"})
    assert result.status_code == 201, result.text
    cookie = result.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]
    return result.json()


def import_and_contract(client):
    snapshot, contract = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Reviewed export", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    return imported.json(), created.json(), contract


def test_auth_csrf_origin_expiry_logout_and_secret_storage(workspace):
    client, app, _ = workspace
    assert client.get("/api/overview").status_code == 401
    assert client.get("/api/auth/session").json()["setup_required"] is True
    result = sign_in(client)
    assert "HttpOnly" in client.cookies.get("csx_session", "") or client.cookies.get("csx_session")
    assert client.post("/api/auth/setup", json={"email": "other@test.test", "name": "Other", "password": "another password 123"}).status_code == 409
    saved = client.headers.pop("X-CSRF-Token")
    assert client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}).status_code == 403
    client.headers["X-CSRF-Token"] = saved
    assert client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}, headers={"Origin": "https://evil.test"}).status_code == 403
    with app.state.session_factory() as db:
        session = db.scalar(select(LoginSession))
        assert session.token_hash != client.cookies["csx_session"]
        session.expires_at = time.time() - 1
        db.commit()
    assert client.get("/api/overview").status_code == 401
    login = client.post("/api/auth/login", json={"email": result["user"]["email"], "password": "Strong test passphrase 42"})
    assert login.status_code == 200
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/overview").status_code == 401


def test_invalid_credentials_and_validation_do_not_echo_password(workspace):
    client, _, _ = workspace
    password = "private-password-to-not-echo" * 10
    rejected = client.post("/api/auth/setup", json={"email": "bad", "name": "Test", "password": password})
    assert rejected.status_code == 422 and password not in rejected.text
    assert client.post("/api/auth/login", json={"email": "no@test.test", "password": "incorrect pass"}).status_code == 401


def test_inventory_contract_queue_versions_cancellation_and_audit(workspace):
    client, app, _ = workspace
    sign_in(client)
    inventory, contract, body = import_and_contract(client)
    response = client.post("/api/jobs/analyze", json={"contract_id": contract["id"]})
    assert response.status_code == 202, response.text
    job_id = response.json()["id"]
    body["rpo_minutes"] = 10
    updated = client.put(f"/api/contracts/{contract['id']}", json=body,
                         headers={"If-Match": str(contract["version"])})
    assert updated.json()["version"] == 2
    stale = client.put(f"/api/contracts/{contract['id']}", json={**body, "rpo_minutes": 1000}, headers={"If-Match": "1"})
    assert stale.status_code == 409
    assert client.get(f"/api/contracts/{contract['id']}").json()["rpo_minutes"] == 10
    with app.state.session_factory() as db:
        frozen = db.get(Job, job_id)
        assert frozen.params["contract_version"] == 1
        assert frozen.params["contract"]["rpo_minutes"] == 60
    assert client.delete(f"/api/inventories/{inventory['id']}").status_code == 409
    assert client.delete(f"/api/contracts/{contract['id']}").status_code == 409
    assert client.post(f"/api/jobs/{job_id}/cancel").json()["status"] == "cancelled"
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 409
    assert client.delete(f"/api/contracts/{contract['id']}").status_code == 204
    assert client.delete(f"/api/inventories/{inventory['id']}").status_code == 204
    actions = [x["action"] for x in client.get("/api/audit").json()["items"]]
    assert "contract.updated" in actions and "job.cancel.requested" in actions


def test_end_to_end_persisted_analysis_worker_and_export(workspace):
    client, app, settings = workspace
    sign_in(client)
    inventory, contract, _ = import_and_contract(client)
    queued = client.post("/api/jobs/analyze", json={"contract_id": contract["id"], "bounds": {"timeout_seconds": 10}}).json()
    assert Worker(app.state.session_factory, settings).run_once() is True
    job = client.get(f"/api/jobs/{queued['id']}").json()
    assert job["status"] == "succeeded", job
    result = client.get(f"/api/analyses/{job['result_id']}").json()
    assert result["status"] == "holds_within_bounds"
    assert result["contract_version"] == 1
    assert result["result"]["strategy"]["winning"] is False
    export = client.get(f"/api/analyses/{job['result_id']}/export")
    report = export.json()
    digest = report.pop("report_sha256")
    assert digest == hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
    assert "attachment" in export.headers["content-disposition"]
    overview = client.get("/api/overview").json()
    assert overview["counts"]["resources"] == inventory["resource_count"]
    assert overview["counts"]["analyses"] == 1
    # Recreate the app against the same database; evidence is durable.
    with TestClient(create_app(settings, worker_enabled=False)) as restarted:
        restarted.cookies.update(client.cookies)
        assert restarted.get(f"/api/analyses/{job['result_id']}").json()["result"] == result["result"]


def test_timing_profile_is_validated_frozen_run_and_exported(workspace):
    from backend.tests.test_timed_containment import timing
    client, app, settings = workspace
    sign_in(client)
    _, contract, _ = import_and_contract(client)
    profile = timing(1, 2)
    invalid = client.post("/api/jobs/analyze", json={"contract_id": contract["id"],
                                                  "bounds": {"containment_timing": {**profile, "horizon_ticks": True}}})
    assert invalid.status_code == 422
    queued = client.post("/api/jobs/analyze", json={"contract_id": contract["id"],
                                                  "bounds": {"timeout_seconds": 10, "containment_timing": profile}})
    assert queued.status_code == 202, queued.text
    with app.state.session_factory() as db:
        job = db.get(Job, queued.json()["id"])
        assert job.params["bounds"]["containment_timing"] == profile
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    result = client.get(f"/api/analyses/{job['result_id']}").json()["result"]
    assert result["strategy"]["timed_model"]["profile"] == profile
    assert result["strategy"]["timed_model"]["model_status"] == "winning_within_model"
    exported = client.get(f"/api/analyses/{job['result_id']}/export").json()
    assert exported["result"]["strategy"]["timed_model"] == result["strategy"]["timed_model"]


def test_common_recovery_profile_is_frozen_executed_and_exported(workspace):
    from backend.tests.test_common_recovery import recovery_profile
    from backend.tests.test_engine import policy
    from backend.tests.test_timed_containment import timing

    client, app, settings = workspace
    sign_in(client)
    snapshot, contract = configuration()
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Generated recovery workflow check", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text

    profile = timing(recovery=recovery_profile(deadline_ticks=2, sessions_valid_through_tick=2))
    queued = client.post("/api/jobs/analyze", json={"contract_id": created.json()["id"],
                                                  "bounds": {"timeout_seconds": 10, "containment_timing": profile}})
    assert queued.status_code == 202, queued.text
    with app.state.session_factory() as db:
        frozen = db.get(Job, queued.json()["id"])
        assert frozen.params["bounds"]["containment_timing"] == profile
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job

    saved = client.get(f"/api/analyses/{job['result_id']}").json()
    timed = saved["result"]["strategy"]["timed_model"]
    assert timed["profile"] == profile
    assert timed["status"] == "conditional_unverified"
    assert timed["goal"] == "containment_and_validated_recovery"
    assert timed["model_status"] == "winning_within_model"
    assert timed["model_recovery_strategy_verified"] is True
    assert timed["model_overall_restore_deadline_verified"] is True
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["overall_restore_deadline_verified"] is False
    assert timed["automatically_executable"] is False
    assert timed["recovery_workflow"]["enabled"] is True
    assert timed["time_origin"]["tick_zero"] == "inventory.collected_at"

    exported = client.get(f"/api/analyses/{job['result_id']}/export").json()
    assert exported["result"]["strategy"]["timed_model"] == timed
    with app.state.session_factory() as db:
        persisted = db.get(Analysis, job["result_id"])
        assert persisted.bounds["containment_timing"] == profile
        assert persisted.result["strategy"]["timed_model"] == timed


@pytest.mark.parametrize("can_contain", [False, True])
def test_key_repair_durability_is_persisted_and_exported(workspace, can_contain):
    from backend.tests.test_common_recovery import recovery_profile
    from backend.tests.test_engine import policy
    from backend.tests.test_timed_containment import timing

    client, app, settings = workspace
    sign_in(client)
    snapshot, contract = configuration(attacks=["kms:DisableKey"], state="Disabled")
    responder = snapshot["principals"][1]
    responder["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    if can_contain:
        responder["identity_policies"].append(policy("iam:PutRolePolicy"))
    for record in snapshot["resources"]:
        record["name"] = record["id"].rsplit("/", 1)[-1]
    for record in snapshot["principals"]:
        record["name"] = record["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import", json={"name": "Generated durability obligation", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract)
    assert created.status_code == 201, created.text
    profile = timing(recovery=recovery_profile(deadline_ticks=4))
    queued = client.post("/api/jobs/analyze", json={"contract_id": created.json()["id"],
                          "bounds": {"timeout_seconds": 10, "containment_timing": profile}})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    result = client.get(f"/api/analyses/{job['result_id']}").json()["result"]
    timed = result["strategy"]["timed_model"]
    assert timed["model_status"] == ("winning_within_model" if can_contain else "no_winning_strategy")
    assert timed["model_recovery_strategy_verified"] is can_contain
    assert timed["model_overall_restore_deadline_verified"] is can_contain
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["handoff_durability"]["enabled"] is True
    assert "Conservative" in timed["handoff_durability"]["scope"]
    if can_contain:
        leaves = [node for node in timed["policy"]["nodes"] if node.get("containment_complete")]
        assert leaves
        assert all(contract["compromised_principal_arn"] in world["state"]["effective_denied_roles"]
                   for leaf in leaves for world in leaf["possible_worlds"])
    export = client.get(f"/api/analyses/{job['result_id']}/export").json()
    assert export["result"]["strategy"]["timed_model"] == timed


def test_scan_secret_encryption_and_worker_collection(workspace, monkeypatch):
    client, app, settings = workspace
    sign_in(client)
    secret = "sensitive external reference"
    queued = client.post("/api/jobs/scan", json={"regions": ["us-east-1"], "role_arn": "arn:aws:iam::123456789012:role/Audit", "external_id": secret})
    assert queued.status_code == 202 and secret not in queued.text
    snapshot, _ = configuration()
    for resource in snapshot["resources"]:
        resource["name"] = "Observed resource"
    for principal in snapshot["principals"]:
        principal["name"] = "Observed role"
    def collect(profile, regions, role, external, progress):
        assert external == secret
        progress(50, "Collecting configuration")
        return deepcopy(snapshot)
    monkeypatch.setattr("backend.app.aws_collector.collect_inventory", collect)
    with app.state.session_factory() as db:
        params = db.get(Job, queued.json()["id"]).params
        from backend.app.aws_cost_guard import policy_status
        assert params["cloud_cost_policy"] == policy_status()
        assert secret not in json.dumps(params)
        assert unseal(params["external_id_sealed"], settings.secret) == secret
    Worker(app.state.session_factory, settings).run_once()
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    assert client.get(f"/api/inventories/{job['result_id']}").json()["source"] == "live_aws"


def test_free_aws_policy_is_server_derived_and_profiles_do_not_resolve_credentials(workspace, monkeypatch):
    from backend.app.aws_cost_guard import policy_status
    client, _, _ = workspace
    health = client.get("/api/health").json()
    assert health["mode"] == "free_aws_metadata"
    assert health["cloud_access_enabled"] is True
    assert health["cloud_cost_policy"] == policy_status()
    sign_in(client)

    class LocalConfig:
        available_profiles = ["configured-static-profile"]
        region_name = None

        def get_credentials(self):
            pytest.fail("Listing profiles must not resolve any credentials")

        def client(self, *args, **kwargs):
            pytest.fail("Listing profiles must not create an AWS client")

    monkeypatch.setattr("backend.app.aws_collector.boto3.Session", lambda: LocalConfig())
    profiles = client.get("/api/aws/profiles").json()
    assert profiles["profiles"] == ["configured-static-profile"]
    assert profiles["default_region"] is None
    assert profiles["cloud_cost_policy"] == policy_status()
    # Users cannot provide an alternate or more permissive policy in a job.
    denied = client.post("/api/jobs/scan", json={"regions": ["us-east-1"],
                         "cloud_cost_policy": {"allowed_services": ["kms"]}})
    assert denied.status_code == 422


@pytest.mark.parametrize("saved_policy", [{"id": "obsolete-policy"}, {}, None, "invalid"])
def test_queued_changed_or_malformed_cost_policy_fails_before_aws(workspace, monkeypatch, saved_policy):
    client, app, settings = workspace
    sign_in(client)
    queued = client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}).json()
    with app.state.session_factory() as db:
        job = db.get(Job, queued["id"])
        job.params = {**job.params, "cloud_cost_policy": saved_policy}
        db.commit()

    def forbidden(*args, **kwargs):
        pytest.fail("Changed or malformed cost policy must fail before any collection")

    monkeypatch.setattr("backend.app.aws_collector.collect_inventory", forbidden)
    Worker(app.state.session_factory, settings).run_once()
    result = client.get(f"/api/jobs/{queued['id']}").json()
    assert result["status"] == "failed"
    assert "free AWS request policy changed" in result["error"]
    assert client.get("/api/inventories").json()["items"] == []


def test_worker_expired_lease_and_single_claim(workspace):
    client, app, settings = workspace
    sign_in(client)
    queued = client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}).json()
    first, second = Worker(app.state.session_factory, settings), Worker(app.state.session_factory, settings)
    assert first.claim() == queued["id"]
    assert second.claim() is None
    with app.state.session_factory() as db:
        job = db.get(Job, queued["id"])
        job.lease_until = time.time() - 1
        db.commit()
    assert second.claim() is None
    assert client.get(f"/api/jobs/{queued['id']}").json()["status"] == "failed"


def test_running_scan_cancellation_preserves_no_partial_inventory(workspace, monkeypatch):
    client, app, settings = workspace
    sign_in(client)
    queued = client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}).json()
    def collect(profile, regions, role, external, progress):
        assert client.post(f"/api/jobs/{queued['id']}/cancel").status_code == 200
        progress(50, "Next collection step")
        pytest.fail("Cancellation must interrupt the collector")
    monkeypatch.setattr("backend.app.aws_collector.collect_inventory", collect)
    Worker(app.state.session_factory, settings).run_once()
    assert client.get(f"/api/jobs/{queued['id']}").json()["status"] == "cancelled"
    assert client.get("/api/inventories").json()["items"] == []


def test_limits_schema_and_empty_workspace(workspace):
    client, _, _ = workspace
    sign_in(client)
    assert client.get("/api/overview").json()["counts"] == {"inventories": 0, "resources": 0, "contracts": 0, "analyses": 0, "active_jobs": 0, "findings": 0, "data_sources": 0, "telemetry_events": 0, "sbom_findings": 0, "live_transactions": 0}
    assert client.post("/api/jobs/scan", json={"regions": ["us-east-1"], "access_key": "not-accepted"}).status_code == 422
    oversized = client.post("/api/inventories/import", content=iter([b"x" * (1024 * 1024)] * 26))
    assert oversized.status_code == 413
    for value in (float("nan"), float("inf"), -1):
        with pytest.raises(ValueError):
            Harden(analysis_id="id", weights={"control": value})
        with pytest.raises(ValueError):
            Validation(description="Restore", repair_step_minutes={"kms:EnableKey": value})
    assert client.get("/api/no-such-endpoint").status_code == 404


def test_password_exact_whitespace():
    password = "  spaces are significant  "
    hashed = auth.password_hash(password)
    assert auth.password_matches(password, hashed)
    assert not auth.password_matches(password.strip(), hashed)


def test_free_mode_blocks_cloud_api_and_existing_queued_scans(workspace, monkeypatch):
    client, app, settings = workspace
    sign_in(client)
    queued = client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}).json()
    free_settings = replace(settings, cloud_access_enabled=False)
    def forbidden(*args, **kwargs):
        pytest.fail("Free mode must not call any AWS collector")
    monkeypatch.setattr("backend.app.aws_collector.collect_inventory", forbidden)
    Worker(app.state.session_factory, free_settings).run_once()
    assert client.get(f"/api/jobs/{queued['id']}").json()["status"] == "failed"
    with TestClient(create_app(free_settings, worker_enabled=False)) as free_client:
        free_client.cookies.update(client.cookies)
        free_client.headers["X-CSRF-Token"] = client.headers["X-CSRF-Token"]
        assert free_client.get("/api/health").json()["mode"] == "free_local"
        profiles = free_client.get("/api/aws/profiles").json()
        assert profiles["cloud_access_enabled"] is False and profiles["profiles"] == []
        assert free_client.post("/api/jobs/scan", json={"regions": ["us-east-1"]}).status_code == 403
        # Local verification remains fully usable with the same input contract.
        _, contract, _ = import_and_contract(free_client)
        queued_analysis = free_client.post("/api/jobs/analyze", json={"contract_id": contract["id"]}).json()
        Worker(app.state.session_factory, free_settings).run_once()
        result = free_client.get(f"/api/jobs/{queued_analysis['id']}").json()
        assert result["status"] == "succeeded"


def test_recoverability_job_persists_and_exports_actual_result(workspace):
    client, app, settings = workspace
    sign_in(client)
    _, contract, _ = import_and_contract(client)
    queued = client.post('/api/jobs/recoverability', json={'contract_id': contract['id']})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once()
    job = client.get('/api/jobs/' + queued.json()['id']).json()
    assert job['status'] == 'succeeded', job
    with app.state.session_factory() as db:
        analysis = db.scalar(select(Analysis))
        assert analysis.result['exploration']['attack_states'] > 0
        exported = client.get(f'/api/analyses/{analysis.id}/export')
        assert exported.status_code == 200
        assert 'attack_states' in exported.text
