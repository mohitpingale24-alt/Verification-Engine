from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import zipfile

import pytest
from alembic import command
from sqlalchemy import func, select

from backend.app.lab.checker import verify_bundle
from backend.app import operational_lab
from backend.app.database import Inventory, Job, P9LabRun, VulnerabilityFinding
from backend.tests.gate_helpers import add_collaborator, drain, login_as, sign_in, workspace
from backend.tests.test_m02_merged_chain import _cfg_for


REQUEST = {"authorize_disposable_failure": True}


def test_owner_queues_isolated_sqlite_lab_and_exports_evidence(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    assert client.post("/api/jobs/operational-lab", json={}).status_code == 422
    assert client.post("/api/jobs/operational-lab", json={**REQUEST, "adapter": "postgres"}).status_code == 409
    queued = client.post("/api/jobs/operational-lab", json=REQUEST)
    assert queued.status_code == 202, queued.text
    assert client.post("/api/jobs/operational-lab", json=REQUEST).status_code == 409
    assert drain(app) == 1
    with app.state.session_factory() as db:
        job = db.get(Job, queued.json()["id"])
        assert job.status == "succeeded", job.error
        run_id = job.result_id
        assert db.scalar(select(func.count()).select_from(Inventory)) == 0
        assert db.scalar(select(func.count()).select_from(VulnerabilityFinding)) == 0

    listing = client.get("/api/operational-lab/runs")
    assert listing.status_code == 200
    assert [item["id"] for item in listing.json()["items"]] == [run_id]
    url = f"/api/operational-lab/runs/{run_id}"
    run = client.get(url).json()
    assert run["verdict"] == "holds_within_bounds", run
    assert run["manifest"]["exposure_input_class"] == "synthetic_fixture"
    assert [step["step"] for step in run["steps"]] == [f"L{i}" for i in range(1, 12)]
    # Fix A (MacBook ruling 2026-12-08): the L1 projection the L5/L7
    # synthesis runs against is schema 7 — synthesize() raises on
    # anything else (policy_synthesis.py:211).
    assert run["steps"][0]["output"]["schema_version"] == 7
    rejected = run["steps"][4]["output"]["proposal"]
    preferred = run["steps"][6]["output"]["proposal"]
    assert rejected["status"] == "rejected" and preferred["status"] == "verified"
    assert preferred["verification"] == "verified"
    assert rejected["graph_fingerprint"] == preferred["graph_fingerprint"]
    assert rejected["job_id"] != preferred["job_id"]
    assert run["steps"][5]["output"]["proposal_id"] == rejected["id"]

    recovered = [case for case in run["steps"][7]["output"]["outcomes"].values()
                 if case["observed"] == "recovered"]
    assert recovered and all(case["rows_lost"] == 0 for case in recovered)
    evidence = client.get(f"{url}/export")
    assert evidence.status_code == 200
    with zipfile.ZipFile(io.BytesIO(evidence.content)) as bundle:
        manifest = json.loads(bundle.read("package-manifest.json"))
        assert manifest["run_id"] == run_id
        assert set(bundle.namelist()) == set(manifest["files"]) | {"package-manifest.json"}
        for name, expected in manifest["files"].items():
            assert hashlib.sha256(bundle.read(name)).hexdigest() == expected
        exported_steps = json.loads(bundle.read("run.json"))["steps"]
        assert exported_steps == run["steps"]
        recovery = exported_steps[7]["output"]["recovery_bundles"]
        assert recovery
        for observed_bundle in recovery.values():
            assert verify_bundle(observed_bundle)["status"] == "verified"

    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.get("/api/operational-lab/runs").status_code == 403
    assert client.get(url).status_code == 403
    assert client.get(f"{url}/export").status_code == 403
    assert client.post("/api/jobs/operational-lab", json=REQUEST).status_code == 403


def test_parallel_admission_and_queued_cancellation(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: client.post("/api/jobs/operational-lab", json=REQUEST), range(2)))
    assert sorted(result.status_code for result in responses) == [202, 409]
    job_id = next(result.json()['id'] for result in responses if result.status_code == 202)
    assert client.post(f'/api/jobs/{job_id}/cancel').status_code == 200
    assert drain(app) == 0
    with app.state.session_factory() as db:
        assert db.get(Job, job_id).status == 'cancelled'
        assert db.scalar(select(func.count()).select_from(P9LabRun)) == 0


def test_mid_run_cancellation_prevents_durable_publication(workspace, monkeypatch):
    client, app, _, _ = workspace
    sign_in(client)
    queued = client.post("/api/jobs/operational-lab", json=REQUEST)
    assert queued.status_code == 202
    job_id = queued.json()['id']
    called = []
    def interrupt(_adapters, checkpoint):
        assert client.post(f'/api/jobs/{job_id}/cancel').status_code == 200
        called.append(True)
        checkpoint()
        pytest.fail('checkpoint did not interrupt')
    monkeypatch.setattr(operational_lab, '_l8_recover', interrupt)
    assert drain(app) == 1
    assert called == [True]
    with app.state.session_factory() as db:
        row = db.get(Job, job_id)
        assert row.status == 'cancelled' and row.result_id is None
        assert db.scalar(select(func.count()).select_from(P9LabRun)) == 0
    assert client.post("/api/jobs/operational-lab", json=REQUEST).status_code == 202


def test_downgrade_refuses_to_discard_completed_evidence(workspace):
    client, app, settings, _ = workspace
    sign_in(client)
    queued = client.post("/api/jobs/operational-lab", json=REQUEST)
    assert queued.status_code == 202
    assert drain(app) == 1
    with pytest.raises(RuntimeError, match='discard persisted laboratory evidence'):
        command.downgrade(_cfg_for(settings.database_url), '0026')
    with app.state.session_factory() as db:
        row = db.get(Job, queued.json()['id'])
        assert db.get(P9LabRun, row.result_id).export_content
