import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import Audit, CollectedResource, CollectionRun, DataSource, DomainRelationship, Inventory, Job, SbomComponent, SbomScan, TelemetryEvent, User
from backend.app.relationships import canonical_resource_id
from backend.app.data_collection import adapters
from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection import service as service_module
from backend.app.data_collection.live_env import tick_now
from backend.app.data_collection.service import _run_sbom_scan, queue_due_collections, remove_data_source, run_collection
from backend.app.main import create_app
from backend.app.worker import Cancelled, Worker


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


@pytest.fixture
def workspace(tmp_path):
    with auth._lock:
        auth._attempts.clear()
    settings = Settings(tmp_path, f"sqlite:///{tmp_path / 'workspace.db'}", "test-secret-" * 4,
                        ("http://testserver",), frontend_dist=tmp_path / "frontend", cloud_access_enabled=True)
    app = create_app(settings, worker_enabled=False)
    with TestClient(app) as client:
        yield client, app, settings, tmp_path


# F4 (b): same helper as F3's gate files (D10/combined_failures/D8).
def _outside_root(name: str) -> Path:
    """Fresh scratch directory usable as a collection root on any host.

    On macOS every temp dir resolves under /private, and a collection root
    under a denied prefix can never be approved (validate_collection_root
    runs the full denied check) — so a root built on tempfile.mkdtemp()
    registers 422 there. Fall back to the user home when the default temp
    dir is denied; the app's own denied_reason() decides, so this tracks
    the enforcement instead of hardcoding the prefix list.
    """
    from backend.app.data_collection.boundaries import denied_reason
    candidate = Path(tempfile.mkdtemp(prefix=f"{name}-"))
    if denied_reason(candidate.resolve()) is None:
        return candidate
    shutil.rmtree(candidate, ignore_errors=True)
    base = Path.home() / ".cache" / "csx-gate-tests"
    base.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{name}-", dir=str(base)))


def sign_in(client):
    result = client.post("/api/auth/setup", json={"name": "Test administrator", "email": "admin@example.test",
                                                 "password": "Strong test passphrase 42"})
    assert result.status_code == 201, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]
    return result.json()


def login_as(client, email, password):
    result = client.post("/api/auth/login", json={"email": email, "password": password})
    assert result.status_code == 200, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]
    return result.json()


def add_reviewer(client):
    member = client.post("/api/team", json={"name": "Reviewer", "email": "reviewer@example.test",
                                            "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text


def drain(app):
    worker = Worker(app.state.session_factory, app.state.settings)
    processed = 0
    while worker.run_once():
        processed += 1
        if processed > 20:
            break
    return processed


def make_source(client, kind, name, **extra):
    body = {"kind": kind, "name": name, **extra}
    result = client.post("/api/data-sources", json=body)
    assert result.status_code == 201, result.text
    return result.json()


def approve_pg_destination(client, host, port=5432, **extra):
    # Migration 0014: postgres sources need an allowlisted destination
    # before creation; remote destinations also need sslmode=require
    # in the DSN itself (see the call sites).
    result = client.post("/api/pg-destinations", json={"host": host, "port": port, **extra})
    assert result.status_code == 201, result.text
    return result.json()


def sync_and_drain(client, app, source_id):
    result = client.post(f"/api/data-sources/{source_id}/sync")
    assert result.status_code == 202, result.text
    drain(app)
    runs = client.get(f"/api/data-sources/{source_id}/runs").json()["items"]
    assert runs, "no collection run recorded"
    return runs[0]


def fixture_project(tmp_path):
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "requirements.txt").write_text("requests==2.31.0\nflask==2.0.0\n")
    (root / "README.md").write_text("# demo project\n")
    return root


def test_create_test_sync_dedup_and_drift(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Demo project", path=str(root))
    assert source["status"] == "never_synced"
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "ok", tested
    assert tested["discovered"] and tested["discovered"] >= 3
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["new_count"] == run["discovered"] and run["changed_count"] == 0
    assert run["inventory_id"]
    inventory = client.get(f"/api/inventories/{run['inventory_id']}").json()
    assert inventory["resource_count"] == run["discovered"]
    assert inventory["source"] == "collection"
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert len(resources) == run["discovered"]
    assert {r["id"] for r in resources} == {r["id"] for r in
                                            client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]}
    telemetry = client.get("/api/telemetry").json()["items"]
    assert telemetry
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["new_count"] == 0 and run2["changed_count"] == 0
    (root / "src" / "app.py").write_text("print('hello world')\n")
    run3 = sync_and_drain(client, app, source["id"])
    assert run3["changed_count"] >= 1, run3
    changed = client.get(f"/api/data-sources/{source['id']}/resources?change=changed").json()["items"]
    assert any("app.py" in r["external_id"] for r in changed)
    overview = client.get("/api/overview").json()["counts"]
    assert overview["data_sources"] == 1 and overview["telemetry_events"] > 0


def test_sqlite_and_git_sources(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    db_path = tmp_path / "sample.db"
    db = sqlite3.connect(str(db_path))
    db.execute("CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, total_cents INTEGER)")
    db.execute("INSERT INTO customers VALUES(1, 'demo')")
    db.commit()
    db.close()
    source = make_source(client, "sqlite_db", "Sample DB", path=str(db_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    kinds = {r["kind"] for r in client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]}
    assert {"sqlite_database", "sqlite_table"} <= kinds
    if shutil.which("git"):
        repo = tmp_path / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.test"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
        (repo / "main.py").write_text("x = 1\n")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "initial"], check=True)
        git_source = make_source(client, "git_repo", "Demo repo", path=str(repo))
        run = sync_and_drain(client, app, git_source["id"])
        assert run["status"] == "succeeded", run
        resources = client.get(f"/api/data-sources/{git_source['id']}/resources").json()["items"]
        assert resources[0]["kind"] == "git_repository"
        assert resources[0]["details"]["recent_commits"] == 1


def test_connection_failure_records_error_without_resources(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "Missing dir", path=str(tmp_path / "nonexistent" / "path-xyz"))
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed"
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    assert run["error"]
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert resources == []
    detail = client.get(f"/api/data-sources/{source['id']}").json()
    assert detail["status"] == "error" and detail["last_error"]


def test_postgres_failure_and_dsn_redaction(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    approve_pg_destination(client, "8.8.8.8", port=1)
    source = make_source(client, "postgres_db", "Unreachable PG",
                         dsn="postgresql://pguser:super-secret-9@8.8.8.8:1/nodb?sslmode=require")
    assert "super-secret-9" not in json.dumps(source)
    assert source["config_summary"].get("host") == "8.8.8.8"
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "failed", tested
    assert "super-secret-9" not in json.dumps(tested)


def test_container_env_unsupported_without_docker(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    if shutil.which("docker"):
        pytest.skip("docker is present here")
    source = make_source(client, "container_env", "Containers")
    tested = client.post(f"/api/data-sources/{source['id']}/test").json()
    assert tested["status"] == "unsupported", tested


def test_log_redaction(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text("2026-11-29 INFO user alice logged in\n"
                        "2026-11-29 ERROR password=hunter2secret login failed\n"
                        "2026-11-29 ERROR key AKIAIOSFODNN7EXAMPLE leaked\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    body = json.dumps(client.get("/api/telemetry").json())
    assert "hunter2secret" not in body
    assert "AKIAIOSFODNN7EXAMPLE" not in body
    assert "redacted" in body


def test_sbom_generation_and_offline_scan_reports_unknown_not_clean(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    sbom, components = sbom_module.generate_sbom(str(root), settings=settings,
                                                 factory=app.state.session_factory)
    assert sbom["bomFormat"] == "CycloneDX"
    assert {c["name"] for c in components} == {"requests", "flask"}
    assert sbom_module.sbom_sha256(sbom)
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    drain(app)
    scan = client.get(f"/api/sbom-scans/{created.json()['id']}").json()
    assert scan["status"] == "unknown", scan
    assert scan["advisory_stale"] is True
    assert scan["component_count"] == 2
    assert scan["finding_count"] == 0


def test_sbom_scan_with_stubbed_osv_records_real_findings(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)

    def stub_fetcher(payload):
        assert payload["queries"]
        vuln = {"id": "GHSA-2c2m-59x9-fr3g",
                "summary": "Stubbed advisory for test only",
                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                              "ranges": [{"type": "ECOSYSTEM",
                                          "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]}
        # N2 conformance: one result per queried component (the real OSV
        # contract) — the full vuln rides on the requests query, the
        # other components answer with no advisories.
        return {"results": [{"vulns": [vuln] if q["package"]["name"] == "requests" else []}
                            for q in payload["queries"]]}

    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user", fetcher=stub_fetcher,
                   settings=app.state.settings, secret=app.state.settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["finding_count"] == 1
    finding = scan["findings"][0]
    assert finding["advisory_id"] == "GHSA-2c2m-59x9-fr3g"
    assert finding["component_name"] == "requests"
    assert finding["fixed_version"] == "2.32.0"
    assert finding["severity"] == "high"


def test_sbom_import_and_cloud_import(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    cyclonedx = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                 "components": [{"type": "library", "name": "requests", "version": "2.31.0",
                                 "purl": "pkg:pypi/requests@2.31.0"},
                                {"type": "library", "name": "flask", "version": "2.0.0",
                                 "purl": "pkg:pypi/flask@2.0.0"}]}
    sbom_path = tmp_path / "sbom.json"
    sbom_path.write_text(json.dumps(cyclonedx))
    source = make_source(client, "sbom_import", "Vendor SBOM", path=str(sbom_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert {r["name"] for r in resources} == {"requests", "flask"}
    inventory_path = tmp_path / "inventory.json"
    payload = {"account_id": "123456789012", "regions": ["us-east-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [{"id": "arn:aws:ec2:us-east-1:123456789012:instance/i-1", "type": "ec2_instance",
                              "account_id": "123456789012", "region": "us-east-1", "name": "i-1",
                              "properties": {}, "tags": {}, "evidence": {}}],
               "principals": [], "relationships": [], "gaps": []}
    inventory_path.write_text(json.dumps(payload))
    cloud = make_source(client, "cloud_import", "Exported inventory", path=str(inventory_path))
    run = sync_and_drain(client, app, cloud["id"])
    assert run["status"] == "succeeded", run
    assert run["inventory_id"]
    imported = client.get(f"/api/inventories/{run['inventory_id']}").json()
    assert imported["resource_count"] == 1


def test_live_environment_start_tick_stop_and_restart(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    started = client.post("/api/live-environment/start").json()
    assert started["status"] == "running", started
    assert started["db_path"] and started["db_path"].endswith("live-env/live.db")
    assert tick_now(app.state.session_factory, settings) is not None
    assert tick_now(app.state.session_factory, settings) is not None
    live_db = sqlite3.connect(started["db_path"])
    assert live_db.execute("SELECT COUNT(*) FROM orders").fetchone()[0] == 2
    assert live_db.execute("SELECT COUNT(*) FROM payments").fetchone()[0] == 2
    assert live_db.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0] == 2
    live_db.close()
    status = client.get("/api/live-environment").json()
    assert status["transaction_count"] == 2 and status["order_count"] == 2
    sources = client.get("/api/data-sources").json()["items"]
    assert any(s["name"] == "Reference payments environment" and s["kind"] == "sqlite_db" for s in sources)
    live_source = next(s for s in sources if s["name"] == "Reference payments environment")
    run = sync_and_drain(client, app, live_source["id"])
    assert run["status"] == "succeeded", run
    stopped = client.post("/api/live-environment/stop").json()
    assert stopped["status"] == "stopped"
    assert tick_now(app.state.session_factory, settings) is None
    fresh_settings = Settings(tmp_path, f"sqlite:///{tmp_path / 'workspace.db'}", "test-secret-" * 4,
                              ("http://testserver",), frontend_dist=tmp_path / "frontend", cloud_access_enabled=True)
    fresh_app = create_app(fresh_settings, worker_enabled=False)
    with TestClient(fresh_app) as fresh_client:
        login = fresh_client.post("/api/auth/login", json={"email": "admin@example.test",
                                                           "password": "Strong test passphrase 42"})
        assert login.status_code == 200, login.text
        fresh_client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
        assert fresh_client.get("/api/live-environment").json()["status"] == "stopped"
        assert fresh_client.get("/api/live-environment").json()["transaction_count"] == 2


def test_scheduled_collection_queues_once(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Scheduled project", path=str(root), schedule_seconds=60)
    with app.state.session_factory() as db:
        record = db.get(DataSource, source["id"])
        record.next_due_at = time.time() - 1
        db.commit()
    queued = queue_due_collections(app.state.session_factory)
    assert len(queued) == 1
    assert queue_due_collections(app.state.session_factory) == []
    drain(app)
    runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
    assert runs and runs[0]["status"] == "succeeded"


def test_reassessment_flagged_when_collected_resource_changes(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Contract project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    from backend.app.database import RecoveryContract
    with app.state.session_factory() as db:
        contract = RecoveryContract(name="Local contract", snapshot_id=run["inventory_id"], body={},
                                    created_by=db.scalar(select(DataSource).where(
                                        DataSource.id == source["id"])).created_by)
        db.add(contract)
        db.commit()
        contract_id = contract.id
    (root / "README.md").write_text("# demo project changed\n")
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["summary"]["reassessment_needed"] is True
    assert contract_id in run2["summary"]["contract_ids"]


def test_pause_update_and_owner_only_delete(workspace):
    client, app, settings, tmp_path = workspace
    owner = sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Pausable", path=str(root))
    updated = client.put(f"/api/data-sources/{source['id']}", json={"enabled": False}).json()
    assert updated["enabled"] is False
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 409
    member = client.post("/api/team", json={"name": "Reviewer", "email": "reviewer@example.test",
                                            "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text
    login = client.post("/api/auth/login", json={"email": "reviewer@example.test",
                                                 "password": "Reviewer passphrase 42"})
    assert login.status_code == 200, login.text
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    assert client.delete(f"/api/data-sources/{source['id']}").status_code == 403
    assert client.get(f"/api/data-sources/{source['id']}").status_code == 200

FAKE_GHP_TOKEN = "ghp_" + "f4k3t0k3n" * 4


def test_bare_github_token_redacted_end_to_end(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "app.log"
    log_path.write_text(
        "2026-11-29T10:00:00Z INFO service started\n"
        f"2026-11-29T10:01:00Z INFO user login succeeded token={FAKE_GHP_TOKEN}\n"
        f"2026-11-29T10:03:00Z ERROR deployment failed with bare credential {FAKE_GHP_TOKEN} in message\n")
    source = make_source(client, "app_logs", "App logs", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    body = json.dumps(client.get("/api/telemetry").json())
    assert FAKE_GHP_TOKEN not in body
    assert body.count("[redacted]") >= 2


def _insert_legacy_telemetry(db, message, details):
    """Insert a telemetry row bypassing the write-time redaction hook,
    simulating a row stored before the hook existed."""
    db.execute(text("INSERT INTO telemetry_events (id, source_id, kind, message, details, created_at) "
                    "VALUES (:id, NULL, 'log', :message, :details, :created_at)"),
               {"id": str(uuid.uuid4()), "message": message,
                "details": json.dumps(details), "created_at": time.time()})


def test_telemetry_write_time_redaction(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        db.add(TelemetryEvent(source_id=None, kind="log",
                              message=f"leaked credential {FAKE_GHP_TOKEN} in message",
                              details={"line": f"token {FAKE_GHP_TOKEN}"}))
        db.commit()
    with app.state.session_factory() as db:
        row = db.scalars(select(TelemetryEvent)).one()
        assert FAKE_GHP_TOKEN not in row.message
        assert FAKE_GHP_TOKEN not in json.dumps(row.details)


def test_telemetry_redaction_repair_endpoint(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        _insert_legacy_telemetry(db, f"leaked credential {FAKE_GHP_TOKEN} in message",
                                 {"line": f"token {FAKE_GHP_TOKEN}"})
        db.add(TelemetryEvent(source_id=None, kind="log",
                              message="clean line, nothing secret", details={}))
        db.commit()
    repaired = client.post("/api/admin/telemetry-redaction-repair")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json() == {"scanned": 2, "repaired": 1}
    body = json.dumps(client.get("/api/telemetry").json())
    assert FAKE_GHP_TOKEN not in body
    with app.state.session_factory() as db:
        rows = db.scalars(select(Audit).where(Audit.action == "telemetry.redaction_repair")).all()
        assert len(rows) == 1
        assert rows[0].details == {"scanned": 2, "repaired": 1}
    add_reviewer(client)
    login_as(client, "reviewer@example.test", "Reviewer passphrase 42")
    assert client.post("/api/admin/telemetry-redaction-repair").status_code == 403


def test_filesystem_boundary_rejections(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    home = Path.home()
    cases = [
        ("local_directory", "SSH dir", {"path": str(home / ".ssh")}),
        ("local_directory", "Traversal", {"path": str(tmp_path / "project" / ".." / ".ssh")}),
        ("app_logs", "System dir", {"path": "/etc"}),
        ("sbom_import", "SBOM under ssh", {"path": str(home / ".ssh" / "sbom.json")}),
    ]
    for kind, name, extra in cases:
        result = client.post("/api/data-sources", json={"kind": kind, "name": name, **extra})
        assert result.status_code == 422, (kind, name, result.text)
    cred = tmp_path / "id_rsa"
    cred.write_text("fake key material")
    result = client.post("/api/data-sources", json={"kind": "sqlite_db", "name": "Key file", "path": str(cred)})
    assert result.status_code == 422, result.text


def test_symlink_escape_rejected_at_create_and_skipped_at_collection(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    outside = Path(tempfile.mkdtemp())
    try:
        (outside / "secret.txt").write_text("outside content\n")
        (outside / "inner").mkdir(exist_ok=True)
        (outside / "inner" / "file.txt").write_text("inner\n")
        root = fixture_project(tmp_path)
        link = root / "escape-dir"
        link.symlink_to(outside / "inner", target_is_directory=True)
        result = client.post("/api/data-sources", json={
            "kind": "local_directory", "name": "Escaped link", "path": str(link)})
        assert result.status_code == 422, result.text
        source = make_source(client, "local_directory", "Project", path=str(root))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "succeeded", run
        link.unlink()
        file_link = root / "escape.txt"
        file_link.symlink_to(outside / "secret.txt")
        run2 = sync_and_drain(client, app, source["id"])
        assert run2["status"] == "succeeded", run2
        resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
        assert not any("secret.txt" in r["external_id"] or "escape.txt" in r["external_id"]
                       or "escape-dir" in r["external_id"] for r in resources)
        with app.state.session_factory() as db:
            inventory = db.get(Inventory, run2["inventory_id"])
            assert any("symlink escape" in (gap.get("message") or "")
                       for gap in inventory.payload.get("gaps", []))
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_collection_roots_api(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    roots = client.get("/api/collection-roots").json()
    assert roots["defaults"] == [
        {"path": str(Path(__file__).resolve().parents[2]), "label": "Repository"},
        {"path": str(tmp_path.resolve()), "label": "Application data"},
    ]
    assert roots["items"] == []
    outside = _outside_root("collection-roots")
    try:
        (outside / "notes.txt").write_text("hello\n")
        created = client.post("/api/collection-roots", json={"path": str(outside)})
        assert created.status_code == 201, created.text
        root_id = created.json()["id"]
        assert client.get("/api/collection-roots").json()["items"][0]["path"] == str(outside.resolve())
        source = make_source(client, "local_directory", "Outside notes", path=str(outside))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "succeeded", run
        add_reviewer(client)
        login_as(client, "reviewer@example.test", "Reviewer passphrase 42")
        assert client.post("/api/collection-roots", json={"path": str(outside)}).status_code == 403
        assert client.delete(f"/api/collection-roots/{root_id}").status_code == 403
        login_as(client, "admin@example.test", "Strong test passphrase 42")
        assert client.delete(f"/api/collection-roots/{root_id}").status_code == 204
        assert client.delete(f"/api/collection-roots/{root_id}").status_code == 404
        assert client.get("/api/collection-roots").json()["items"] == []
        assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 202
        drain(app)
        runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
        assert runs and runs[0]["status"] == "failed", runs
        assert "approved collection roots" in (runs[0]["error"] or "")
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_remove_source_deletes_owned_rows_preserves_inventory_and_audit(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Removable", path=str(root), schedule_seconds=60)
    with app.state.session_factory() as db:
        record = db.get(DataSource, source["id"])
        record.next_due_at = time.time() - 1
        db.commit()
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory_id = run["inventory_id"]
    created = client.post("/api/sbom-scans", json={"source_id": source["id"], "target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    drain(app)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["component_count"] == 2, scan
    with app.state.session_factory() as db:
        audit_before = db.scalar(select(func.count()).select_from(Audit))
        telemetry_before = db.scalar(select(func.count()).select_from(TelemetryEvent).where(
            TelemetryEvent.source_id == source["id"]))
    assert telemetry_before > 0
    deleted = client.delete(f"/api/data-sources/{source['id']}")
    assert deleted.status_code == 204, deleted.text
    assert client.get(f"/api/data-sources/{source['id']}").status_code == 404
    assert client.get(f"/api/data-sources/{source['id']}/runs").status_code == 404
    assert client.get(f"/api/data-sources/{source['id']}/resources").status_code == 404
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 404
    assert client.post(f"/api/data-sources/{source['id']}/test").status_code == 404
    assert client.get(f"/api/sbom-scans/{scan_id}").status_code == 404
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200
    assert client.delete(f"/api/data-sources/{source['id']}").status_code == 404
    assert queue_due_collections(app.state.session_factory) == []
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(CollectionRun).where(
            CollectionRun.source_id == source["id"])) == 0
        assert db.scalar(select(func.count()).select_from(CollectedResource).where(
            CollectedResource.source_id == source["id"])) == 0
        assert db.scalar(select(func.count()).select_from(TelemetryEvent).where(
            TelemetryEvent.source_id == source["id"])) == 0
        assert db.scalar(select(func.count()).select_from(SbomComponent)) == 0
        assert db.scalar(select(func.count()).select_from(Audit)) >= audit_before + 1
        removal = db.scalars(select(Audit).where(Audit.action == "data_source.deleted")).all()
        assert len(removal) == 1
        assert removal[0].details["inventories_preserved"] == 2
        assert removal[0].details["removed"]["collection_runs"] == 2
        assert removal[0].details["removed"]["collected_resources"] >= 1


def test_remove_source_with_reviewed_finding_and_linked_incidents(workspace, monkeypatch):
    """A1 (wave-2 item-6 fix): deleting a source whose scan has a reviewed
    finding used to 500 (FK violation on the findings delete — the review
    rows were never cleared). The delete must now succeed, the review
    goes with its finding, and incidents that link the finding or the
    source are kept with their nullable links cleared (they are
    investigation records with their own lifecycle)."""
    from backend.app.database import Incident, VulnerabilityFinding, VulnerabilityFindingReview
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Removable", path=str(root), schedule_seconds=60)
    with app.state.session_factory() as db:
        record = db.get(DataSource, source["id"])
        record.next_due_at = time.time() - 1
        db.commit()
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    inventory_id = run["inventory_id"]

    def stub_fetcher(payload):
        assert payload["queries"]
        advisory = {
            "id": "GHSA-2c2m-59x9-fr3g",
            "summary": "Stubbed advisory for test only",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": [{
                "package": {"name": "requests", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
            }],
        }
        return {"results": [
            {"vulns": [advisory] if query["package"]["name"] == "requests" else []}
            for query in payload["queries"]
        ]}

    def scan_with_stub(factory, scan_id, user_id, **kwargs):
        assert kwargs["settings"] is settings
        assert kwargs["secret"] == settings.secret
        return _run_sbom_scan(factory, scan_id, user_id, **{**kwargs, "fetcher": stub_fetcher})

    # Run the API-queued job through the worker and substitute only the OSV response.
    monkeypatch.setattr(service_module, "_run_sbom_scan", scan_with_stub)
    created = client.post("/api/sbom-scans", json={"source_id": source["id"], "target": str(root), "offline": False})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    drain(app)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["finding_count"] == 1
    vulns = client.get("/api/vulnerabilities?limit=100").json()["items"]
    assert vulns, "no findings published by the completed OSV scan"
    finding_id = vulns[0]["id"]
    with app.state.session_factory() as db:
        scan_job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).one()
        assert scan_job.status == "succeeded"
        assert scan_job.result_id == scan_id
        finding = db.scalars(select(VulnerabilityFinding).where(VulnerabilityFinding.scan_id == scan_id)).one()
        assert finding.id == finding_id
        assert finding.advisory_id == "GHSA-2c2m-59x9-fr3g"
        assert finding.component_name == "requests"
        assert db.scalar(text("PRAGMA foreign_keys")) == 1
        assert db.execute(text("PRAGMA foreign_key_check")).all() == []
    reviewed = client.post(f"/api/vulnerabilities/{finding_id}/review", json={"note": "checked"})
    assert reviewed.status_code == 200, reviewed.text
    linked = client.post(f"/api/vulnerabilities/{finding_id}/incidents",
                         json={"title": "finding incident", "severity": "high"})
    assert linked.status_code == 201, linked.text
    reported = client.post("/api/incidents", json={"kind": "report", "severity": "low",
                                                   "title": "source incident", "source_id": source["id"]})
    assert reported.status_code == 201, reported.text
    deleted = client.delete(f"/api/data-sources/{source['id']}")
    assert deleted.status_code == 204, deleted.text
    assert client.get(f"/api/data-sources/{source['id']}").status_code == 404
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(VulnerabilityFindingReview)) == 0
        incidents = db.scalars(select(Incident)).all()
        assert len(incidents) == 2
        assert all(i.finding_id is None and i.source_id is None for i in incidents)
        removal = db.scalars(select(Audit).where(
            Audit.action == "data_source.deleted", Audit.target_id == source["id"])).all()
        assert len(removal) == 1
        assert removal[0].details["removed"]["vulnerability_finding_reviews"] == 1
        assert removal[0].details["removed"]["incidents_unlinked"] == 2
        assert removal[0].details["removed"]["vulnerability_findings"] >= 1
        assert db.get(VulnerabilityFinding, finding_id) is None
        assert db.execute(text("PRAGMA foreign_key_check")).all() == []


def test_remove_source_cancels_queued_job_and_refuses_running_job(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Queued", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    assert client.delete(f"/api/data-sources/{source['id']}").status_code == 204
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        assert job.status == "cancelled"
        assert job.finished_at is not None
    other = make_source(client, "local_directory", "Running", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, other["id"]).created_by
        running = Job(kind="collection", params={"source_id": other["id"]},
                      created_by=owner_id, status="running")
        db.add(running)
        db.commit()
        running_id = running.id
    assert client.delete(f"/api/data-sources/{other['id']}").status_code == 409
    assert client.get(f"/api/data-sources/{other['id']}").status_code == 200
    with app.state.session_factory() as db:
        db.get(Job, running_id).status = "cancelled"
        db.commit()
    assert client.delete(f"/api/data-sources/{other['id']}").status_code == 204


def test_run_collection_aborts_when_source_removed_mid_run(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Doomed", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by
        inventory_count = db.scalar(select(func.count()).select_from(Inventory))
    real_discover = adapters.discover

    def deleting_discover(kind, config, **kwargs):
        result = real_discover(kind, config, **kwargs)
        remove_data_source(app.state.session_factory, source["id"], owner_id)
        return result

    monkeypatch.setattr(adapters, "discover", deleting_discover)
    run_id = run_collection(app.state.session_factory, source["id"], owner_id,
                            settings.secret, settings=app.state.settings)
    assert run_id
    with app.state.session_factory() as db:
        assert db.get(DataSource, source["id"]) is None
        assert db.scalar(select(func.count()).select_from(CollectionRun).where(
            CollectionRun.source_id == source["id"])) == 0
        assert db.scalar(select(func.count()).select_from(CollectedResource).where(
            CollectedResource.source_id == source["id"])) == 0
        assert db.scalar(select(func.count()).select_from(Inventory)) == inventory_count


def test_run_collection_reraises_cancelled(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Cancellable", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by

    def flaky_progress(percent, message):
        if percent >= 50:
            raise Cancelled()

    with pytest.raises(Cancelled):
        run_collection(app.state.session_factory, source["id"], owner_id,
                       settings.secret, progress=flaky_progress, settings=app.state.settings)
    with app.state.session_factory() as db:
        runs = db.scalars(select(CollectionRun).where(CollectionRun.source_id == source["id"])).all()
        assert len(runs) == 1 and runs[0].status == "cancelled"
        assert runs[0].finished_at is not None


def test_manual_sync_coalesces_to_one_job(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Coalesced", path=str(root))
    first = client.post(f"/api/data-sources/{source['id']}/sync")
    assert first.status_code == 202, first.text
    second = client.post(f"/api/data-sources/{source['id']}/sync")
    assert second.status_code == 200, second.text
    assert second.json()["id"] == first.json()["id"]
    with app.state.session_factory() as db:
        jobs = db.scalars(select(Job).where(Job.kind == "collection")).all()
        assert len(jobs) == 1
    drain(app)
    runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
    assert runs and runs[0]["status"] == "succeeded"


# --- Regression tests for second-pass defects D2-D10 (fake secrets only) ---

def test_json_import_size_cap_rejects_oversize_file(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(adapters, "MAX_JSON_IMPORT_BYTES", 10)
    sbom_path = tmp_path / "big-sbom.json"
    sbom_path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
    result = adapters.discover("sbom_import", {"path": str(sbom_path)},
                               settings=settings, factory=app.state.session_factory)
    assert result["status"] == "failed"
    assert "byte limit" in result["detail"]
    inv_path = tmp_path / "big-inventory.json"
    inv_path.write_text(json.dumps({"account_id": "local", "regions": ["local"], "resources": []}))
    result = adapters.discover("cloud_import", {"path": str(inv_path)},
                               settings=settings, factory=app.state.session_factory)
    assert result["status"] == "failed"
    assert "byte limit" in result["detail"]


def test_sbom_file_size_cap_rejects_oversize_file(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "MAX_SBOM_FILE_BYTES", 10)
    sbom_path = tmp_path / "big-sbom.json"
    sbom_path.write_text(json.dumps({"bomFormat": "CycloneDX", "components": []}))
    with pytest.raises(ValueError, match="byte limit"):
        sbom_module.generate_sbom(str(sbom_path), settings=settings,
                                  factory=app.state.session_factory)


def test_cancelled_sbom_scan_marks_scan_cancelled(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"source_id": None, "target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))

    def cancelling_progress(percent, message):
        raise Cancelled()

    with pytest.raises(Cancelled):
        _run_sbom_scan(app.state.session_factory, scan_id, owner_id, progress=cancelling_progress,
                       offline=True, settings=settings, secret=settings.secret)
    with app.state.session_factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "cancelled"
        assert scan.finished_at is not None


def test_worker_collection_with_deleted_run_fails_cleanly(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Vanishing run", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]

    def fake_run_collection(factory, source_id, user_id, secret, progress=None, settings=None, on_cancel=None):
        with factory() as db:
            run = CollectionRun(source_id=source_id, status="running", started_at=time.time(),
                                created_by=user_id)
            db.add(run)
            db.flush()
            run_id = run.id
            db.commit()
        with factory() as db:
            db.delete(db.get(CollectionRun, run_id))
            db.commit()
        return run_id

    monkeypatch.setattr(service_module, "run_collection", fake_run_collection)
    drain(app)
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        assert job.status == "failed"
        assert job.finished_at is not None


def test_worker_sbom_scan_with_deleted_scan_fails_cleanly(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"source_id": None, "target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    with app.state.session_factory() as db:
        job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).one()
        job_id = job.id

    def fake_run_sbom_scan(factory, scan_id_arg, user_id, secret="", progress=None, offline=False,
                           fetcher=None, settings=None, on_cancel=None):
        with factory() as db:
            db.delete(db.get(SbomScan, scan_id_arg))
            db.commit()
        return scan_id_arg

    monkeypatch.setattr(service_module, "run_sbom_scan", fake_run_sbom_scan)
    drain(app)
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        assert job.status == "failed"
        assert job.finished_at is not None


def test_discover_cancel_callback_stops_walk(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    with pytest.raises(Cancelled):
        adapters.discover("local_directory", {"path": str(root)},
                          settings=settings, factory=app.state.session_factory,
                          on_cancel=lambda: True)


def test_run_collection_honours_cancel_callback_mid_discover(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Mid-walk cancel", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by
    with pytest.raises(Cancelled):
        run_collection(app.state.session_factory, source["id"], owner_id, settings.secret,
                       settings=settings, on_cancel=lambda: True)
    with app.state.session_factory() as db:
        run = db.scalars(select(CollectionRun).where(CollectionRun.source_id == source["id"])).one()
        assert run.status == "cancelled"
        assert run.finished_at is not None


def test_external_scan_cancel_callback_checked_before_subprocess(workspace, tmp_path):
    with pytest.raises(Cancelled):
        sbom_module.run_external_scan("grype", tmp_path / "sbom.json", str(tmp_path),
                                      on_cancel=lambda: True)


def test_telemetry_message_redacted_at_write(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Raw telemetry", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by
    real_discover = adapters.discover

    def leaky_discover(kind, config, **kwargs):
        return {"status": "ok", "detail": "ok", "resources": [], "gaps": [],
                "telemetry": [{"kind": "log", "resource_id": None,
                               "message": f"leaked credential {FAKE_GHP_TOKEN} here", "details": {}}],
                "latency_ms": 0}

    monkeypatch.setattr(adapters, "discover", leaky_discover)
    run_id = run_collection(app.state.session_factory, source["id"], owner_id,
                            settings.secret, settings=settings)
    assert run_id
    with app.state.session_factory() as db:
        events = db.scalars(select(TelemetryEvent).where(TelemetryEvent.source_id == source["id"])).all()
        assert len(events) == 1
        assert FAKE_GHP_TOKEN not in events[0].message
        assert "[redacted]" in events[0].message


def test_telemetry_repair_processes_many_rows_in_batches(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        for index in range(104):
            db.add(TelemetryEvent(source_id=None, kind="log", message="clean line", details={}))
        _insert_legacy_telemetry(db, f"leaked credential {FAKE_GHP_TOKEN} in message", {})
        db.commit()
    repaired = client.post("/api/admin/telemetry-redaction-repair")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json() == {"scanned": 105, "repaired": 1}
    body = json.dumps(client.get("/api/telemetry").json())
    assert FAKE_GHP_TOKEN not in body
    with app.state.session_factory() as db:
        rows = db.scalars(select(Audit).where(Audit.action == "telemetry.redaction_repair")).all()
        assert len(rows) == 1
        assert rows[0].details == {"scanned": 105, "repaired": 1}


def test_audit_entry_redacts_token_in_details(workspace):
    from backend.app.database import audit as audit_fn
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
        audit_fn(db, owner_id, "test.audit.redaction", None,
                 {"note": f"leaked credential {FAKE_GHP_TOKEN} here"})
        db.commit()
    with app.state.session_factory() as db:
        row = db.scalars(select(Audit).where(Audit.action == "test.audit.redaction")).one()
        assert FAKE_GHP_TOKEN not in json.dumps(row.details)
        assert "[redacted]" in json.dumps(row.details)
    body = json.dumps(client.get("/api/audit", params={"q": "test.audit.redaction"}).json())
    assert FAKE_GHP_TOKEN not in body


def test_postgres_source_requires_owner_and_validates_dsn(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    member = client.post("/api/team", json={"name": "Colleague", "email": "collab@example.test",
                                            "password": "Colleague passphrase 42", "role": "collaborator"})
    assert member.status_code == 201, member.text
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    denied = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@127.0.0.1:5432/db"})
    assert denied.status_code == 403, denied.text
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    for bad_dsn in ("postgresql://user:pass@127.0.0.1:5432/db?options=-c+search_path%3Dpublic",
                    "postgresql://user:pass@127.0.0.1:5432/db?sslcert=/tmp/cert.pem",
                    "host=127.0.0.1 dbname=db options='-c search_path=public'",
                    "postgresql://user:pass@127.0.0.1:5432/db?sslkey=/tmp/key.pem"):
        rejected = client.post("/api/data-sources", json={
            "kind": "postgres_db", "name": "PG", "dsn": bad_dsn})
        assert rejected.status_code == 422, (bad_dsn, rejected.text)
    good = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert good.status_code == 422, good.text  # unlisted destination, before approval
    approve_pg_destination(client, "8.8.8.8")
    good = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert good.status_code == 201, good.text


def test_postgres_dsn_validation_unit_and_query_guard():
    from backend.app.data_collection.adapters import _postgres_query, validate_postgres_dsn
    validate_postgres_dsn("postgresql://user:pass@127.0.0.1:5432/db?sslmode=require")
    validate_postgres_dsn("host=127.0.0.1 dbname=db user=app")
    for bad in ("postgresql://u:p@127.0.0.1/db?service=myservice",
                "host=127.0.0.1 sslrootcert=/tmp/ca.pem",
                "postgresql://u:p@127.0.0.1/db?sslcrl=/tmp/crl.pem"):
        with pytest.raises(ValueError):
            validate_postgres_dsn(bad)
    rows, error = _postgres_query("postgresql://u:p@127.0.0.1/db?options=x", [("SELECT 1", ())])
    assert rows is None
    assert "options" in error


def test_discover_without_settings_or_factory_fails_closed(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    with pytest.raises(ValueError):
        adapters.discover("local_directory", {"path": str(root)})


# --- Regression tests for the six security layers (fake secrets only) ---

def test_cloud_import_truncates_and_redacts_payload(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(adapters, "MAX_RESOURCES", 2)
    payload = {"account_id": "123456789012", "regions": ["us-east-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [{"id": f"arn:aws:ec2:us-east-1:123456789012:instance/i-{n}",
                              "type": "ec2_instance", "account_id": "123456789012",
                              "region": "us-east-1", "name": f"i-{n}",
                              "properties": {"note": f"token {FAKE_GHP_TOKEN}"} if n == 1 else {},
                              "tags": {}, "evidence": {}} for n in (1, 2, 3)],
               "principals": [],
               "relationships": [{"source": "arn:aws:ec2:us-east-1:123456789012:instance/i-1",
                                  "target": "arn:aws:ec2:us-east-1:123456789012:instance/i-2",
                                  "kind": "runs_on"},
                                 {"source": "arn:aws:ec2:us-east-1:123456789012:instance/i-2",
                                  "target": "arn:aws:ec2:us-east-1:123456789012:instance/i-3",
                                  "kind": "runs_on"}],
               "gaps": []}
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(json.dumps(payload))
    result = adapters.discover("cloud_import", {"path": str(inventory_path)},
                               settings=settings, factory=app.state.session_factory)
    assert result["status"] == "ok", result
    assert len(result["resources"]) == 2
    assert len(result["inventory_payload"]["resources"]) == 2
    assert len(result["inventory_payload"]["relationships"]) == 1
    assert FAKE_GHP_TOKEN not in json.dumps(result)
    assert "[redacted]" in json.dumps(result["inventory_payload"])


def test_postgres_host_override_sslmode_and_private_addresses_rejected():
    from backend.app.data_collection.adapters import (_postgres_query, validate_postgres_dsn,
                                                      validate_postgres_host)
    for bad_dsn in ("postgresql://user:pass@8.8.8.8:5432/db?host=127.0.0.1",
                    "postgresql://user:pass@8.8.8.8:5432/db?sslmode=disable",
                    "postgresql://user:pass@8.8.8.8:5432/db?target_session_attrs=read-write"):
        with pytest.raises(ValueError):
            validate_postgres_dsn(bad_dsn)
    for bad_host in ("postgresql://user:pass@127.0.0.1:5432/db",
                     "postgresql://user:pass@169.254.169.254:80/db",
                     "postgresql://user:pass@[::1]:5432/db",
                     "postgresql://user:pass@10.0.0.5:5432/db",
                     "host=192.168.1.10 dbname=db"):
        with pytest.raises(ValueError, match="non-public"):
            validate_postgres_host(bad_host)
    rows, error = _postgres_query("postgresql://user:pass@127.0.0.1:5432/db",
                                  [("SELECT 1", ())])
    assert rows is None
    assert "non-public" in error


def test_postgres_test_and_sync_require_owner(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    member = client.post("/api/team", json={"name": "Colleague", "email": "collab2@example.test",
                                            "password": "Colleague passphrase 42", "role": "collaborator"})
    assert member.status_code == 201, member.text
    approve_pg_destination(client, "8.8.8.8")
    source = make_source(client, "postgres_db", "PG",
                         dsn="postgresql://user:pass@8.8.8.8:5432/db?sslmode=require")
    login_as(client, "collab2@example.test", "Colleague passphrase 42")
    assert client.post(f"/api/data-sources/{source['id']}/test").status_code == 403
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 403


def test_lease_expiry_fails_orphaned_collection_rows(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Orphaned", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by
        run = CollectionRun(source_id=source["id"], status="running", started_at=time.time(),
                            created_by=owner_id)
        db.add(run)
        db.add(Job(kind="collection", params={"source_id": source["id"]}, created_by=owner_id,
                   status="running", worker_id="dead-worker", lease_until=time.time() - 10))
        scan = SbomScan(source_id=source["id"], target=str(root), tool="pending", status="queued",
                        created_by=owner_id)
        db.add(scan)
        db.flush()
        scan_id = scan.id
        db.add(Job(kind="sbom_scan", params={"scan_id": scan_id}, created_by=owner_id,
                   status="running", worker_id="dead-worker", lease_until=time.time() - 10))
        db.commit()
    worker = Worker(app.state.session_factory, settings)
    assert worker.claim() is None
    with app.state.session_factory() as db:
        orphan = db.scalars(select(CollectionRun).where(
            CollectionRun.source_id == source["id"])).one()
        assert orphan.status == "failed"
        assert orphan.finished_at is not None
        assert db.get(SbomScan, scan_id).status == "failed"
        assert db.get(SbomScan, scan_id).finished_at is not None
        assert db.scalar(select(Job).where(Job.kind == "collection")).status == "failed"


def test_filesystem_layer_is_the_only_reader():
    repo = Path(__file__).resolve().parents[2]
    for name in ("backend/app/data_collection/adapters.py", "backend/app/data_collection/sbom.py"):
        text = (repo / name).read_text()
        for token in (".read_text(", ".read_bytes(", "os.listdir",
                    "_read_bytes_capped", "_read_text_capped"):
            assert token not in text, f"{name} reads the filesystem outside the layer: {token}"
        for pattern in (r"(?<!guarded_)rglob\(", r"(?<!guarded_)iterdir\("):
            assert not re.search(pattern, text), f"{name} reads the filesystem outside the layer: {pattern}"
        for match in re.finditer(r"(?<!url)(?<!P)open\(", text):
            raise AssertionError(f"{name} opens a file outside the layer at offset {match.start()}")


def test_budgets_are_centralized():
    from backend.app.data_collection import boundaries
    assert adapters.MAX_JSON_IMPORT_BYTES == boundaries.MAX_JSON_IMPORT_BYTES == 10 * 1024 * 1024
    assert sbom_module.MAX_SBOM_FILE_BYTES == boundaries.MAX_SBOM_FILE_BYTES == 10 * 1024 * 1024
    assert adapters.MAX_RESOURCES == boundaries.MAX_RESOURCES == 5000
    assert adapters.MAX_FILES == boundaries.MAX_FILES == 500
    assert sbom_module.MAX_SCAN_OUTPUT_BYTES == boundaries.MAX_SCAN_OUTPUT_BYTES == 10 * 1024 * 1024


def test_external_scan_timeout_kills_process(monkeypatch):
    import signal
    import sys

    children = []
    real_popen = subprocess.Popen

    def scanner(command, **kwargs):
        child = real_popen([sys.executable, "-c", "import time; time.sleep(60)"], **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", scanner)
    with pytest.raises(RuntimeError, match="timed out"):
        sbom_module.run_external_scan("grype", Path("/tmp/sbom.json"), "/tmp", timeout_seconds=1)
    assert len(children) == 1 and children[0].poll() == -signal.SIGKILL


def test_cancel_during_persistence_marks_run_cancelled(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Cancel in persist", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by
        inventory_before = db.scalar(select(func.count()).select_from(Inventory))

    def canned_discover(kind, config, **kwargs):
        return {"status": "ok", "detail": "ok",
                "resources": [{"kind": "local_file", "external_id": str(root / "src/app.py"),
                               "name": "app.py", "details": {}, "relationships": []}],
                "gaps": [], "telemetry": [], "latency_ms": 0}

    monkeypatch.setattr(adapters, "discover", canned_discover)
    with pytest.raises(Cancelled):
        run_collection(app.state.session_factory, source["id"], owner_id, settings.secret,
                       settings=settings, on_cancel=lambda: True)
    with app.state.session_factory() as db:
        run = db.scalars(select(CollectionRun).where(CollectionRun.source_id == source["id"])).one()
        assert run.status == "cancelled"
        assert run.finished_at is not None
        assert run.inventory_id is None
        assert db.scalar(select(func.count()).select_from(Inventory)) == inventory_before


def test_app_logs_details_line_is_redacted(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "secret.log"
    log_path.write_text(f"2026-11-29T10:01:00Z INFO user login succeeded token={FAKE_GHP_TOKEN}\n")
    result = adapters._app_logs({"path": str(log_path)}, False, settings=settings,
                                factory=app.state.session_factory)
    assert result["status"] == "ok", result
    body = json.dumps(result)
    assert FAKE_GHP_TOKEN not in body
    assert "[redacted]" in body


# Followed-hop producer leg (P5 gap, Addendum 336 ruling 1): a scan whose
# target is a collected non-release resource that CONTAINS a release
# artifact must write the HAS_SCAN edge the slice-1b correlator follows.
# The scanned resource here is a local_directory: the scanner only
# accepts absolute filesystem paths, so a pure workload id (an EC2
# instance id) fails at SBOM generation before Step 2a — pre-existing
# scanner behaviour, out of scope for this fix. The leg itself is
# kind-agnostic: any non-release resource with the stored CONTAINS edge.


def _stub_osv(payload):
    """One stubbed advisory for requests (2.31.0 < fixed 2.32.0)."""
    vuln = {"id": "GHSA-2c2m-59x9-fr3g",
            "summary": "Stubbed advisory for test only",
            "severity": [{"type": "CVSS_V3", "score": "7.5"}],
            "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                          "ranges": [{"type": "ECOSYSTEM",
                                      "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]}
    return {"results": [{"vulns": [vuln] if q["package"]["name"] == "requests" else []}
                        for q in payload["queries"]]}


def _seed_followed_hop_inventory(client, app, tmp_path, *, with_contains=True):
    """Seed a local_directory resource + a release artifact via the real
    collection flow, with (or without) a stored CONTAINS edge from the
    directory to the release. Returns (workdir, release_dir)."""
    workdir = fixture_project(tmp_path)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    payload = {"account_id": "123456789012", "regions": ["us-east-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [{"id": str(workdir), "type": "local_directory",
                              "account_id": "123456789012", "region": "local",
                              "name": "workdir", "properties": {}, "tags": {}, "evidence": {}},
                             {"id": str(release_dir), "type": "release_artifact",
                              "account_id": "123456789012", "region": "local",
                              "name": "release", "properties": {}, "tags": {}, "evidence": {}}],
               "principals": [],
               "relationships": ([{"source": str(workdir), "target": str(release_dir),
                                   "kind": "contains"}] if with_contains else []),
               "gaps": []}
    inventory_path = tmp_path / "followed-hop-inventory.json"
    inventory_path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Followed-hop seed", path=str(inventory_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    return workdir, release_dir


def _scan_target(client, app, target):
    """Run a real scan of one target through the scan worker path."""
    created = client.post("/api/sbom-scans", json={"target": str(target)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user", fetcher=_stub_osv,
                   settings=app.state.settings, secret=app.state.settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    return scan_id


def _has_scan_edges(app, scan_id):
    """HAS_SCAN edges for one scan as plain tuples, read in a fresh
    session (NF3: never assert on a row in the session that wrote it)."""
    with app.state.session_factory() as db:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.rel_type == "HAS_SCAN",
            DomainRelationship.target_type == "SBOM_SCAN",
            DomainRelationship.target_id == scan_id)).all()
        return [(row.source_type, row.source_id, row.status,
                 row.producer, row.evidence_id) for row in rows]


def test_scan_of_non_release_resource_with_contains_writes_followed_hop_leg(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    workdir, release_dir = _seed_followed_hop_inventory(client, app, tmp_path)
    scan_id = _scan_target(client, app, workdir)
    edges = _has_scan_edges(app, scan_id)
    assert edges == [("RESOURCE",
                      canonical_resource_id("local_directory", str(workdir)),
                      "active", "scan_completion", scan_id)]


def test_scan_of_non_release_resource_without_contains_writes_no_has_scan(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    workdir, release_dir = _seed_followed_hop_inventory(client, app, tmp_path,
                                                         with_contains=False)
    scan_id = _scan_target(client, app, workdir)
    assert _has_scan_edges(app, scan_id) == []


def test_scan_of_release_still_writes_direct_has_scan(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    workdir, release_dir = _seed_followed_hop_inventory(client, app, tmp_path)
    scan_id = _scan_target(client, app, release_dir)
    edges = _has_scan_edges(app, scan_id)
    assert edges == [("RESOURCE",
                      canonical_resource_id("release_artifact", str(release_dir)),
                      "active", "scan_completion", scan_id)]


def test_rescan_of_non_release_resource_supersedes_prior_followed_hop_leg(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    workdir, release_dir = _seed_followed_hop_inventory(client, app, tmp_path)
    first_id = _scan_target(client, app, workdir)
    second_id = _scan_target(client, app, workdir)
    first = _has_scan_edges(app, first_id)
    second = _has_scan_edges(app, second_id)
    assert len(first) == 1 and first[0][2] == "superseded"
    assert second == [("RESOURCE",
                       canonical_resource_id("local_directory", str(workdir)),
                       "active", "scan_completion", second_id)]
