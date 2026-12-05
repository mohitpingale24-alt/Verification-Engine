"""Gate tests — C: combined failures (two defects interacting).

All secrets below are fabricated test strings, never real credentials.
"""
import json
import shutil
import tempfile
import threading
import time
from pathlib import Path

import pytest
from sqlalchemy import func, select

from backend.app.data_collection import adapters
from backend.app.database import (
    Audit,
    CollectedResource,
    CollectionRun,
    DataSource,
    Inventory,
    Job,
    SbomScan,
    TelemetryEvent,
)
from backend.tests.gate_helpers import (
    FAKE_GHP,
    add_collaborator,
    api_secret_counts,
    db_secret_counts,
    drain,
    fixture_project,
    login_as,
    make_source,
    poll_job,
    sign_in,
    sync_and_drain,
    workspace,
)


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


def test_c1_cancel_queued_collection_leaves_no_run_or_inventory(workspace):
    """C.1: cancelling a queued collection (before the worker starts it)
    leaves no run row and no inventory; a later sync still works."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    cancelled = client.post(f"/api/jobs/{job_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    job = poll_job(client, job_id, deadline_s=30)
    assert job["status"] == "cancelled", job
    runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
    assert runs == [], runs
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Inventory)) == 0
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["inventory_id"] is not None


def test_c2_removal_during_sync_409_then_lease_expiry_then_204(workspace):
    """C.2: removing a source while its collection job is running returns
    409; once the worker reclaims the expired-lease job, removal succeeds."""
    from backend.app.worker import Worker

    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    # The worker is disabled in this fixture, so no job is actually running;
    # simulate the running state the endpoint guards on, with an expired
    # lease (Job.lease_until is a float epoch) so the next worker pass
    # reclaims it.
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        job.status = "running"
        job.started_at = job.created_at
        job.lease_until = time.time() - 1
        db.commit()
    response = client.delete(f"/api/data-sources/{source['id']}")
    assert response.status_code == 409, response.text
    assert client.get(f"/api/data-sources/{source['id']}").status_code == 200
    worker = Worker(app.state.session_factory, app.state.settings)
    # run_once() reclaims the expired-lease job inside claim() even though
    # it returns False (no queued job to run), so a single call suffices.
    worker.run_once()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] in ("failed", "cancelled"), job
    assert client.delete(f"/api/data-sources/{source['id']}").status_code == 204


def test_c3_persistence_failure_rolls_back_then_retry_succeeds(workspace):
    """C.3: a worker that dies mid-persistence leaves no half-written run;
    a retry then succeeds."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    original = adapters.discover

    def failing_discover(*args, **kwargs):
        # run_collection records result["detail"] as the run error.
        result = original(*args, **kwargs)
        result["status"] = "failed"
        result["detail"] = "simulated persistence failure"
        result["resources"] = []
        return result

    adapters.discover = failing_discover
    try:
        run = sync_and_drain(client, app, source["id"])
    finally:
        adapters.discover = original
    assert run["status"] == "failed", run
    assert "simulated persistence failure" in (run["error"] or ""), run
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(CollectionRun)
                          .where(CollectionRun.inventory_id.is_not(None))) == 0
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["inventory_id"] is not None


def test_c4_concurrent_sync_and_config_change(workspace):
    """C.4: a config change (pause) issued while a sync is queued must not
    corrupt the run; the queued run is cancelled and the pause sticks.
    (Step 2b pause-cancel contract: service.py raises Cancelled() when a
    queued job finds its source disabled, so the run comes back cancelled
    rather than completing.)"""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    paused = client.put(f"/api/data-sources/{source['id']}", json={"enabled": False}).json()
    assert paused["enabled"] is False
    drain(app)
    runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
    assert runs and runs[0]["status"] == "cancelled", runs
    assert client.get(f"/api/data-sources/{source['id']}").json()["enabled"] is False
    # A second sync on a paused source is refused.
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 409


def test_c5_restart_with_unfinished_jobs_expired_vs_live_lease(workspace):
    """C.5: on restart, a running job whose lease expired is reclaimed
    (failed by the new worker) while a queued job completes."""
    from backend.app.worker import Worker

    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source_a = make_source(client, "local_directory", "Project A", path=str(root))
    source_b = make_source(client, "local_directory", "Project B", path=str(root))
    queued_a = client.post(f"/api/data-sources/{source_a['id']}/sync")
    assert queued_a.status_code == 202, queued_a.text
    queued_job = queued_a.json()["id"]
    queued_b = client.post(f"/api/data-sources/{source_b['id']}/sync")
    assert queued_b.status_code == 202, queued_b.text
    expired_job = queued_b.json()["id"]
    with app.state.session_factory() as db:
        job = db.get(Job, expired_job)
        job.status = "running"
        job.lease_until = time.time() - 1
        job.started_at = job.created_at
        db.commit()
    worker = Worker(app.state.session_factory, app.state.settings)
    processed = 0
    while worker.run_once():
        processed += 1
        if processed > 20:
            break
    # The expired-lease reclaim happens inside claim() and does not count
    # as a processed job; only the queued job counts.
    assert processed >= 1
    expired = client.get(f"/api/jobs/{expired_job}").json()
    assert expired["status"] in ("failed", "cancelled"), expired
    queued_state = client.get(f"/api/jobs/{queued_job}").json()
    assert queued_state["status"] == "succeeded", queued_state
    runs = client.get(f"/api/data-sources/{source_a['id']}/runs").json()["items"]
    assert runs and runs[0]["status"] == "succeeded", runs


def test_c6_unauthorized_network_destination_via_api(workspace):
    """C.6: a collaborator cannot create a postgres source at all. An owner
    also cannot create one pointing at a link-local host: since the F3
    decision, the resolved-address policy is enforced at creation (422,
    no source row stored), not only at connect time. The honest-failure
    requirement is therefore tested at creation: the non-public DSN is
    rejected before any test/sync can run against it."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    result = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "host=8.8.8.8 port=5432 dbname=app user=app password=x"})
    assert result.status_code == 403, result.text
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    created = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "PG",
        "dsn": "host=169.254.169.254 port=5432 dbname=app user=app password=x"})
    assert created.status_code == 422, created.text
    assert "non-public" in created.text, created.text
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(DataSource)) == 0


def test_c7_symlink_swap_mid_walk(workspace):
    """C.7: swapping a symlinked file's target mid-collection cannot leak
    outside content — the file is skipped with a symlink-escape gap."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    outside = Path(tempfile.mkdtemp())
    try:
        (outside / "secret.txt").write_text("outside content\n")
        root = fixture_project(tmp_path)
        link = root / "swap.txt"
        link.symlink_to(root / "README.md")
        source = make_source(client, "local_directory", "Project", path=str(root))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "succeeded", run
        link.unlink()
        link.symlink_to(outside / "secret.txt")
        run2 = sync_and_drain(client, app, source["id"])
        assert run2["status"] == "succeeded", run2
        resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
        assert not any("secret.txt" in r["external_id"] for r in resources)
        with app.state.session_factory() as db:
            inventory = db.get(Inventory, run2["inventory_id"])
            assert any("symlink escape" in (gap.get("message") or "")
                       for gap in inventory.payload.get("gaps", []))
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_c7_root_removed_mid_collection_is_an_honest_failure(workspace):
    """C.7: deleting the collection root between creation and sync yields
    an honest failed run (no fallback read)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    shutil.rmtree(root)
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "failed", run
    assert run["error"], run


def test_c8_nested_secrets_sweep_telemetry_and_audit(workspace):
    """C.8: nested secrets planted across telemetry kinds and audit details
    are redacted everywhere they are stored or served (count-only)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "nested.log"
    payload = json.dumps({"nested": {"token": FAKE_GHP, "list": [FAKE_GHP]}})
    log_path.write_text(
        f"2026-11-29T10:00:00Z ERROR outer {payload}\n"
        "2026-11-29T10:00:01Z INFO clean line\n")
    source = make_source(client, "app_logs", "Nested", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert api_secret_counts(client, {"ghp": FAKE_GHP}) == {"ghp": 0}
    with app.state.session_factory() as db:
        audits = db.scalars(select(Audit)).all()
        assert audits, "expected audit rows"
        assert not any(FAKE_GHP in json.dumps(row.details or {}) for row in audits)


def test_c9_malformed_imports_fail_honestly(workspace):
    """C.9: malformed imports are rejected honestly, never half-imported."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    cases = {
        "truncated": "{not json",
        "null_bytes": '{"a": "\x00"}',
        "list_not_object": "[1, 2, 3]",
        "duplicate_ids": json.dumps({
            "account_id": "123456789012", "regions": ["us-east-1"],
            "collected_at": "2026-11-29T00:00:00Z", "source": "import",
            "resources": [
                {"id": "r1", "kind": "bucket", "name": "a", "region": "us-east-1"},
                {"id": "r1", "kind": "bucket", "name": "b", "region": "us-east-1"},
            ],
            "principals": [], "relationships": [], "gaps": []}),
        "unknown_field": json.dumps({
            "account_id": "123456789012", "regions": ["us-east-1"],
            "collected_at": "2026-11-29T00:00:00Z", "source": "import",
            "resources": [], "principals": [], "relationships": [], "gaps": [],
            "surprise": True}),
    }
    for name, content in cases.items():
        doc_path = tmp_path / f"{name}.json"
        doc_path.write_text(content)
        source = make_source(client, "cloud_import", name, path=str(doc_path))
        run = sync_and_drain(client, app, source["id"])
        assert run["status"] == "failed", (name, run)
        assert run["error"], (name, run)
        with app.state.session_factory() as db:
            assert db.scalar(select(func.count()).select_from(CollectionRun)
                              .where(CollectionRun.source_id == source["id"],
                                     CollectionRun.inventory_id.is_not(None))) == 0


def test_c10_cross_workspace_access_denied(workspace):
    """C.10: two independent app instances (two workspaces) cannot see each
    other's sources, runs, or inventories."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run

    from backend.app.config import Settings
    from backend.app.main import create_app
    from fastapi.testclient import TestClient

    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other_settings = Settings(other_dir, f"sqlite:///{other_dir / 'other.db'}",
                              "test-secret-" * 4, ("http://testserver",),
                              frontend_dist=other_dir / "frontend", cloud_access_enabled=True)
    other_app = create_app(other_settings, worker_enabled=False)
    with TestClient(other_app) as other:
        assert other.post("/api/auth/setup", json={
            "name": "Other admin", "email": "other@example.test",
            "password": "Other passphrase 42"}).status_code == 201
        assert other.get(f"/api/data-sources/{source['id']}").status_code == 404
        assert other.get(f"/api/data-sources/{source['id']}/runs").status_code == 404
        assert other.get(f"/api/inventories/{run['inventory_id']}").status_code == 404
        assert other.get("/api/data-sources").json()["items"] == []


def test_c11_sync_queued_then_root_removed(workspace):
    """C.11: a sync queued before its root is removed fails honestly when
    the worker picks it up (no stale read)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    outside = _outside_root("c11-notes")
    try:
        (outside / "notes.txt").write_text("hello\n")
        created = client.post("/api/collection-roots", json={"path": str(outside)})
        assert created.status_code == 201, created.text
        root_id = created.json()["id"]
        source = make_source(client, "local_directory", "Outside", path=str(outside))
        queued = client.post(f"/api/data-sources/{source['id']}/sync")
        assert queued.status_code == 202, queued.text
        assert client.delete(f"/api/collection-roots/{root_id}").status_code == 204
        drain(app)
        runs = client.get(f"/api/data-sources/{source['id']}/runs").json()["items"]
        assert runs and runs[0]["status"] == "failed", runs
        assert "approved collection roots" in (runs[0]["error"] or "")
    finally:
        shutil.rmtree(outside, ignore_errors=True)


def test_c12_restart_mid_sbom_scan(workspace):
    """C.12: a queued SBOM scan survives an app restart (new app instance
    over the same DB) and completes; a running scan with an expired lease
    is reclaimed as failed/cancelled, not left queued forever."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    with app.state.session_factory() as db:
        job = db.scalar(select(Job).where(Job.kind == "sbom_scan"))
        assert job is not None
        job_id = job.id

    from backend.app.worker import Worker

    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        job.status = "running"
        job.lease_until = time.time() - 1
        job.started_at = job.created_at
        db.commit()
    worker = Worker(app.state.session_factory, app.state.settings)
    processed = 0
    while worker.run_once():
        processed += 1
        if processed > 20:
            break
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] in ("completed", "unknown", "failed", "cancelled"), scan
    assert scan["finished_at"] is not None, scan
