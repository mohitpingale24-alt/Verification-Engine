"""Gate tests — D3 zombie rows, D4 worker dereference, D5 prompt cancellation.

All secrets below are fabricated test strings, never real credentials.
"""
import json
import subprocess
import threading
import time

import pytest
from sqlalchemy import func, select

from backend.app.data_collection import adapters
from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import _run_sbom_scan, run_collection
from backend.app.database import CollectionRun, DataSource, Inventory, Job, SbomScan, User
from backend.app.worker import Cancelled, Worker
from backend.tests.gate_helpers import (
    drain,
    fixture_project,
    make_source,
    poll_job,
    sign_in,
    sync_and_drain,
    workspace,
)


def _drain_in_thread(app, store):
    try:
        store["processed"] = drain(app)
    except Exception as exc:  # noqa: BLE001 - surfaced to the test thread
        store["error"] = exc


def _wait_for_run(client, source_id, timeout_s=15):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        runs = client.get(f"/api/data-sources/{source_id}/runs").json()["items"]
        if runs and runs[0]["status"] == "running":
            return runs[0]
        time.sleep(0.2)
    raise AssertionError("no running collection run appeared")


def _wait_for_job_running(client, job_id, timeout_s=15):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] == "running":
            return job
        time.sleep(0.2)
    raise AssertionError("job did not reach running state")


# --- D3 -----------------------------------------------------------------------

def test_d3_cancel_queued_collection_job_via_api(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Queued", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    cancelled = client.post(f"/api/jobs/{job_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    assert cancelled.json()["finished_at"] is not None
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(CollectionRun).where(
            CollectionRun.source_id == source["id"])) == 0
        assert db.scalar(select(func.count()).select_from(Job).where(
            Job.status == "running")) == 0
    assert drain(app) == 0


def test_d3_cancel_queued_sbom_job_marks_scan_terminal(workspace):
    """Cancelling a queued SBOM job must terminate the scan row too; a scan
    left 'queued' with no job to run it is a zombie row."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    with app.state.session_factory() as db:
        job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).one()
        job_id = job.id
    cancelled = client.post(f"/api/jobs/{job_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    with app.state.session_factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status in ("cancelled", "failed"), \
            f"scan left {scan.status} after its only job was cancelled"
        assert scan.finished_at is not None


def test_d3_repeated_cancel_is_idempotent(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Queued", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    job_id = queued.json()["id"]
    first = client.post(f"/api/jobs/{job_id}/cancel")
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "cancelled"
    second = client.post(f"/api/jobs/{job_id}/cancel")
    assert second.status_code == 409, second.text
    assert client.get(f"/api/jobs/{job_id}").json()["status"] == "cancelled"


def test_d3_cancel_running_collection_via_api_leaves_no_zombie_rows(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Slow", path=str(root))
    with app.state.session_factory() as db:
        inventory_before = db.scalar(select(func.count()).select_from(CollectionRun))

    real_discover = adapters.discover

    def slow_discover(kind, config, **kwargs):
        time.sleep(3)
        return real_discover(kind, config, **kwargs)

    monkeypatch.setattr(adapters, "discover", slow_discover)
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    store = {}
    thread = threading.Thread(target=_drain_in_thread, args=(app, store), daemon=True)
    thread.start()
    _wait_for_job_running(client, job_id)
    requested_at = time.monotonic()
    cancelled = client.post(f"/api/jobs/{job_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    thread.join(timeout=30)
    assert not thread.is_alive(), "worker thread did not finish after cancel"
    assert "error" not in store, f"worker thread raised {store.get('error')!r}"
    job = poll_job(client, job_id, deadline_s=10)
    assert job["status"] == "cancelled", job
    assert job["finished_at"] is not None
    assert time.monotonic() - requested_at < 15, "cancellation took too long to land"
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Job).where(
            Job.status == "running")) == 0
        runs = db.scalars(select(CollectionRun).where(
            CollectionRun.source_id == source["id"])).all()
        assert len(runs) == 1
        assert runs[0].status == "cancelled"
        assert runs[0].finished_at is not None
        assert runs[0].inventory_id is None
        assert db.scalar(select(func.count()).select_from(CollectionRun)) == inventory_before + 1


# --- D4 -----------------------------------------------------------------------

def test_d4_worker_collection_with_deleted_source_row(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Doomed", path=str(root))
    queued = client.post(f"/api/data-sources/{source['id']}/sync")
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    with app.state.session_factory() as db:
        from backend.app.database import DataSource
        db.delete(db.get(DataSource, source["id"]))
        db.commit()
    drain(app)
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "failed", job
    assert job["finished_at"] is not None
    assert "Traceback" not in json.dumps(job)


def test_d4_worker_collection_with_missing_source_id_param(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
        bad = Job(kind="collection", params={}, created_by=owner_id, status="queued")
        db.add(bad)
        db.commit()
        bad_id = bad.id
    drain(app)
    job = client.get(f"/api/jobs/{bad_id}").json()
    assert job["status"] == "failed", job
    assert job["finished_at"] is not None
    assert "Traceback" not in json.dumps(job)
    # The worker stays alive for the next job.
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "After bad job", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run


def test_d4_worker_sbom_scan_with_missing_scan_id_param(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        owner_id = db.scalar(select(User.id))
        bad = Job(kind="sbom_scan", params={}, created_by=owner_id, status="queued")
        db.add(bad)
        db.commit()
        bad_id = bad.id
    drain(app)
    job = client.get(f"/api/jobs/{bad_id}").json()
    assert job["status"] == "failed", job
    assert job["finished_at"] is not None


# --- D5 -----------------------------------------------------------------------

def test_d5_cancel_during_external_scan_kills_process(monkeypatch):
    class NeverFinishingProcess:
        def __init__(self, *args, **kwargs):
            self.killed = False
            self.returncode = None

        def poll(self):
            return None

        def kill(self):
            self.killed = True

        def wait(self):
            return 0

        def communicate(self):
            return "", ""

    created = []
    started = time.monotonic()

    def fake_popen(*args, **kwargs):
        process = NeverFinishingProcess(*args, **kwargs)
        created.append(process)
        return process

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    with pytest.raises(Cancelled):
        sbom_module.run_external_scan("grype", "/tmp/sbom.json", "/tmp",
                                      on_cancel=lambda: time.monotonic() - started > 0.5)
    assert created and created[0].killed, "cancel did not terminate the scanner subprocess"


def test_d5_pre_promotion_checkpoint_blocks_inventory(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Cancel at promote", path=str(root))
    with app.state.session_factory() as db:
        owner_id = db.get(DataSource, source["id"]).created_by
        inventory_before = db.scalar(select(func.count()).select_from(Inventory))

    def cancel_at_80(percent, message):
        if percent >= 80:
            raise Cancelled()

    with pytest.raises(Cancelled):
        run_collection(app.state.session_factory, source["id"], owner_id,
                       settings.secret, progress=cancel_at_80, settings=settings)
    with app.state.session_factory() as db:
        run = db.scalars(select(CollectionRun).where(
            CollectionRun.source_id == source["id"])).one()
        assert run.status == "cancelled"
        assert run.finished_at is not None
        assert run.inventory_id is None
        assert db.scalar(select(func.count()).select_from(Inventory)) == inventory_before


def test_d5_git_cancel_checked_before_any_subprocess(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    calls = []
    real_run = adapters._run

    def recording_run(command, timeout=20):
        calls.append(command)
        return real_run(command, timeout=timeout)

    monkeypatch.setattr(adapters, "_run", recording_run)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "main.py").write_text("x = 1\n")
    with pytest.raises(Cancelled):
        adapters.discover("git_repo", {"path": str(repo)},
                          settings=settings, factory=app.state.session_factory,
                          on_cancel=lambda: True)
    assert calls == [], f"git subprocesses ran despite an already-requested cancel: {calls}"


def test_d5_sqlite_cancel_checked_between_tables(workspace):
    import sqlite3

    client, app, settings, tmp_path = workspace
    sign_in(client)
    db_path = tmp_path / "sample.db"
    db = sqlite3.connect(str(db_path))
    db.execute("CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT)")
    db.execute("CREATE TABLE orders(id INTEGER PRIMARY KEY, total_cents INTEGER)")
    db.execute("CREATE TABLE items(id INTEGER PRIMARY KEY)")
    db.commit()
    db.close()
    calls = {"n": 0}

    def cancel_after_two():
        calls["n"] += 1
        return calls["n"] >= 3

    with pytest.raises(Cancelled):
        adapters.discover("sqlite_db", {"path": str(db_path)},
                          settings=settings, factory=app.state.session_factory,
                          on_cancel=cancel_after_two)
    assert calls["n"] >= 3


def test_d3_final_persistence_failure_marks_scan_failed_not_queued(workspace):
    """N5: if the final persistence commit inside _run_sbom_scan_inner
    throws, the scan row must end failed — not queued forever while its
    job is marked failed."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    real_factory = app.state.session_factory
    commits = {"n": 0}

    def failing_factory():
        session = real_factory()
        orig_commit = session.commit

        def commit_once(*args, **kwargs):
            commits["n"] += 1
            if commits["n"] == 1:
                raise RuntimeError("simulated persistence failure")
            return orig_commit(*args, **kwargs)

        session.commit = commit_once
        return session

    _run_sbom_scan(failing_factory, scan_id, "test-user", offline=True, settings=settings, secret=settings.secret)
    with real_factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "failed", \
            f"scan left {scan.status} after final persistence failed"
        assert scan.finished_at is not None
        assert scan.error is not None and "simulated persistence failure" in scan.error


def test_d3_advisory_cache_commit_failure_marks_scan_failed_not_queued(workspace, monkeypatch):
    """R3: if the advisory-cache commit inside the OSV branch of
    _run_sbom_scan_inner throws, the scan row must end failed — not
    queued forever while its job is marked failed. The N5 fix wraps
    only the final persistence block; this is the adjacent commit the
    reviewer verified still zombies the scan (1st commit fails)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    real_factory = app.state.session_factory
    commits = {"n": 0}

    def failing_factory():
        session = real_factory()
        orig_commit = session.commit

        def commit_once(*args, **kwargs):
            commits["n"] += 1
            if commits["n"] == 1:
                raise RuntimeError("simulated cache persistence failure")
            return orig_commit(*args, **kwargs)

        session.commit = commit_once
        return session

    # generate_sbom sorts components by name: flask first.
    _run_sbom_scan(failing_factory, scan_id, "test-user",
                   fetcher=lambda payload: {"results": [
                       {"vulns": [{"id": "GHSA-68rp-wp8r-4726",
                                    "modified": "2026-01-01T00:00:00Z"}]},
                       {"vulns": [{"id": "GHSA-9hjg-9r4m-mvj7",
                                    "modified": "2026-01-01T00:00:00Z"}]}]},
                   detail_fetcher=lambda vuln_id: {
                       "GHSA-68rp-wp8r-4726": {"id": "GHSA-68rp-wp8r-4726",
                                               "summary": "stub",
                                               "affected": [{"package": {"name": "flask", "ecosystem": "PyPI"},
                                                             "ranges": [{"type": "ECOSYSTEM", "events": [
                                                                 {"introduced": "0"}, {"fixed": "3.0.1"}]}]}]},
                       "GHSA-9hjg-9r4m-mvj7": {"id": "GHSA-9hjg-9r4m-mvj7",
                                               "summary": "stub",
                                               "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                                                             "ranges": [{"type": "ECOSYSTEM", "events": [
                                                                 {"introduced": "0"}, {"fixed": "2.32.4"}]}]}]},
                   }[vuln_id],
                   settings=settings, secret=settings.secret)
    with real_factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "failed", \
            f"scan left {scan.status} after advisory-cache commit failed"
        assert scan.finished_at is not None
        assert scan.error is not None and "simulated cache persistence failure" in scan.error
