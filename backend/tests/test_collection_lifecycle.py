"""Admission, rollback and restart checks on an isolated collector workspace.

Adapted from the Mac trial (1 passed / 5 failed): the Mac tests predate
the r4 renames, so the r4 equivalents are used where the Mac names no
longer exist — `boundaries.validate_filesystem_path` for the credential
check, `redact.redact_lines` for log redaction, and
`sbom.run_external_scan` for the owned-process cancel. Assertions are
not weakened: the promotion-rollback test keeps its no-resources /
run-failed assertions, and the pause test keeps its job-cancelled /
no-resources assertions.
"""
import sys
import time

import pytest
from sqlalchemy import select

from backend.app.data_collection import boundaries, service
from backend.app.database import CollectedResource, CollectionRun, Job, SbomScan
from backend.app.worker import Cancelled, Worker
from backend.tests.test_data_collection import fixture_project, make_source, sign_in, workspace


def test_promotion_failure_rolls_back_discovery(workspace, monkeypatch):
    client, app, settings, tmp = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "Atomic", path=str(fixture_project(tmp)))

    def unavailable(*args):
        raise ValueError("Qualification interruption at inventory promotion")

    monkeypatch.setattr(service, "_promote_inventory", unavailable)
    client.post("/api/data-sources/" + source["id"] + "/sync").raise_for_status()
    assert Worker(app.state.session_factory, settings).run_once()
    with app.state.session_factory() as db:
        assert db.scalar(select(CollectedResource.id)) is None
        assert db.scalars(select(CollectionRun)).one().status == "failed"


def test_pause_after_queue_prevents_discovery(workspace):
    # Adapted: the Mac version expected DELETE of a queued source to 409,
    # but dev cancels the queued job and returns 204 instead (pinned by
    # test_remove_source_cancels_queued_job_and_refuses_running_job), so
    # the DELETE step is dropped; the pause-then-run behaviour is what
    # this test pins.
    client, app, settings, tmp = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "Pause before execution", path=str(fixture_project(tmp)))
    path = "/api/data-sources/" + source["id"]
    job = client.post(path + "/sync").json()
    client.put(path, json={"enabled": False}).raise_for_status()
    assert Worker(app.state.session_factory, settings).run_once()
    assert client.get("/api/jobs/" + job["id"]).json()["status"] == "cancelled"
    assert client.get(path + "/resources").json()["items"] == []


def test_interrupted_scan_is_terminal_after_restart(workspace):
    client, app, settings, tmp = workspace
    sign_in(client)
    scan = client.post("/api/sbom-scans", json={"target": str(fixture_project(tmp))}).json()
    w = Worker(app.state.session_factory, settings)
    job_id = w.claim()
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        assert job.params["scan_id"] == scan["id"]
        job.lease_until = time.time() - 1
        db.commit()
    assert Worker(app.state.session_factory, settings).claim() is None
    with app.state.session_factory() as db:
        assert db.get(Job, job_id).status == db.get(SbomScan, scan["id"]).status == "failed"


def test_cancel_running_scanner_terminates_owned_process(tmp_path, monkeypatch):
    # Adapted: the Mac version used boundaries.checkpoint / run_bounded,
    # which do not exist in r4. The r4 equivalent is sbom.run_external_scan,
    # which polls on_cancel and kills the owned process on Cancelled.
    import subprocess

    from backend.app.data_collection import sbom

    marker = tmp_path / "started"
    real_popen = subprocess.Popen

    def fake_popen(command, **kwargs):
        return real_popen([sys.executable, "-c",
                           "import os, pathlib, sys, time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(60)",
                           str(marker)], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    with pytest.raises(Cancelled):
        sbom.run_external_scan("grype", tmp_path / "sbom.json", str(tmp_path),
                               on_cancel=lambda: marker.exists(), timeout_seconds=5)
    import os

    with pytest.raises(ProcessLookupError):
        os.kill(int(marker.read_text()), 0)


def test_collector_excludes_credential_files_and_redacts_log_blocks(tmp_path, monkeypatch):
    # Adapted: the Mac version used _read_log_lines (absent in r4) and
    # CSX_COLLECTION_ROOTS (ignored in r4). The r4 equivalents are
    # boundaries.validate_filesystem_path and redact.redact_lines.
    from backend.app.data_collection.redact import redact_lines, redact_text

    for name in (".env", ".env.production", ".netrc", "session.key", "server.p12"):
        with pytest.raises(ValueError, match="credential file"):
            boundaries.validate_filesystem_path(tmp_path / name)
    log = tmp_path / "service.log"
    log.write_text("INFO ok\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nERROR confidential\n-----END ENCRYPTED PRIVATE KEY-----\nINFO end\n")
    assert redact_lines(log.read_text().splitlines()) == ["INFO ok", "[redacted]", "[redacted]", "[redacted]", "INFO end"]
    assert "credential" not in redact_text("https://username:credential@example.invalid/project")


def test_postgres_request_checks_operator_gate(workspace):
    client, app, settings, tmp = workspace
    sign_in(client)
    body = {"authorize_disposable_failure": True, "adapter": "postgres"}
    assert client.post("/api/jobs/local-lab", json=body).status_code == 409
    assert client.post("/api/jobs/local-lab", json={**body, "adapter": "custom"}).status_code == 422
