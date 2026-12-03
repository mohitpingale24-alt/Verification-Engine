"""Shared helpers for the CloudSentinel-X data-collection security-gate tests.

Test code only — never imported by implementation code. All planted secrets
below are fabricated test strings, never real credentials. Secret presence is
asserted by count-only scans: helpers return counts, never matched text.
"""
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import (
    Audit,
    CollectedResource,
    CollectionRun,
    DataSource,
    Inventory,
    Job,
    SbomScan,
    TelemetryEvent,
    User,
)
from backend.app.main import create_app
from backend.app.worker import Worker

# --- Fabricated secrets (fixed, obviously fake) ---------------------------------
FAKE_GHP = "ghp_" + "f4k3t0k3n" * 4
FAKE_GHO = "gho_" + "f4k3t0k3n" * 4
FAKE_GLPAT = "glpat-" + "x7y8z9a1b2c3d4e5f6g7"
FAKE_SK_ANT = "sk-ant-" + "a1B2c3D4e5F6g7H8i9J0" * 2
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
FAKE_ASIA = "ASIA" + "A1B2C3D4E5F6G7H8"
FAKE_AIZA = "AIza" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R"
FAKE_DOP = "dop_v1_" + "a" * 64
FAKE_SHPAT = "shpat_" + "b" * 32
FAKE_PEM_BODY_1 = "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h7"
FAKE_PEM_BODY_2 = "MIIEowIBAAKCAQEAr7f4k3B0dyT3sK3p4r5t6y7u8i9o0p1a2s3d4f5g6h8"
FAKE_PEM_BLOCK = ("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                  + FAKE_PEM_BODY_1 + "\n"
                  + "-----END ENCRYPTED PRIVATE KEY-----")
FAKE_PG_PASSWORD = "gate-fake-pg-password-9"

ALL_FAKE_VALUES = {
    "ghp": FAKE_GHP,
    "gho": FAKE_GHO,
    "glpat": FAKE_GLPAT,
    "sk-ant": FAKE_SK_ANT,
    "jwt": FAKE_JWT,
    "asia": FAKE_ASIA,
    "aiza": FAKE_AIZA,
    "dop": FAKE_DOP,
    "shpat": FAKE_SHPAT,
    "pem_body_1": FAKE_PEM_BODY_1,
    "pem_body_2": FAKE_PEM_BODY_2,
    "pg_password": FAKE_PG_PASSWORD,
}


@pytest.fixture
def workspace(tmp_path):
    with auth._lock:
        auth._attempts.clear()
    settings = Settings(tmp_path, f"sqlite:///{tmp_path / 'workspace.db'}", "test-secret-" * 4,
                        ("http://testserver",), frontend_dist=tmp_path / "frontend", cloud_access_enabled=True)
    app = create_app(settings, worker_enabled=False)
    with TestClient(app) as client:
        yield client, app, settings, tmp_path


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


def add_collaborator(client, email="collab@example.test"):
    member = client.post("/api/team", json={"name": "Colleague", "email": email,
                                            "password": "Colleague passphrase 42", "role": "collaborator"})
    assert member.status_code == 201, member.text
    return member.json()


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
    """Approve one postgres destination as the signed-in owner
    (migration 0014 allowlist). Returns the destination view."""
    body = {"host": host, "port": port, **extra}
    result = client.post("/api/pg-destinations", json=body)
    assert result.status_code == 201, result.text
    return result.json()


def sync_and_drain(client, app, source_id):
    result = client.post(f"/api/data-sources/{source_id}/sync")
    assert result.status_code == 202, result.text
    drain(app)
    runs = client.get(f"/api/data-sources/{source_id}/runs").json()["items"]
    assert runs, "no collection run recorded"
    return runs[0]


def poll_job(client, job_id, deadline_s=30):
    """Poll GET /api/jobs/{id} until terminal; fail loudly on timeout."""
    deadline = time.monotonic() + deadline_s
    last = None
    while time.monotonic() < deadline:
        result = client.get(f"/api/jobs/{job_id}")
        assert result.status_code == 200, result.text
        last = result.json()
        if last["status"] in ("succeeded", "failed", "cancelled"):
            return last
        time.sleep(0.25)
    raise AssertionError(f"job {job_id} did not reach a terminal state within {deadline_s}s; last={last}")


def fixture_project(tmp_path):
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "requirements.txt").write_text("requests==2.31.0\nflask==2.0.0\n")
    (root / "README.md").write_text("# demo project\n")
    return root


def seed_own_scan_job(app, tmp_path, creator_email):
    """A queued sbom_scan job created by the given user, seeded directly.

    Task 4C interaction: a collaborator can no longer queue a scan
    through POST /api/sbom-scans (owner-only now), so the "creator
    cancels their own job" case cannot be set up through the API any
    more. Seeding the rows directly keeps a test pinned on what it
    owns — the cancel route's owner-or-creator rule — instead of on
    the closed create path.
    """
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    with app.state.session_factory() as db:
        creator = db.scalars(select(User).where(
            User.email == creator_email)).first()
        scan = SbomScan(source_id=None, target=str(root), tool="pending",
                        status="queued", created_by=creator.id)
        db.add(scan)
        db.flush()
        job = Job(kind="sbom_scan", status="queued", created_by=creator.id,
                  params={"scan_id": scan.id, "offline": True})
        db.add(job)
        db.commit()
        return job.id


def db_secret_counts(factory, values):
    """Count-only scan of every persisted text-bearing table.

    Returns {label: count} across all rows; never returns matched text.
    """
    counts = {label: 0 for label in values}
    blobs = []
    with factory() as db:
        for row in db.scalars(select(TelemetryEvent)).all():
            blobs.append(row.message or "")
            blobs.append(json.dumps(row.details or {}, default=str))
        for row in db.scalars(select(Audit)).all():
            blobs.append(json.dumps(row.details or {}, default=str))
        for row in db.scalars(select(CollectedResource)).all():
            blobs.append(row.external_id or "")
            blobs.append(json.dumps(row.details or {}, default=str))
        for row in db.scalars(select(SbomScan)).all():
            blobs.append(row.target or "")
            blobs.append(row.error or "")
        for row in db.scalars(select(Job)).all():
            blobs.append(row.message or "")
            blobs.append(row.error or "")
        for row in db.scalars(select(CollectionRun)).all():
            blobs.append(row.error or "")
            blobs.append(json.dumps(row.summary or {}, default=str))
        for row in db.scalars(select(DataSource)).all():
            blobs.append(json.dumps(row.config or {}, default=str))
            blobs.append(row.last_error or "")
        for row in db.scalars(select(Inventory)).all():
            blobs.append(json.dumps(row.payload or {}, default=str))
    haystack = "\n".join(blobs)
    for label, value in values.items():
        counts[label] = haystack.count(value)
    return counts


def api_secret_counts(client, values):
    """Count-only scan of the main read endpoints (first 500 rows each)."""
    counts = {label: 0 for label in values}
    blobs = []
    for path in ("/api/telemetry?limit=500", "/api/audit?limit=500", "/api/data-sources?limit=500",
                 "/api/jobs?limit=500", "/api/sbom-scans?limit=500"):
        result = client.get(path)
        assert result.status_code == 200, (path, result.text)
        blobs.append(result.text)
    haystack = "\n".join(blobs)
    for label, value in values.items():
        counts[label] = haystack.count(value)
    return counts
