"""Final-gaps worker C: notifications, global search, exports.

Isolated by design: own TMPDIR under /var/tmp (never /tmp, never
/var/tmp/qual-suite), throwaway SQLite DB per test workspace,
auto_create_schema=False + create_all (the merged chain is complete
— see 0020_gaps_notifications.py — but these tests predate it and
do not run migrations). Never touches shared Postgres, dev/, or
dev/runtime.
"""
from __future__ import annotations

import importlib.util
import shutil
import tempfile
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import (Analysis, Audit, Base, CollectedResource,
                                  DataSource, DomainRelationship,
                                  EvidenceReview, Incident, Inventory, Job,
                                  RecoveryContract, ReleaseRebuild, SbomScan,
                                  VulnerabilityFinding)
from backend.app.gaps_notify import (Notification, notify,
                                     notify_lab_outcome,
                                     record_live_env_tick_failure)
from backend.app.main import create_app
from backend.app.worker import Worker

SECRET = "s3cret-planted-value"
TOKEN = "zqxwv"


@pytest.fixture
def workspace():
    """One throwaway app + SQLite DB under /var/tmp/gaps-c-*."""
    with auth._lock:
        auth._attempts.clear()
    root = Path(tempfile.mkdtemp(prefix="gaps-c-", dir="/var/tmp"))
    data = root / "data"
    data.mkdir()
    settings = Settings(data, f"sqlite:///{data / 'workspace.db'}",
                        "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=data / "frontend",
                        cloud_access_enabled=True, auto_create_schema=False)
    app = create_app(settings, worker_enabled=False)
    Base.metadata.create_all(app.state.engine)
    with TestClient(app) as client:
        yield client, app, settings, root
    shutil.rmtree(root, ignore_errors=True)


def sign_in(client, email="admin@example.test", password="Strong test passphrase 42"):
    result = client.post("/api/auth/setup", json={
        "name": "Test administrator", "email": email, "password": password})
    assert result.status_code == 201, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]
    return result.json()["user"]


def add_collaborator(client):
    created = client.post("/api/team", json={
        "name": "Collab", "email": "collab@example.test",
        "password": "Collab test passphrase 42", "role": "collaborator"})
    assert created.status_code == 201, created.text
    return created.json()


def login_as(client, email, password):
    result = client.post("/api/auth/login", json={"email": email, "password": password})
    assert result.status_code == 200, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]
    return result.json()["user"]


def seed_notification(app, **kwargs):
    with app.state.session_factory() as db:
        created = notify(db, **kwargs)
        db.commit()
        return created


# ---------------------------------------------------------------- notifications

def test_failed_job_emits_notification_and_audit(workspace):
    """A real worker failure emits a job_failed notification next to
    its job.failed audit row (worker failure path, not a unit stub)."""
    client, app, settings, _ = workspace
    owner = sign_in(client)
    with app.state.session_factory() as db:
        db.add(Job(kind="collection", params={"source_id": "missing-source"},
                   created_by=owner["id"]))
        db.commit()
    assert Worker(app.state.session_factory, settings).run_once() is True
    with app.state.session_factory() as db:
        job = db.scalar(select(Job))
        assert job.status == "failed"
        assert db.scalar(select(Audit).where(Audit.action == "job.failed")) is not None
        note = db.scalar(select(Notification).where(
            Notification.kind == "job_failed"))
        assert note is not None
        assert note.record_id == job.id
        assert note.dedupe_key == f"job_failed:{job.id}"
        assert note.link == "#/assessments?tab=jobs"
    listed = client.get("/api/notifications?kind=job_failed")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()["items"]] == [note.id]


def test_no_notification_without_event(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    assert client.get("/api/notifications").json()["items"] == []
    with app.state.session_factory() as db:
        db.add(Job(kind="collection", params={"source_id": "missing-source"},
                   created_by=owner["id"]))
        db.commit()
    # Queued, never run: no event, no notification, no audit row.
    assert client.get("/api/notifications").json()["items"] == []
    with app.state.session_factory() as db:
        assert db.scalar(select(Audit).where(
            Audit.action == "job.failed")) is None


def test_revocation_emits_notification(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    approved = client.post("/api/pg-destinations",
                           json={"host": "127.0.0.1", "port": 5432, "label": "lab"})
    assert approved.status_code == 201, approved.text
    destination_id = approved.json()["id"]
    revoked = client.post(f"/api/pg-destinations/{destination_id}/revoke")
    assert revoked.status_code == 200, revoked.text
    with app.state.session_factory() as db:
        assert db.scalar(select(Audit).where(
            Audit.action == "pg_destination.revoked")) is not None
        note = db.scalar(select(Notification).where(
            Notification.kind == "destination_revoked"))
        assert note is not None
        assert note.record_id == destination_id
        assert note.dedupe_key == f"destination_revoked:{destination_id}"
    # A second revoke is a 409 (already revoked), not a second alert.
    assert client.post(f"/api/pg-destinations/{destination_id}/revoke").status_code == 409
    listed = client.get("/api/notifications?kind=destination_revoked")
    assert len(listed.json()["items"]) == 1


def test_notification_dedupe_and_unknown_kind(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        assert notify(db, kind="job_failed", title="t1",
                      dedupe_key="dup:1") is True
        assert notify(db, kind="job_failed", title="t1 again",
                      dedupe_key="dup:1") is False
        assert notify(db, kind="job_failed", title="t2",
                      dedupe_key="dup:2") is True
        assert notify(db, kind="not_a_kind", title="t",
                      dedupe_key="dup:3") is False
        db.commit()
        assert db.scalar(select(Notification).where(
            Notification.dedupe_key == "dup:1").limit(1)) is not None
        rows = db.scalars(select(Notification)).all()
        assert len(rows) == 2


def test_notification_unread_read_flow(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    assert seed_notification(app, kind="job_failed", title="first",
                             dedupe_key="flow:1") is True
    assert seed_notification(app, kind="scan_completed", title="second",
                             dedupe_key="flow:2") is True
    unread = client.get("/api/notifications?unread_only=true")
    assert unread.status_code == 200
    assert len(unread.json()["items"]) == 2
    first_id = next(item["id"] for item in unread.json()["items"]
                    if item["title"] == "first")
    read = client.post(f"/api/notifications/{first_id}/read")
    assert read.status_code == 200
    assert read.json()["is_read"] is True
    assert len(client.get("/api/notifications?unread_only=true").json()["items"]) == 1
    assert client.post("/api/notifications/no-such-id/read").status_code == 404
    assert client.get("/api/notifications?kind=bogus").status_code == 422
    marked = client.post("/api/notifications/read-all")
    assert marked.status_code == 200
    assert marked.json()["marked_read"] == 1
    assert client.get("/api/notifications?unread_only=true").json()["items"] == []
    # Kind filter still lists read rows (with their read status).
    assert len(client.get("/api/notifications?kind=scan_completed").json()["items"]) == 1


def test_notifications_require_auth(workspace):
    client, _, _, _ = workspace
    assert client.get("/api/notifications").status_code == 401
    assert client.post("/api/notifications/read-all").status_code == 401


def test_lab_recovery_failure_helper(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    failed = {"report": {"scenario": "data_deletion",
                         "runs": [{"outcome": "recovered"},
                                  {"outcome": "recovery_failed"}]}}
    with app.state.session_factory() as db:
        assert notify_lab_outcome(db, "job-1", owner["id"], "local_lab",
                                  failed) is True
        # Same job again: deduped.
        assert notify_lab_outcome(db, "job-1", owner["id"], "local_lab",
                                  failed) is False
        assert notify_lab_outcome(db, "job-2", owner["id"], "local_lab",
                                  {"report": {"runs": [{"outcome": "recovered"}]}}) is False
        assert notify_lab_outcome(db, "job-3", owner["id"], "analysis",
                                  failed) is False
        db.commit()
        notes = db.scalars(select(Notification).where(
            Notification.kind == "recovery_failed")).all()
        assert len(notes) == 1
        assert notes[0].record_id == "job-1"


def test_live_env_tick_failure_helper_dedupes_daily(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    record_live_env_tick_failure(app.state.session_factory, RuntimeError("boom"))
    record_live_env_tick_failure(app.state.session_factory, RuntimeError("boom"))
    with app.state.session_factory() as db:
        assert db.scalar(select(Audit).where(
            Audit.action == "live_environment.tick_failed")) is not None
        notes = db.scalars(select(Notification).where(
            Notification.kind == "live_env_unhealthy")).all()
        assert len(notes) == 1  # same calendar day: one notification, not a storm


# ---------------------------------------------------------------- search

def _seed_search_rows(app, owner_id):
    """One row per search type, all carrying TOKEN in an indexed column."""
    inventory_id = TOKEN + "a" * 31  # 36 chars; doubles as snapshot FK
    with app.state.session_factory() as db:
        source = DataSource(name=f"{TOKEN} source", kind=f"{TOKEN}-src",
                            config={}, created_by=owner_id)
        db.add(source)
        db.flush()
        db.add(CollectedResource(
            id=f"{TOKEN}-resource", source_id=source.id, kind=f"{TOKEN}-kind",
            external_id=f"{TOKEN}-ext", name=f"{TOKEN} resource",
            content_sha256="0" * 64))
        scan = SbomScan(source_id=source.id, target="/tmp/x", tool="osv",
                        status="completed", created_by=owner_id)
        db.add(scan)
        db.flush()
        db.add(VulnerabilityFinding(
            scan_id=scan.id, advisory_id=f"GHSA-{TOKEN}-1234",
            component_name="lib", component_version="1.0", severity="high"))
        db.add(Incident(kind=f"{TOKEN}-kind", title=f"{TOKEN} incident",
                        message="m", created_by=owner_id))
        db.add(ReleaseRebuild(release_version=f"{TOKEN}-1.0",
                              status="succeeded", created_by=owner_id))
        db.add(DomainRelationship(
            workspace_id="primary", source_type="RESOURCE",
            source_id=f"{TOKEN}-node-a", source_version=0, rel_type="CONTAINS",
            target_type="RESOURCE", target_id=f"{TOKEN}-node-b",
            status="active", producer="discovery_promotion",
            producer_ref="ref", evidence_id="ev",
            evidence_kind="collection_run"))
        inventory = Inventory(id=inventory_id, name=f"{TOKEN} inventory",
                              account_id="123456789012", regions=["us-east-1"],
                              source="import", payload={"resources": []},
                              created_by=owner_id)
        db.add(inventory)
        db.flush()
        contract = RecoveryContract(name=f"{TOKEN} contract",
                                    snapshot_id=inventory_id, body={},
                                    created_by=owner_id)
        db.add(contract)
        db.flush()
        analysis = Analysis(contract_id=contract.id, snapshot_id=inventory_id,
                            contract_version=1, status=f"{TOKEN}-done",
                            contract_snapshot={}, bounds={}, result={},
                            created_by=owner_id)
        db.add(analysis)
        db.flush()
        db.add(EvidenceReview(analysis_id=analysis.id,
                              comparison_snapshot_id=inventory_id,
                              contract_version=1, status=f"{TOKEN}-stale",
                              report={}, created_by=owner_id))
        db.add(Job(kind=f"{TOKEN}job", status="queued", params={},
                   created_by=owner_id))
        db.commit()
        return source.id


def test_search_returns_all_ten_types(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    _seed_search_rows(app, owner["id"])
    found = client.get(f"/api/search?q={TOKEN}")
    assert found.status_code == 200, found.text
    groups = {g["type"]: g for g in found.json()["results"]}
    assert sorted(groups) == sorted([
        "resources", "vulnerabilities", "incidents", "releases",
        "dependencies", "data-sources", "assessments",
        "recovery-contracts", "jobs", "evidence"])
    for type_name, group in groups.items():
        assert len(group["items"]) >= 1, type_name
        for item in group["items"]:
            # Allowlisted fields only — never a secret-bearing column.
            assert set(item) == {"type", "id", "title", "link", "snippet",
                                 "created_at"}
            assert item["type"] == type_name
            assert item["link"].startswith("#/")


def test_search_pagination_and_validation(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    with app.state.session_factory() as db:
        for index in range(3):
            db.add(Incident(kind="pgx-kind", title=f"page {index}",
                            message="m", created_by=owner["id"]))
        db.add(Incident(kind="other-kind", title="unrelated",
                        message="m", created_by=owner["id"]))
        db.commit()
    first = client.get("/api/search?q=pgx&type=incidents&limit=1")
    assert first.status_code == 200
    group = first.json()["results"][0]
    assert len(group["items"]) == 1
    assert group["has_more"] is True
    assert group["next_cursor"]
    second = client.get(
        f"/api/search?q=pgx&type=incidents&limit=1&cursor={group['next_cursor']}")
    assert len(second.json()["results"][0]["items"]) == 1
    assert second.json()["results"][0]["has_more"] is True
    third = client.get(
        "/api/search?q=pgx&type=incidents&limit=1"
        f"&cursor={second.json()['results'][0]['next_cursor']}")
    assert len(third.json()["results"][0]["items"]) == 1
    assert third.json()["results"][0]["has_more"] is False
    assert third.json()["results"][0]["next_cursor"] is None
    # The unrelated incident never matches.
    titles = [item["title"] for item in
              client.get("/api/search?q=pgx&type=incidents&limit=50").json()["results"][0]["items"]]
    assert titles and all(title.startswith("page ") for title in titles)
    assert client.get("/api/search?q=x").status_code == 422
    assert client.get("/api/search?q=pgx&type=bogus").status_code == 422
    assert client.get("/api/search?q=pgx&cursor=AAAA").status_code == 422
    assert client.get("/api/search?q=pgx&cursor=not-a-cursor&type=incidents").status_code == 422


def test_search_never_returns_secrets(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    with app.state.session_factory() as db:
        # A secret-bearing config on a data source…
        db.add(DataSource(name="secret source", kind="pgx-secret-src",
                          config={"password": SECRET,
                                  "dsn": f"postgres://ops:{SECRET}@db.internal/x"},
                          created_by=owner["id"]))
        # …a DSN in an incident title, and a token in a job message.
        db.add(Incident(kind="pgx-secret-kind",
                        title=f"postgres://ops:{SECRET}@db.internal/x",
                        message="m", created_by=owner["id"]))
        db.add(Job(kind="pgx-secret-job", status="failed", params={},
                   message=f"failed with key AKIAIOSFODNN7EXAMPLE",
                   created_by=owner["id"]))
        db.commit()
    body = client.get("/api/search?q=pgx-secret").text
    assert SECRET not in body
    assert "AKIAIOSFODNN7EXAMPLE" not in body
    assert "password" not in body.lower()
    unauth = TestClient(app)
    assert unauth.get("/api/search?q=pgx-secret").status_code == 401


# ---------------------------------------------------------------- exports

def _seed_export_rows(app, owner_id):
    with app.state.session_factory() as db:
        source = DataSource(name="export source", kind="local_directory",
                            config={}, created_by=owner_id)
        db.add(source)
        db.flush()
        db.add(CollectedResource(
            id="export-resource", source_id=source.id, kind="release_artifact",
            external_id="export-ext", name="export resource",
            content_sha256="1" * 64))
        scan = SbomScan(source_id=source.id, target="/tmp/x", tool="osv",
                        status="completed", created_by=owner_id)
        db.add(scan)
        db.flush()
        db.add(VulnerabilityFinding(
            scan_id=scan.id, advisory_id="GHSA-EXPORT-1",
            component_name="lib", component_version="1.0", severity="high"))
        db.add(Incident(kind="scan", title="export incident", message="m",
                        created_by=owner_id))
        db.add(ReleaseRebuild(release_version="1.0.0", status="succeeded",
                              created_by=owner_id))
        db.add(Job(kind="analysis", status="succeeded", params={},
                   created_by=owner_id))
        db.commit()


def test_exports_json_and_csv(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    _seed_export_rows(app, owner["id"])
    for kind, marker in (("vulnerabilities", "GHSA-EXPORT-1"),
                         ("incidents", "export incident"),
                         ("jobs", "analysis"),
                         ("resources", "export-ext"),
                         ("releases", "1.0.0")):
        as_json = client.get(f"/api/exports/{kind}?format=json")
        assert as_json.status_code == 200, as_json.text
        assert marker in as_json.text
        assert "attachment" in as_json.headers["content-disposition"]
        as_csv = client.get(f"/api/exports/{kind}?format=csv")
        assert as_csv.status_code == 200, as_csv.text
        assert "text/csv" in as_csv.headers["content-type"]
        assert marker in as_csv.text
        lines = as_csv.text.splitlines()
        assert len(lines) >= 2  # header + at least one row
    audit_json = client.get("/api/exports/audit-logs?format=json")
    assert audit_json.status_code == 200
    assert audit_json.json()["count"] >= 1


def test_export_csv_injection_neutralised(workspace):
    client, app, _, _ = workspace
    owner = sign_in(client)
    with app.state.session_factory() as db:
        db.add(Incident(kind="scan", title="=2+5+cmd|'calc",
                        message="m", created_by=owner["id"]))
        db.add(Incident(kind="scan", title="@SUM(A1:A10)",
                        message="m", created_by=owner["id"]))
        db.add(Incident(kind="scan", title="\t=HYPERLINK(\"http://evil.test\")",
                        message="m", created_by=owner["id"]))
        db.add(Incident(kind="scan", title="plain title",
                        message="m", created_by=owner["id"]))
        db.add(Job(kind="analysis", status="failed", params={},
                   message="+2+2", created_by=owner["id"]))
        db.commit()
    csv_text = client.get("/api/exports/incidents?format=csv").text
    assert "'=2+5+cmd|'calc" in csv_text
    assert "'@SUM(A1:A10)" in csv_text
    assert "'\t=HYPERLINK" in csv_text or "'=HYPERLINK" in csv_text
    assert "\nplain title," in csv_text or ",plain title," in csv_text
    # No raw formula cell survives at a cell boundary.
    for line in csv_text.splitlines()[1:]:
        assert not line.startswith(("=", "+", "-", "@"))
    jobs_csv = client.get("/api/exports/jobs?format=csv").text
    assert "'+2+2" in jobs_csv


def test_export_size_limit(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        db.add_all([Audit(action="audit.seed", target_id=f"row-{i}")
                    for i in range(5001)])
        db.commit()
    refused = client.get("/api/exports/audit-logs?format=json")
    assert refused.status_code == 413, refused.text
    assert "5000" in refused.text


def test_export_auth_and_unknown_kind(workspace):
    client, app, _, _ = workspace
    sign_in(client)
    add_collaborator(client)
    assert client.get("/api/exports/bogus").status_code == 404
    assert client.get("/api/exports/jobs?format=xml").status_code == 422
    login_as(client, "collab@example.test", "Collab test passphrase 42")
    assert client.get("/api/exports/jobs?format=json").status_code == 200
    assert client.get("/api/exports/audit-logs?format=json").status_code == 403
    assert client.get("/api/exports/audit-logs?format=csv").status_code == 403
    unauth = TestClient(app)
    assert unauth.get("/api/exports/jobs").status_code == 401


def test_migration_0020_metadata_and_table(workspace):
    _, app, _, _ = workspace
    path = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0020_gaps_notifications.py"
    spec = importlib.util.spec_from_file_location("m0020", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.revision == "0020"
    assert module.down_revision == "0019"  # merged chain: 0019 recovery executions
    inspector = inspect(app.state.engine)
    assert "notifications" in inspector.get_table_names()
    columns = {c["name"] for c in inspector.get_columns("notifications")}
    assert columns == {"id", "user_id", "kind", "title", "body", "link",
                       "record_id", "dedupe_key", "is_read", "created_at"}
    unique = inspector.get_unique_constraints("notifications")
    assert any(u["column_names"] == ["dedupe_key"] for u in unique)
