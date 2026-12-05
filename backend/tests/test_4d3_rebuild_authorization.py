"""Task 4D.3 — software rebuild authorization.

Rebuild initiation (POST /api/lab/releases/{version}/rebuild) is
owner-only: a collaborator, reviewer or cross-workspace user gets 403
and queues no job, creates no ReleaseRebuild row and starts no
Docker/scanner/network process. Approve and reject were already
owner-only (verified, not changed); this file pins them too, plus the
NF5 order 404 -> 403 -> 422 on the rebuild route and the shared Task 4A
denial auditing (exactly one sanitized authz.denied row per denial).
"""
from sqlalchemy import select

import pytest

from backend.app import auth
from backend.app.database import Audit, Job, ReleaseRebuild, User, Workspace
from backend.app.lab.rebuild import tool_availability
from backend.tests.gate_helpers import add_collaborator, drain, login_as, sign_in, workspace


def _denials(app):
    with app.state.session_factory() as db:
        return db.scalars(select(Audit).where(Audit.action == "authz.denied")).all()


def _counts(app):
    with app.state.session_factory() as db:
        return {"jobs": len(db.scalars(select(Job)).all()),
                "rebuilds": len(db.scalars(select(ReleaseRebuild)).all()),
                "denials": len(_denials(app))}


def _add_reviewer(client):
    member = client.post("/api/team", json={"name": "Reviewer", "email": "reviewer@example.test",
                                            "password": "Colleague passphrase 42",
                                            "role": "reviewer"})
    assert member.status_code == 201, member.text


def _add_foreign_user(app):
    with app.state.session_factory() as db:
        foreign = User(email="foreign@example.test", name="Foreign",
                       password_hash=auth.password_hash("Foreign passphrase 42"))
        db.add(foreign)
        db.flush()
        db.add(Workspace(id="other", admin_id=foreign.id))
        db.commit()


def test_collaborator_rebuild_is_403_and_creates_nothing(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    before = _counts(app)
    result = client.post("/api/lab/releases/2.0/rebuild")
    assert result.status_code == 403, result.text
    after = _counts(app)
    assert after["jobs"] == before["jobs"], "denied rebuild queued a job"
    assert after["rebuilds"] == before["rebuilds"], "denied rebuild created a row"
    assert after["denials"] == before["denials"] + 1, "denial not audited exactly once"
    drain(app)
    assert _counts(app)["rebuilds"] == before["rebuilds"], "a denied rebuild ran anyway"


def test_reviewer_rebuild_is_403(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _add_reviewer(client)
    login_as(client, "reviewer@example.test", "Colleague passphrase 42")
    before = _counts(app)
    result = client.post("/api/lab/releases/2.0/rebuild")
    assert result.status_code == 403, result.text
    after = _counts(app)
    assert after["jobs"] == before["jobs"]
    assert after["denials"] == before["denials"] + 1


def test_cross_workspace_rebuild_is_403(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _add_foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    before = _counts(app)
    result = client.post("/api/lab/releases/2.0/rebuild")
    assert result.status_code == 403, result.text
    after = _counts(app)
    assert after["jobs"] == before["jobs"]
    assert after["denials"] == before["denials"] + 1


def test_owner_rebuild_succeeds_and_reports_environment_honestly(workspace):
    # This test pins the no-Docker honesty path (status "unsupported",
    # "Docker is not available"). Where Docker is installed the rebuild is
    # attempted instead — its outcome then depends on the host's Docker
    # daemon and Dockerfile build, which this test does not pin — so the
    # test only applies where the app's own tool check reports Docker
    # absent.
    if tool_availability()["docker"]:
        pytest.skip("Docker is installed on this host; the rebuild is "
                    "attempted rather than reported unsupported.")
    client, app, settings, tmp_path = workspace
    sign_in(client)
    queued = client.post("/api/lab/releases/2.0/rebuild")
    assert queued.status_code == 202, queued.text
    assert queued.json()["kind"] == "release_rebuild"
    drain(app)
    rebuilds = client.get("/api/lab/releases/2.0/rebuilds").json()["items"]
    assert len(rebuilds) == 1, rebuilds
    row = rebuilds[0]
    assert row["status"] == "unsupported", row
    assert row["approved"] is False
    assert "Docker is not available" in (row["error"] or ""), row
    assert row["sbom_scan_id"] is None, "no scan is faked for a build that never ran"
    # Approval without a succeeded rebuild is refused, and a rebuild
    # never approves itself.
    assert client.post("/api/lab/releases/2.0/approve").status_code == 409
    assert client.post("/api/lab/releases/2.0/reject", json={"reason": "bad"}).status_code == 409


def test_rebuild_nf5_ordering(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    # Owner: missing release 404, malformed version 422, real release 202.
    assert client.post("/api/lab/releases/9.9/rebuild").status_code == 404
    assert client.post("/api/lab/releases/1..0/rebuild").status_code == 422
    assert client.post("/api/lab/releases/2.0/rebuild").status_code == 202
    # Collaborator: missing release still 404, malformed version 403
    # (gate before validation), real release 403.
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.post("/api/lab/releases/9.9/rebuild").status_code == 404
    assert client.post("/api/lab/releases/1..0/rebuild").status_code == 403
    assert client.post("/api/lab/releases/2.0/rebuild").status_code == 403


def test_approve_reject_stay_owner_only(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    _add_reviewer(client)
    _add_foreign_user(app)
    # Collaborator: approve + reject 403, exactly one denial row each.
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    before = _counts(app)
    assert client.post("/api/lab/releases/2.0/approve").status_code == 403
    assert client.post("/api/lab/releases/2.0/reject", json={"reason": "x"}).status_code == 403
    assert _counts(app)["denials"] == before["denials"] + 2
    # Reviewer and cross-workspace: same.
    login_as(client, "reviewer@example.test", "Colleague passphrase 42")
    assert client.post("/api/lab/releases/2.0/approve").status_code == 403
    assert client.post("/api/lab/releases/2.0/reject", json={"reason": "x"}).status_code == 403
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    assert client.post("/api/lab/releases/2.0/approve").status_code == 403
    assert client.post("/api/lab/releases/2.0/reject", json={"reason": "x"}).status_code == 403
    # Owner: 409 with no succeeded rebuild, and nothing got approved.
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    assert client.post("/api/lab/releases/2.0/approve").status_code == 409
    assert client.post("/api/lab/releases/2.0/reject", json={"reason": "x"}).status_code == 409
    with app.state.session_factory() as db:
        assert not db.scalars(select(ReleaseRebuild).where(
            ReleaseRebuild.approved.is_(True))).all()


def test_rebuild_reads_preserved_for_collaborator(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    client.post("/api/lab/releases/2.0/rebuild")
    drain(app)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    listed = client.get("/api/lab/releases/2.0/rebuilds")
    assert listed.status_code == 200, listed.text
    assert len(listed.json()["items"]) == 1


def test_rebuild_denial_rows_are_sanitized(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.post("/api/lab/releases/2.0/rebuild").status_code == 403
    assert client.post("/api/lab/releases/2.0/approve").status_code == 403
    assert client.post("/api/lab/releases/2.0/reject", json={"reason": "x"}).status_code == 403
    rows = _denials(app)
    assert len(rows) == 3, [row.details for row in rows]
    for row in rows:
        assert set((row.details or {}).keys()) == {"route", "role"}, row.details
    assert {(row.details or {}).get("route") for row in rows} == {
        "POST /api/lab/releases/{version}/rebuild",
        "POST /api/lab/releases/{version}/approve",
        "POST /api/lab/releases/{version}/reject"}
