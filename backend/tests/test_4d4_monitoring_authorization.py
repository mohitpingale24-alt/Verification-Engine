"""Task 4D.4 — monitoring authorization.

Evidence-monitor creation and modification (including `enabled`, the
activation/suspension control) are owner-only: a collaborator, reviewer
or cross-workspace user gets 403 and changes nothing — no monitor row,
no job, no runtime state. Live-environment start/stop were already
owner-only (verified, not changed) and are pinned here too. Reads stay
open to collaborators and reviewers, and automatic scheduled monitoring
(worker-side, no HTTP auth) is preserved: an owner-created enabled
monitor is still queued by the scheduler.
"""
import time

from sqlalchemy import select

from backend.app import auth
from backend.app.database import Audit, EvidenceMonitor, Job, LiveEnvironment, User, Workspace
from backend.app.evidence_monitoring import queue_due_monitors
from backend.tests.gate_helpers import add_collaborator, drain, login_as, sign_in
from backend.tests.test_application import workspace  # noqa: F401  (pytest fixture)
from backend.tests.test_certificate_application import saved_assessment


def _denials(app):
    with app.state.session_factory() as db:
        return db.scalars(select(Audit).where(Audit.action == "authz.denied")).all()


def _counts(app):
    with app.state.session_factory() as db:
        return {"monitors": len(db.scalars(select(EvidenceMonitor)).all()),
                "jobs": len(db.scalars(select(Job)).all()),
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


def _setup_monitor(workspace):
    """A saved assessment + matching evidence source + submitted inventory,
    as the signed-in owner. Returns (client, app, saved, source)."""
    client, app, settings = workspace
    saved = saved_assessment(workspace)
    snapshot = client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]
    source = client.post("/api/evidence-sources", json={
        "name": "Explicit generated local evidence feed",
        "account_id": snapshot["account_id"], "regions": snapshot["regions"]})
    assert source.status_code == 201, source.text
    source = source.json()
    imported = client.post("/api/inventories/import", json={
        "name": "Explicit generated comparison", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    submitted = client.post(f"/api/evidence-sources/{source['id']}/submissions", json={
        "inventory_id": imported.json()["id"], "idempotency_key": "generated-local-submission"})
    assert submitted.status_code == 201, submitted.text
    return client, app, saved, source


def _monitor_body(source, **changes):
    return {"source_id": source["id"], "interval_seconds": 10,
            "max_snapshot_age_seconds": 60, "enabled": True, **changes}


def _create_monitor(client, saved, source):
    response = client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                           json=_monitor_body(source))
    assert response.status_code == 201, response.text
    return response.json()


def _monitor_state(app, monitor_id):
    with app.state.session_factory() as db:
        row = db.get(EvidenceMonitor, monitor_id)
        return (row.enabled, row.revision, row.interval_seconds) if row else None


def test_collaborator_monitor_create_is_403_and_creates_nothing(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    before = _counts(app)
    result = client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                         json=_monitor_body(source))
    assert result.status_code == 403, result.text
    after = _counts(app)
    assert after["monitors"] == before["monitors"], "denied create made a monitor"
    assert after["jobs"] == before["jobs"], "denied create queued a job"
    assert after["denials"] == before["denials"] + 1, "denial not audited exactly once"
    # NF5 order: missing analysis / source still 404 for a collaborator.
    assert client.post("/api/analyses/nope/evidence-monitors",
                       json=_monitor_body(source)).status_code == 404
    assert client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                       json=_monitor_body(source, source_id="nope")).status_code == 404


def test_reviewer_monitor_create_is_403(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    _add_reviewer(client)
    login_as(client, "reviewer@example.test", "Colleague passphrase 42")
    before = _counts(app)
    result = client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                         json=_monitor_body(source))
    assert result.status_code == 403, result.text
    after = _counts(app)
    assert after["monitors"] == before["monitors"]
    assert after["denials"] == before["denials"] + 1


def test_cross_workspace_monitor_create_is_403(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    _add_foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    before = _counts(app)
    result = client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                         json=_monitor_body(source))
    assert result.status_code == 403, result.text
    after = _counts(app)
    assert after["monitors"] == before["monitors"]
    assert after["denials"] == before["denials"] + 1


def test_collaborator_monitor_update_is_403_and_changes_nothing(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    monitor = _create_monitor(client, saved, source)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    before = _counts(app)
    state_before = _monitor_state(app, monitor["id"])
    edit = {"interval_seconds": 20, "max_snapshot_age_seconds": 30, "enabled": False}
    result = client.put(f"/api/evidence-monitors/{monitor['id']}", json=edit,
                        headers={"If-Match": str(monitor["revision"])})
    assert result.status_code == 403, result.text
    assert _monitor_state(app, monitor["id"]) == state_before, "denied update changed the monitor"
    assert _counts(app)["denials"] == before["denials"] + 1
    # Gate before the If-Match checks: no header still means 403.
    assert client.put(f"/api/evidence-monitors/{monitor['id']}", json=edit).status_code == 403
    # NF5 order: missing monitor still 404.
    assert client.put("/api/evidence-monitors/nope", json=edit,
                      headers={"If-Match": "1"}).status_code == 404


def test_reviewer_monitor_update_is_403(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    monitor = _create_monitor(client, saved, source)
    _add_reviewer(client)
    login_as(client, "reviewer@example.test", "Colleague passphrase 42")
    state_before = _monitor_state(app, monitor["id"])
    result = client.put(f"/api/evidence-monitors/{monitor['id']}",
                        json={"interval_seconds": 20, "max_snapshot_age_seconds": 30,
                              "enabled": False},
                        headers={"If-Match": str(monitor["revision"])})
    assert result.status_code == 403, result.text
    assert _monitor_state(app, monitor["id"]) == state_before


def test_cross_workspace_monitor_update_is_403(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    monitor = _create_monitor(client, saved, source)
    _add_foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    state_before = _monitor_state(app, monitor["id"])
    result = client.put(f"/api/evidence-monitors/{monitor['id']}",
                        json={"interval_seconds": 20, "max_snapshot_age_seconds": 30,
                              "enabled": False},
                        headers={"If-Match": str(monitor["revision"])})
    assert result.status_code == 403, result.text
    assert _monitor_state(app, monitor["id"]) == state_before


def test_owner_monitor_create_update_and_automatic_scheduling(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    monitor = _create_monitor(client, saved, source)
    # Automatic scheduled monitoring (worker-side) still picks the monitor up.
    queued = queue_due_monitors(app.state.session_factory, now=time.time())
    assert len(queued) >= 1, queued
    # Owner suspend + re-enable still work end to end.
    suspended = client.put(
        f"/api/evidence-monitors/{monitor['id']}",
        json={"interval_seconds": 20, "max_snapshot_age_seconds": 30, "enabled": False},
        headers={"If-Match": str(monitor["revision"])})
    assert suspended.status_code == 200, suspended.text
    assert suspended.json()["enabled"] is False
    assert suspended.json()["revision"] == monitor["revision"] + 1
    reenabled = client.put(
        f"/api/evidence-monitors/{monitor['id']}",
        json={"interval_seconds": 10, "max_snapshot_age_seconds": 60, "enabled": True},
        headers={"If-Match": str(suspended.json()["revision"])})
    assert reenabled.status_code == 200, reenabled.text
    assert reenabled.json()["enabled"] is True
    # Owner: missing analysis / source still 404.
    assert client.post("/api/analyses/nope/evidence-monitors",
                       json=_monitor_body(source)).status_code == 404
    assert client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                       json=_monitor_body(source, source_id="nope")).status_code == 404


def test_live_environment_stays_owner_only(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    before = _counts(app)
    assert client.post("/api/live-environment/start").status_code == 403
    assert client.post("/api/live-environment/stop").status_code == 403
    assert _counts(app)["denials"] == before["denials"] + 2
    with app.state.session_factory() as db:
        env = db.scalar(select(LiveEnvironment).order_by(
            LiveEnvironment.created_at.desc()).limit(1))
        assert env is None or env.status != "running", "denied start changed runtime state"
    assert client.get("/api/live-environment").status_code == 200
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    assert client.post("/api/live-environment/start").status_code == 200
    assert client.post("/api/live-environment/stop").status_code == 200
    with app.state.session_factory() as db:
        env = db.scalar(select(LiveEnvironment).order_by(
            LiveEnvironment.created_at.desc()).limit(1))
    assert env is not None and env.status == "stopped"


def test_monitor_reads_preserved_for_collaborator(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    monitor = _create_monitor(client, saved, source)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    listed = client.get(f"/api/analyses/{saved['id']}/evidence-monitors")
    assert listed.status_code == 200, listed.text
    assert len(listed.json()["items"]) == 1
    assert client.get(f"/api/evidence-monitors/{monitor['id']}/runs").status_code == 200


def test_monitor_denial_rows_are_sanitized(workspace):
    client, app, saved, source = _setup_monitor(workspace)
    monitor = _create_monitor(client, saved, source)
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                       json=_monitor_body(source)).status_code == 403
    assert client.put(f"/api/evidence-monitors/{monitor['id']}",
                      json={"interval_seconds": 20, "max_snapshot_age_seconds": 30,
                            "enabled": False},
                      headers={"If-Match": str(monitor["revision"])}).status_code == 403
    assert client.post("/api/live-environment/start").status_code == 403
    rows = _denials(app)
    assert len(rows) == 3, [row.details for row in rows]
    for row in rows:
        assert set((row.details or {}).keys()) == {"route", "role"}, row.details
    assert {(row.details or {}).get("route") for row in rows} == {
        "POST /api/analyses/{record_id}/evidence-monitors",
        "PUT /api/evidence-monitors/{record_id}",
        "POST /api/live-environment/start"}
