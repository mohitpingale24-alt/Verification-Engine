"""NF2 incident denial audit — security track (GPT 1), standalone Task 2.

The owner gates on POST /api/incidents/{id}/resolve and
POST /api/incidents/{id}/status (Worker C, consolidated fix round)
return 403 to collaborators, but the denial itself was never recorded:
auth.require_owner raises without writing an audit row, and no
exception handler audits 403s. This file pins the fix: each denied
resolve/status writes one sanitized `authz.denied` row (separate
session — the request session rolls back on the raise), visible through
GET /api/audit, with no secret-bearing details.

Scope: /resolve and /status only. The L1 machine, the gates themselves
and the recovery-decision route are unchanged.
"""
from sqlalchemy import select

from backend.app import auth
from backend.app.database import Audit, Incident, User, Workspace
from backend.tests.gate_helpers import add_collaborator, login_as, sign_in, workspace
from backend.tests.test_nf2_nf5_delete_inventory import (
    _report_incident, OWNER, COLLAB,
)


def _denials(app, target_id):
    with app.state.session_factory() as db:
        return db.scalars(select(Audit).where(
            Audit.action == "authz.denied",
            Audit.target_id == target_id)).all()


def _incident_row(app, incident_id):
    with app.state.session_factory() as db:
        rec = db.get(Incident, incident_id)
        return (rec.status, rec.resolved_at)


def _lifecycle_actions(app, incident_id):
    with app.state.session_factory() as db:
        return [r.action for r in db.scalars(select(Audit).where(
            Audit.target_id == incident_id,
            Audit.action.in_(["incident.status_changed", "incident.resolved"]))).all()]


def _foreign_user(app):
    with app.state.session_factory() as db:
        foreign = User(email="foreign@example.test", name="Foreign",
                       password_hash=auth.password_hash("Foreign passphrase 42"),
                       role="collaborator")
        db.add(foreign)
        db.flush()
        db.add(Workspace(id="other", admin_id=foreign.id))
        db.commit()
        return foreign.id


def test_nf2_denial_audit_collaborator_resolve(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    before = _incident_row(app, incident_id)
    result = client.post(f"/api/incidents/{incident_id}/resolve")
    assert result.status_code == 403, result.text
    assert _incident_row(app, incident_id) == before
    assert _lifecycle_actions(app, incident_id) == []
    rows = _denials(app, incident_id)
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "incident.resolve", "role": "collaborator"}
    log = client.get("/api/audit", params={"q": "authz.denied"})
    assert log.status_code == 200, log.text
    assert any(item["target_id"] == incident_id
               and item["action"] == "authz.denied"
               for item in log.json()["items"])


def test_nf2_denial_audit_collaborator_status(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    before = _incident_row(app, incident_id)
    result = client.post(f"/api/incidents/{incident_id}/status",
                         json={"status": "investigating"})
    assert result.status_code == 403, result.text
    assert _incident_row(app, incident_id) == before
    assert _lifecycle_actions(app, incident_id) == []
    rows = _denials(app, incident_id)
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "incident.status", "role": "collaborator"}


def test_nf2_denial_audit_cross_workspace_status(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    result = client.post(f"/api/incidents/{incident_id}/status",
                         json={"status": "investigating"})
    assert result.status_code == 403, result.text
    assert _incident_row(app, incident_id) == ("open", None)
    rows = _denials(app, incident_id)
    assert len(rows) == 1
    assert rows[0].details == {"route": "incident.status", "role": "collaborator"}


def test_nf2_no_denial_row_for_owner_success(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    result = client.post(f"/api/incidents/{incident_id}/status",
                         json={"status": "investigating"})
    assert result.status_code == 200, result.text
    result = client.post(f"/api/incidents/{incident_id}/resolve")
    assert result.status_code == 200, result.text
    assert _denials(app, incident_id) == []
    assert sorted(_lifecycle_actions(app, incident_id)) == sorted([
        "incident.status_changed", "incident.resolved"])
