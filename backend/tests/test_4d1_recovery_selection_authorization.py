"""DRAFT (in /tmp, NOT yet copied into the repo) — Task 4D.1 tests.

Recovery selection authorization — security track (GPT 4), Task 4D.1.

Root cause (verified live, /tmp/verify_4d1.py): POST /api/recovery-selections
ran under auth.require_user, so a collaborator — and a cross-workspace user —
could create a selection (201, real row) for any analysis plan or lab pair.
Approve and the incident recovery-decision route were already owner-only.

Fix (main.py only): the create route keeps require_user as its dependency and
calls auth.require_owner(request) after the alternative-existence checks
(all 404s) and before db.add — the Tasks 4B/4C placement, preserving the
NF5 404 -> 403 -> 422 order for existence. Denials go through the shared
Task 4A auditing in auth.py: exactly one sanitized authz.denied row each.
auth.py, restore execution, archive fallback, migrations and every other
route are untouched.
"""
from sqlalchemy import select

from backend.app import auth
from backend.app.database import Audit, Incident, RecoverySelection, User, Workspace
from backend.tests.gate_helpers import add_collaborator, login_as, sign_in, workspace
from backend.tests.test_nf2_nf5_delete_inventory import (
    _as_collab, _as_owner, _report_incident, COLLAB, OWNER,
)
from backend.tests.test_step3_pages import (
    _factory_user, _seed_analysis, _seed_lab_run,
)


def _denials(app, target_id=None):
    with app.state.session_factory() as db:
        q = select(Audit).where(Audit.action == "authz.denied")
        if target_id is not None:
            q = q.where(Audit.target_id == target_id)
        return db.scalars(q).all()


def _selection_rows(app):
    with app.state.session_factory() as db:
        return db.scalars(select(RecoverySelection)).all()


def _incident_decision(app, incident_id):
    with app.state.session_factory() as db:
        rec = db.get(Incident, incident_id)
        return (rec.details or {}).get("recovery_decision")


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


def _setup(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _inventory_id, contract_id, analysis_id = _seed_analysis(factory, user_id)
    run_id = _seed_lab_run(factory, user_id)
    incident_id = _report_incident(client)
    return client, app, settings, tmp_path, analysis_id, run_id, incident_id


def _owner_selection(client, analysis_id):
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-a", "rationale": "Owner pick."})
    assert result.status_code == 201, result.text
    return result.json()


def test_4d1_collaborator_create_analysis_is_403_and_no_row(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-b", "rationale": "Collab pick."})
    assert result.status_code == 403, result.text
    assert _selection_rows(app) == []
    rows = _denials(app)
    assert len(rows) == 1, [(r.target_id, r.details) for r in rows]
    assert rows[0].target_id is None
    assert rows[0].details == {"route": "POST /api/recovery-selections",
                               "role": "collaborator"}


def test_4d1_collaborator_create_lab_is_403_and_no_row(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id,
        "alternative_id": "1.0@point-a", "rationale": "Collab pick."})
    assert result.status_code == 403, result.text
    assert _selection_rows(app) == []
    assert len(_denials(app)) == 1


def test_4d1_collaborator_create_unknown_analysis_is_404_not_403(workspace):
    """The gate sits after the existence checks: a denied user asking for
    a source that does not exist gets the 404, and no denial row — the
    NF5 404 -> 403 -> 422 order, same as Tasks 4B/4C."""
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": "no-such-analysis",
        "alternative_id": "backup-a"})
    assert result.status_code == 404, result.text
    assert _selection_rows(app) == []
    assert _denials(app) == []


def test_4d1_collaborator_create_invalid_body_is_422_not_403(workspace):
    """A malformed request (both sources given) is a validation error,
    not an authorization decision: 422, no row, no denial audit."""
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id, "analysis_id": analysis_id,
        "alternative_id": "1.0@point-a"})
    assert result.status_code == 422, result.text
    assert _selection_rows(app) == []
    assert _denials(app) == []


def test_4d1_collaborator_approve_and_decision_denied_and_unchanged(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    selection = _owner_selection(client, analysis_id)
    add_collaborator(client)
    _as_collab(client)
    result = client.post(f"/api/recovery-selections/{selection['id']}/approve")
    assert result.status_code == 403, result.text
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision", json={
        "alternative_id": "backup-a", "rationale": "Collab choice.",
        "source": "analysis"})
    assert result.status_code == 403, result.text
    rows = _selection_rows(app)
    assert len(rows) == 1 and rows[0].status == "selected"
    assert rows[0].approved_by is None
    assert _incident_decision(app, incident_id) is None
    approve_rows = [r for r in _denials(app)
                    if r.details["route"] == "POST /api/recovery-selections/{selection_id}/approve"]
    assert len(approve_rows) == 1
    assert approve_rows[0].details["role"] == "collaborator"
    decision_rows = _denials(app, incident_id)
    assert len(decision_rows) == 1
    assert decision_rows[0].details == {"route": "incident.recovery_decision",
                                        "role": "collaborator"}


def test_4d1_reviewer_mutations_are_403(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    selection = _owner_selection(client, analysis_id)
    _as_owner(client)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    for call in (
            lambda: client.post("/api/recovery-selections", json={
                "source": "analysis", "analysis_id": analysis_id,
                "alternative_id": "backup-b"}),
            lambda: client.post(
                f"/api/recovery-selections/{selection['id']}/approve"),
            lambda: client.post(
                f"/api/incidents/{incident_id}/recovery-decision", json={
                    "alternative_id": "backup-a", "rationale": "Reader.",
                    "source": "analysis"})):
        assert call().status_code == 403
    assert len(_selection_rows(app)) == 1
    assert _incident_decision(app, incident_id) is None
    rows = _denials(app)
    assert len(rows) == 3
    assert all(r.details["role"] == "reviewer" for r in rows)


def test_4d1_cross_workspace_operations_denied(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    selection = _owner_selection(client, analysis_id)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-b", "rationale": "Foreign pick."})
    assert result.status_code == 403, result.text
    result = client.post(f"/api/recovery-selections/{selection['id']}/approve")
    assert result.status_code == 403, result.text
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision", json={
        "alternative_id": "backup-a", "rationale": "Foreign.",
        "source": "analysis"})
    assert result.status_code == 403, result.text
    assert len(_selection_rows(app)) == 1
    assert _incident_decision(app, incident_id) is None
    assert len(_denials(app, incident_id)) == 1
    assert len([r for r in _denials(app)
                if r.details["route"] == "POST /api/recovery-selections"]) == 1
    assert len([r for r in _denials(app)
                if r.details["route"] ==
                "POST /api/recovery-selections/{selection_id}/approve"]) == 1


def test_4d1_owner_operations_succeed(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-a", "rationale": "Only feasible plan."})
    assert result.status_code == 201, result.text
    selection = result.json()
    assert selection["status"] == "selected", "selection never approves"
    assert selection["detail"]["feasible"] is True
    assert selection["approved_by"] is None
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id,
        "alternative_id": "1.0@point-a", "rationale": "Lab pair."})
    assert result.status_code == 201, result.text
    assert result.json()["detail"]["decision"] == "selected"
    result = client.post(f"/api/recovery-selections/{selection['id']}/approve")
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "approved"
    result = client.post(f"/api/recovery-selections/{selection['id']}/approve")
    assert result.status_code == 409
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision", json={
        "alternative_id": "backup-a", "rationale": "Chosen: feasible plan A.",
        "source": "analysis"})
    assert result.status_code == 200, result.text
    decision = result.json()["details"]["recovery_decision"]
    assert decision["selection_id"] == selection["id"]
    assert decision["selection_status"] == "approved"
    factory, _user_id = _factory_user(app)
    with factory() as db:
        assert len(db.scalars(select(Audit).where(
            Audit.action == "recovery_selection.created")).all()) == 2
        assert len(db.scalars(select(Audit).where(
            Audit.action == "recovery_selection.approved")).all()) == 1
        assert len(db.scalars(select(Audit).where(
            Audit.action == "incident.recovery_decision")).all()) == 1
    assert _denials(app) == []


def test_4d1_owner_validation_preserved(workspace):
    """Independent policy/eligibility validation is unchanged by the
    gate: unknown alternatives still 404, malformed requests still
    422, and no row is created by either."""
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-z"})
    assert result.status_code == 404, result.text
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id,
        "alternative_id": "1.0@point-z"})
    assert result.status_code == 404, result.text
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id, "analysis_id": analysis_id,
        "alternative_id": "1.0@point-a"})
    assert result.status_code == 422, result.text
    assert _selection_rows(app) == []
    assert _denials(app) == []


def test_4d1_authorized_reads_remain_functional(workspace):
    client, app, settings, tmp_path, analysis_id, run_id, incident_id = _setup(workspace)
    _owner_selection(client, analysis_id)
    assert client.get("/api/recovery-selections").status_code == 200
    assert client.get("/api/incidents").status_code == 200
    add_collaborator(client)
    _as_collab(client)
    assert client.get("/api/recovery-selections").status_code == 200
    assert client.get("/api/incidents").status_code == 200
    _as_owner(client)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    assert client.get("/api/recovery-selections").status_code == 200
    assert client.get("/api/incidents").status_code == 200
    assert _denials(app) == []
