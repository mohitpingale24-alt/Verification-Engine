"""Shared authorization-denial auditing — security track (GPT 1), Task 4A.

Tasks 1-3 found the same defect three times: require_user /
require_owner raised 403 without recording anything, so each route
wrapped the gate in its own try/except to write an authz.denied row.
That left every other owner-gated route unaudited (contract creation,
recovery decisions, team/data-source management, ...). The single
mechanism now lives in backend/app/auth.py (_audit_denial, called by
require_user on reviewer denials and by require_owner on owner-gate
denials); the five route-level wraps are gone, so a denial is recorded
exactly once no matter which route or dependency raised it.

Scope: auth.py + removal of the five wraps in main.py only. No gate
logic, status code, migration, feature or UI change.
"""
import pytest
from sqlalchemy import select

from backend.app import auth as auth_module
from backend.app.database import Audit, Job
from backend.tests.gate_helpers import (
    add_collaborator, login_as, sign_in, workspace,
)
from backend.tests.test_data_collection_g3_reassessment import create_contract
from backend.tests.test_nf2_nf5_delete_inventory import (
    _contract_body, _report_incident, _seed_selection, _setup_contract,
    OWNER, COLLAB,
)


def _denials(app, target_id=None):
    with app.state.session_factory() as db:
        q = select(Audit).where(Audit.action == "authz.denied")
        if target_id is not None:
            q = q.where(Audit.target_id == target_id)
        return db.scalars(q).all()


def _contract_with_secret_name(client, app, settings, tmp_path):
    """A contract whose name carries a fake secret — it must never
    appear in any audit row's details."""
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    body = _contract_body(snap_id, name="NF2 ghp_faketoken1234 contract")
    result = client.put(f"/api/contracts/{contract['id']}", json=body,
                        headers={"If-Match": str(contract["version"])})
    assert result.status_code == 200, result.text
    return contract, snap_id


def test_4a_reviewer_write_denial_audited_once(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=0))
    assert result.status_code == 403, result.text
    rows = _denials(app, contract["id"])
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "contract.update", "role": "reviewer"}
    assert rows[0].actor_id is not None
    # The contract itself is untouched.
    login_as(client, *OWNER)
    assert client.get(f"/api/contracts/{contract['id']}").json()["version"] == 1


def test_4a_collaborator_owner_operation_denial_audited_once(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=0))
    assert result.status_code == 403, result.text
    rows = _denials(app, contract["id"])
    assert len(rows) == 1
    assert rows[0].details == {"route": "contract.update", "role": "collaborator"}


def test_4a_contract_creation_denial_audited(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    result = client.post("/api/contracts", json=_contract_body(snap_id))
    assert result.status_code == 403, result.text
    rows = _denials(app)
    assert len(rows) == 1, [(r.action, r.target_id, r.details) for r in rows]
    assert rows[0].details == {"route": "contract.create", "role": "collaborator"}
    assert rows[0].target_id is None  # creation has no existing record


def test_4a_recovery_decision_denial_audited(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    # Seed a selection the decision endpoint can look up, so the
    # denial comes from the gate (403) rather than a missing selection.
    from backend.app.database import User
    with app.state.session_factory() as db:
        owner = db.scalars(select(User)).first()
        _seed_selection(app, owner.id)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision", json={
        "alternative_id": "alt-1", "source": "lab", "rationale": "probe"})
    assert result.status_code == 403, result.text
    rows = _denials(app, incident_id)
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "incident.recovery_decision", "role": "collaborator"}


def test_4a_five_denials_produce_exactly_five_rows(workspace):
    """Requirement 5: no duplicates across the old wrap sites."""
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    contract2 = create_contract(client, snap_id)
    incident_id = _report_incident(client)
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    with app.state.session_factory() as db:
        job_id = db.scalars(select(Job).where(Job.kind == "sbom_scan").order_by(
            Job.created_at.desc())).first().id
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    assert client.put(f"/api/contracts/{contract['id']}",
                      json=_contract_body(snap_id, rpo_minutes=0)).status_code == 403
    assert client.delete(f"/api/contracts/{contract2['id']}").status_code == 403
    assert client.post(f"/api/incidents/{incident_id}/resolve").status_code == 403
    assert client.post(f"/api/incidents/{incident_id}/status",
                       json={"status": "investigating"}).status_code == 403
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 403
    rows = _denials(app)
    assert len(rows) == 5, [(r.target_id, r.details) for r in rows]
    routes = sorted(r.details["route"] for r in rows)
    assert routes == ["contract.delete", "contract.update", "incident.resolve",
                      "incident.status", "job.cancel"]


def test_4a_authorized_operations_unaffected(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=5),
                        headers={"If-Match": str(contract["version"])})
    assert result.status_code == 200, result.text
    assert result.json()["version"] == 2
    created = client.post("/api/contracts", json=_contract_body(snap_id, name="second"))
    assert created.status_code == 201, created.text
    incident_id = _report_incident(client)
    assert client.post(f"/api/incidents/{incident_id}/status",
                       json={"status": "investigating"}).status_code == 200
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    assert client.get("/api/contracts").status_code == 200
    assert client.get("/api/incidents").status_code == 200
    assert client.get("/api/audit").status_code == 200
    assert _denials(app) == []


def test_4a_no_sensitive_information_in_denial_rows(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _contract_with_secret_name(client, app, settings, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    assert client.put(f"/api/contracts/{contract['id']}",
                      json=_contract_body(snap_id, rpo_minutes=0)).status_code == 403
    assert client.post("/api/contracts", json=_contract_body(snap_id)).status_code == 403
    rows = _denials(app)
    assert len(rows) == 2
    for row in rows:
        assert set(row.details.keys()) == {"route", "role"}
        blob = str(row.details) + str(row.target_id)
        assert "ghp_" not in blob and "faketoken" not in blob
        assert "password" not in blob.lower() and "token" not in blob.lower()
        assert row.actor_id is not None


def test_4a_audit_failure_still_denies(monkeypatch, workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    before = client.get(f"/api/contracts/{contract['id']}").json()

    def _boom(*args, **kwargs):
        raise RuntimeError("audit store unavailable")

    monkeypatch.setattr(auth_module, "audit", _boom)
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=0))
    assert result.status_code == 403, result.text
    monkeypatch.undo()
    after = client.get(f"/api/contracts/{contract['id']}").json()
    assert after["version"] == before["version"]
    assert after["rpo_minutes"] == before["rpo_minutes"]
