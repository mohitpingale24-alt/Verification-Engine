"""NF2 contract denial audit — security track (GPT 1), standalone task.

The owner gates on PUT/DELETE /api/contracts/{id} (Worker C, consolidated
fix round) return 403 to collaborators, but the denial itself was never
recorded: auth.require_owner raises without writing an audit row, and no
exception handler audits 403s. This file pins the fix: each denied
contract PUT/DELETE writes one sanitized `authz.denied` row (separate
session — the request session rolls back on the raise), visible through
GET /api/audit, with no secret-bearing details.

Scope: PUT/DELETE /api/contracts/{id} only. No other route is changed.
"""
from sqlalchemy import select

from backend.app import auth
from backend.app.database import Audit, User, Workspace
from backend.tests.gate_helpers import add_collaborator, login_as, workspace
from backend.tests.test_data_collection_g3_reassessment import create_contract
from backend.tests.test_nf2_nf5_delete_inventory import (
    _contract_body, _setup_contract, OWNER, COLLAB,
)


def _denials(app, target_id):
    with app.state.session_factory() as db:
        return db.scalars(select(Audit).where(
            Audit.action == "authz.denied",
            Audit.target_id == target_id)).all()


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


def test_nf2_denial_audit_collaborator_put(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    before = client.get(f"/api/contracts/{contract['id']}").json()
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=0))
    assert result.status_code == 403, result.text
    # contents unchanged (contract_view flattens the body: rpo_minutes
    # is a top-level key, there is no "body" key in the view)
    after = client.get(f"/api/contracts/{contract['id']}").json()
    assert after["version"] == before["version"]
    assert after["rpo_minutes"] == before["rpo_minutes"]
    # exactly one denial row, actor = collaborator, no secret details
    rows = _denials(app, contract["id"])
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "contract.update", "role": "collaborator"}
    # visible through the sanitized audit log API
    log = client.get("/api/audit", params={"q": "authz.denied"})
    assert log.status_code == 200, log.text
    assert any(item["target_id"] == contract["id"]
               and item["action"] == "authz.denied"
               for item in log.json()["items"])


def test_nf2_denial_audit_collaborator_delete(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    result = client.delete(f"/api/contracts/{contract['id']}")
    assert result.status_code == 403, result.text
    assert client.get(f"/api/contracts/{contract['id']}").status_code == 200
    rows = _denials(app, contract["id"])
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "contract.delete", "role": "collaborator"}


def test_nf2_denial_audit_cross_workspace_put(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=0))
    assert result.status_code == 403, result.text
    rows = _denials(app, contract["id"])
    assert len(rows) == 1
    assert rows[0].details == {"route": "contract.update", "role": "collaborator"}


def test_nf2_no_denial_row_for_owner_success(workspace):
    client, app, settings, tmp_path = workspace
    contract, snap_id = _setup_contract(client, app, settings, tmp_path)
    result = client.put(f"/api/contracts/{contract['id']}",
                        json=_contract_body(snap_id, rpo_minutes=5),
                        headers={"If-Match": str(contract["version"])})
    assert result.status_code == 200, result.text
    assert _denials(app, contract["id"]) == []
    contract2 = create_contract(client, snap_id)
    result = client.delete(f"/api/contracts/{contract2['id']}")
    assert result.status_code == 204, result.text
    assert _denials(app, contract2["id"]) == []
