"""Consistent data source authorization — security track (GPT 1), Task 4B.

The owner gate on data-source routes was PostgreSQL-only: create, PUT,
test and sync called auth.require_owner only when kind == "postgres_db",
so a collaborator could create, mutate, test and sync every other kind
(local_directory, git_repo, sqlite_db, container_env, app_logs, ...).
Task 4B extends the gate to every kind. DELETE was already owner-only.

Scope: the four routes in main.py only (create/update/test/sync).
The PostgreSQL allowlist checks, filesystem boundaries, network
restrictions, credential handling and resource limits are unchanged.
Denials are recorded once by the shared Task 4A auditing in auth.py.
Software scan authorization is explicitly out of scope and untouched.
"""
from sqlalchemy import select

from backend.app import auth
from backend.app.database import Audit, DataSource, Job, User, Workspace
from backend.tests.gate_helpers import (
    add_collaborator, login_as, sign_in, workspace,
)
from backend.tests.test_b4_owner_gate_put import (
    _as_collab, _as_owner, _setup, PG_DSN,
)
from backend.tests.test_nf2_nf5_delete_inventory import COLLAB


def _denials(app, target_id=None):
    with app.state.session_factory() as db:
        q = select(Audit).where(Audit.action == "authz.denied")
        if target_id is not None:
            q = q.where(Audit.target_id == target_id)
        return db.scalars(q).all()


def _source(app, source_id):
    with app.state.session_factory() as db:
        r = db.get(DataSource, source_id)
        return (r.name, r.enabled) if r else None


def _collection_jobs(app):
    with app.state.session_factory() as db:
        return db.scalars(select(Job).where(Job.kind == "collection")).all()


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


def test_4b_collaborator_create_any_kind_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    cases = [
        {"kind": "local_directory", "name": "sneak", "path": str(root)},
        {"kind": "git_repo", "name": "sneak", "path": str(root)},
        {"kind": "sqlite_db", "name": "sneak", "path": str(tmp_path / "x.db")},
        {"kind": "app_logs", "name": "sneak", "path": str(root)},
        {"kind": "container_env", "name": "sneak"},
    ]
    for body in cases:
        result = client.post("/api/data-sources", json=body)
        assert result.status_code == 403, (body["kind"], result.text)
    rows = _denials(app)
    assert len(rows) == len(cases), [(r.target_id, r.details) for r in rows]
    assert all(r.target_id is None and r.details == {
        "route": "POST /api/data-sources", "role": "collaborator"} for r in rows)
    with app.state.session_factory() as db:
        assert db.scalar(select(DataSource).where(
            DataSource.name == "sneak")) is None


def test_4b_collaborator_mutations_any_kind_are_403_and_unchanged(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    before = _source(app, local_id)
    for body in ({"name": "renamed"}, {"enabled": False},
                 {"schedule_seconds": 3600}):
        result = client.put(f"/api/data-sources/{local_id}", json=body)
        assert result.status_code == 403, (body, result.text)
    assert _source(app, local_id) == before
    rows = _denials(app, local_id)
    assert len(rows) == 3
    assert all(r.details == {"route": "PUT /api/data-sources/{record_id}",
                             "role": "collaborator"} for r in rows)


def test_4b_collaborator_test_and_sync_never_reach_collector(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    jobs_before = len(_collection_jobs(app))
    result = client.post(f"/api/data-sources/{local_id}/test")
    assert result.status_code == 403, result.text
    result = client.post(f"/api/data-sources/{local_id}/sync")
    assert result.status_code == 403, result.text
    assert len(_collection_jobs(app)) == jobs_before
    assert _source(app, local_id) == ("proj", True)
    rows = _denials(app, local_id)
    assert [r.details["route"] for r in rows] == [
        "POST /api/data-sources/{record_id}/test",
        "POST /api/data-sources/{record_id}/sync"]


def test_4b_denied_sync_on_paused_source_is_403_not_409(workspace):
    """The gate sits before the enabled check, so a denied sync on a
    paused source reports 403 (not the 409 a collaborator used to get
    only because their own earlier disable had succeeded)."""
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    assert client.put(f"/api/data-sources/{local_id}",
                      json={"enabled": False}).status_code == 200
    _as_collab(client)
    result = client.post(f"/api/data-sources/{local_id}/sync")
    assert result.status_code == 403, result.text
    assert len(_denials(app, local_id)) == 1


def test_4b_reviewer_mutations_are_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    for call in (
            lambda: client.post("/api/data-sources",
                                json={"kind": "local_directory", "name": "x",
                                      "path": str(root)}),
            lambda: client.put(f"/api/data-sources/{local_id}", json={"enabled": False}),
            lambda: client.post(f"/api/data-sources/{local_id}/test"),
            lambda: client.post(f"/api/data-sources/{local_id}/sync"),
            lambda: client.delete(f"/api/data-sources/{local_id}")):
        assert call().status_code == 403
    assert _source(app, local_id) == ("proj", True)
    rows = _denials(app)
    assert len(rows) == 5
    assert all(r.details["role"] == "reviewer" for r in rows)


def test_4b_cross_workspace_operations_denied(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    assert client.put(f"/api/data-sources/{local_id}",
                      json={"name": "foreign"}).status_code == 403
    assert client.delete(f"/api/data-sources/{pg_id}").status_code == 403
    assert client.post(f"/api/data-sources/{local_id}/sync").status_code == 403
    assert _source(app, local_id) == ("proj", True)
    assert len(_denials(app, local_id)) == 2
    assert len(_denials(app, pg_id)) == 1


def test_4b_owner_operations_succeed_for_all_kinds(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/data-sources", json={
        "kind": "git_repo", "name": "owner-repo", "path": str(root)})
    assert created.status_code == 201, created.text
    git_id = created.json()["id"]
    renamed = client.put(f"/api/data-sources/{local_id}", json={"name": "renamed"})
    assert renamed.status_code == 200 and renamed.json()["name"] == "renamed"
    disabled = client.put(f"/api/data-sources/{local_id}", json={"enabled": False})
    assert disabled.status_code == 200 and disabled.json()["enabled"] is False
    enabled = client.put(f"/api/data-sources/{local_id}", json={"enabled": True})
    assert enabled.status_code == 200 and enabled.json()["enabled"] is True
    tested = client.post(f"/api/data-sources/{local_id}/test")
    assert tested.status_code == 200, tested.text
    jobs_before = len(_collection_jobs(app))
    synced = client.post(f"/api/data-sources/{local_id}/sync")
    assert synced.status_code == 202, synced.text
    assert len(_collection_jobs(app)) == jobs_before + 1
    pg_synced = client.post(f"/api/data-sources/{pg_id}/sync")
    assert pg_synced.status_code == 202, pg_synced.text
    deleted = client.delete(f"/api/data-sources/{git_id}")
    assert deleted.status_code == 204, deleted.text
    assert _source(app, git_id) is None
    assert _denials(app) == []


def test_4b_authorized_reads_remain_functional(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    assert client.get("/api/data-sources").status_code == 200
    assert client.get(f"/api/data-sources/{local_id}").status_code == 200
    assert client.get(f"/api/data-sources/{local_id}/runs").status_code == 200
    _as_owner(client)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    assert client.get("/api/data-sources").status_code == 200
    assert client.get(f"/api/data-sources/{pg_id}").status_code == 200
    assert _denials(app) == []


def test_4b_postgres_allowlist_intact(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    unapproved = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "bad",
        "dsn": "postgresql://user:pass@1.2.3.4:5432/db?sslmode=require"})
    assert unapproved.status_code == 422, unapproved.text
    # The collaborator still gets 403 (not 422) on the postgres source —
    # the authorization gate fires before the destination check.
    _as_collab(client)
    assert client.put(f"/api/data-sources/{pg_id}",
                      json={"enabled": False}).status_code == 403
    assert client.post(f"/api/data-sources/{pg_id}/sync").status_code == 403
    assert len(_denials(app, pg_id)) == 2
