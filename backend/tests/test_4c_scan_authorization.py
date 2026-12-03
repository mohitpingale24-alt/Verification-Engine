"""Consistent software scan authorization — security track (GPT 1), Task 4C.

The owner gate on software/SBOM scan routes was PostgreSQL-linked only:
create, rescan, rederive and flag-stale called auth.require_owner only
when the scan was linked to a postgres source, so a collaborator could
create, rescan, rederive and flag-stale unlinked scans and scans linked
to any other kind. Task 4C extends the gate to every scan target.
Requalification was already owner-only; the manual vulnerability-
intelligence refresh has no separate route (it runs through sync/test
of a vuln_intel data source, owner-gated since Task 4B) and is verified
here, not re-fixed.

Scope: the four routes in main.py only (create/rescan/rederive/
flag-stale). The worker path, filesystem boundaries, destination
authorization, resource limits and secret handling are unchanged.
Denials are recorded once by the shared Task 4A auditing in auth.py.
"""
import time

from sqlalchemy import select

from backend.app import auth
from backend.app.database import (
    Audit, DataSource, Job, SbomComponent, SbomScan, User, Workspace,
)
from backend.app.worker import Worker
from backend.tests.gate_helpers import (
    add_collaborator, login_as, sign_in, workspace,
)
from backend.tests.test_b4_owner_gate_put import (
    _as_collab, _as_owner, _seed_pg_scan, _setup,
)
from backend.tests.test_nf2_nf5_delete_inventory import COLLAB


def _denials(app, target_id=None):
    with app.state.session_factory() as db:
        q = select(Audit).where(Audit.action == "authz.denied")
        if target_id is not None:
            q = q.where(Audit.target_id == target_id)
        return db.scalars(q).all()


def _scan_jobs(app):
    with app.state.session_factory() as db:
        return db.scalars(select(Job).where(Job.kind == "sbom_scan")).all()


def _scan_row(app, scan_id):
    with app.state.session_factory() as db:
        r = db.get(SbomScan, scan_id)
        return (r.status, r.target, r.source_id) if r else None


def _components(app, scan_id):
    with app.state.session_factory() as db:
        return [(c.name, c.version) for c in db.scalars(
            select(SbomComponent).where(SbomComponent.scan_id == scan_id)).all()]


def _foreign_user(app):
    with app.state.session_factory() as db:
        foreign = User(email="foreign@example.test", name="Foreign",
                       password_hash=auth.password_hash("Foreign passphrase 42"),
                       role="collaborator")
        db.add(foreign)
        db.flush()
        db.add(Workspace(id="other", admin_id=foreign.id))
        db.commit()


def _reviewer(client):
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")


def test_4c_collaborator_scan_creation_any_target_is_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    for body in ({"target": str(root)},
                 {"target": str(root), "source_id": local_id}):
        result = client.post("/api/sbom-scans", json=body)
        assert result.status_code == 403, (body, result.text)
    assert _scan_jobs(app) == []
    rows = _denials(app)
    assert len(rows) == 2
    assert all(r.target_id is None and r.details == {
        "route": "POST /api/sbom-scans", "role": "collaborator"} for r in rows)


def test_4c_collaborator_rescan_rederive_flag_stale_any_target_are_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    scan_id, component_id = _seed_pg_scan(app, None)
    _as_collab(client)
    before_row = _scan_row(app, scan_id)
    before_comps = _components(app, scan_id)
    jobs_before = len(_scan_jobs(app))
    assert client.post(f"/api/sbom-scans/{scan_id}/rescan").status_code == 403
    assert client.post(f"/api/sbom-scans/{scan_id}/rederive").status_code == 403
    assert client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale"
    ).status_code == 403
    assert _scan_row(app, scan_id) == before_row
    assert _components(app, scan_id) == before_comps
    assert len(_scan_jobs(app)) == jobs_before
    rows = _denials(app, scan_id)
    assert [r.details["route"] for r in rows] == [
        "POST /api/sbom-scans/{record_id}/rescan",
        "POST /api/sbom-scans/{record_id}/rederive",
        "POST /api/sbom-scans/{record_id}/components/{component_id}/flag-stale"]


def test_4c_reviewer_scan_writes_are_403(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    scan_id, component_id = _seed_pg_scan(app, None)
    _reviewer(client)
    assert client.post("/api/sbom-scans",
                       json={"target": str(root)}).status_code == 403
    assert client.post(f"/api/sbom-scans/{scan_id}/rescan").status_code == 403
    assert client.post(f"/api/sbom-scans/{scan_id}/rederive").status_code == 403
    assert client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale"
    ).status_code == 403
    assert client.post("/api/admin/sbom-scans/requalify").status_code == 403
    rows = _denials(app)
    assert len(rows) == 5
    assert all(r.details["role"] == "reviewer" for r in rows)


def test_4c_cross_workspace_scan_operations_denied(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    scan_id, _component_id = _seed_pg_scan(app, None)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    assert client.post("/api/sbom-scans",
                       json={"target": str(root)}).status_code == 403
    assert client.post(f"/api/sbom-scans/{scan_id}/rescan").status_code == 403
    assert _scan_jobs(app) == []
    assert _scan_row(app, scan_id)[0] == "completed"


def test_4c_owner_scan_operations_succeed(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/sbom-scans",
                          json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    rescanned = client.post(f"/api/sbom-scans/{scan_id}/rescan")
    assert rescanned.status_code == 201, rescanned.text
    scan_id2, component_id = _seed_pg_scan(app, None)
    rederived = client.post(f"/api/sbom-scans/{scan_id2}/rederive")
    assert rederived.status_code == 200, rederived.text
    assert rederived.json()["components"] == 1
    # Rederive deletes and re-adds the components, so the stored id is
    # stale — fetch the current one before flagging.
    with app.state.session_factory() as db:
        component_id = db.scalars(select(SbomComponent).where(
            SbomComponent.scan_id == scan_id2)).first().id
    flagged = client.post(
        f"/api/sbom-scans/{scan_id2}/components/{component_id}/flag-stale")
    assert flagged.status_code == 200, flagged.text
    requalified = client.post("/api/admin/sbom-scans/requalify")
    assert requalified.status_code == 202, requalified.text
    assert _denials(app) == []


def test_4c_authorized_reads_remain_functional(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    scan_id, _component_id = _seed_pg_scan(app, None)
    _as_collab(client)
    assert client.get("/api/sbom-scans").status_code == 200
    assert client.get(f"/api/sbom-scans/{scan_id}").status_code == 200
    assert client.get("/api/vulnerabilities").status_code == 200
    _as_owner(client)
    _reviewer(client)
    assert client.get("/api/sbom-scans").status_code == 200
    assert client.get(f"/api/sbom-scans/{scan_id}").status_code == 200
    assert _denials(app) == []


def test_4c_worker_automatic_scan_still_functional(workspace):
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/sbom-scans",
                          json={"target": str(root), "offline": True})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    with app.state.session_factory() as db:
        job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).all()
        job = next(j for j in job if (j.params or {}).get("scan_id") == scan_id)
        job_id = job.id
    worker = Worker(app.state.session_factory, settings)
    for _ in range(8):
        with app.state.session_factory() as db:
            if db.get(Job, job_id).status in ("succeeded", "failed", "cancelled"):
                break
        worker.run_once()
    with app.state.session_factory() as db:
        assert db.get(Job, job_id).status in ("succeeded", "failed", "cancelled")
    assert _scan_row(app, scan_id)[0] != "queued"


def test_4c_vuln_intel_refresh_stays_owner_only(workspace):
    """The manual vuln-intel refresh has no separate route: it runs
    through sync/test of a vuln_intel data source, owner-gated since
    Task 4B. Verified here, not re-fixed."""
    client, app, settings, tmp_path, root, pg_id, local_id = _setup(workspace)
    _as_owner(client)
    created = client.post("/api/data-sources",
                          json={"kind": "vuln_intel", "name": "intel"})
    assert created.status_code == 201, created.text
    intel_id = created.json()["id"]
    _as_collab(client)
    assert client.post(f"/api/data-sources/{intel_id}/sync").status_code == 403
    assert client.post(f"/api/data-sources/{intel_id}/test").status_code == 403
    _as_owner(client)
    assert client.post(f"/api/data-sources/{intel_id}/sync").status_code == 202
    assert len(_denials(app, intel_id)) == 2
