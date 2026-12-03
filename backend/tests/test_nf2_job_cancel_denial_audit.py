"""NF2 job-cancel denial audit — security track (GPT 1), standalone Task 3.

The owner-or-creator gate on POST /api/jobs/{id}/cancel (Worker C,
consolidated fix round) returns 403 to collaborators cancelling
another user's job, but the denial itself was never recorded:
auth.require_owner raises without writing an audit row, and no
exception handler audits 403s. This file pins the fix: each denied
cancel writes one sanitized `authz.denied` row (separate session —
the request session rolls back on the raise), visible through
GET /api/audit, with no secret-bearing details.

Scope: /api/jobs/{id}/cancel only. The gate, the worker interruption
path and the resource cleanup are unchanged.
"""
from sqlalchemy import select

from backend.app import auth
from backend.app.database import Audit, Job, SbomScan, User, Workspace
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    seed_own_scan_job,
    sign_in,
    workspace,
)
from backend.tests.test_nf2_nf5_delete_inventory import COLLAB


def _queue_scan(client, app, tmp_path):
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    with app.state.session_factory() as db:
        return db.scalars(select(Job).where(Job.kind == "sbom_scan").order_by(
            Job.created_at.desc())).first().id


def _denials(app, target_id):
    with app.state.session_factory() as db:
        return db.scalars(select(Audit).where(
            Audit.action == "authz.denied",
            Audit.target_id == target_id)).all()


def _job_row(app, job_id):
    with app.state.session_factory() as db:
        r = db.get(Job, job_id)
        return (r.status, bool(r.cancel_requested))


def _scan_status(app, job_id):
    with app.state.session_factory() as db:
        job = db.get(Job, job_id)
        scan_id = (job.params or {}).get("scan_id")
        return db.get(SbomScan, scan_id).status if scan_id else None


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


def test_nf2_denial_audit_collaborator_cancel(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id = _queue_scan(client, app, tmp_path)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    before_job, before_scan = _job_row(app, job_id), _scan_status(app, job_id)
    result = client.post(f"/api/jobs/{job_id}/cancel")
    assert result.status_code == 403, result.text
    assert _job_row(app, job_id) == before_job
    assert _scan_status(app, job_id) == before_scan
    rows = _denials(app, job_id)
    assert len(rows) == 1, [(r.action, r.actor_id, r.details) for r in rows]
    assert rows[0].details == {"route": "job.cancel", "role": "collaborator"}
    log = client.get("/api/audit", params={"q": "authz.denied"})
    assert log.status_code == 200, log.text
    assert any(item["target_id"] == job_id
               and item["action"] == "authz.denied"
               for item in log.json()["items"])


def test_nf2_denial_audit_cross_workspace_cancel(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id = _queue_scan(client, app, tmp_path)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    result = client.post(f"/api/jobs/{job_id}/cancel")
    assert result.status_code == 403, result.text
    assert _job_row(app, job_id) == ("queued", False)
    rows = _denials(app, job_id)
    assert len(rows) == 1
    assert rows[0].details == {"route": "job.cancel", "role": "collaborator"}


def test_nf2_reviewer_cancel_denied_without_state_change(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id = _queue_scan(client, app, tmp_path)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    result = client.post(f"/api/jobs/{job_id}/cancel")
    assert result.status_code == 403, result.text
    assert _job_row(app, job_id) == ("queued", False)
    assert _scan_status(app, job_id) == "queued"
    # Task 4A: the reviewer 403 now also writes an authz.denied row —
    # the shared auditing in auth.require_user covers it (the denial
    # fires in the dependency, before route code runs).
    rows = _denials(app, job_id)
    assert len(rows) == 1
    assert rows[0].details["role"] == "reviewer"


def test_nf2_no_denial_row_for_owner_or_creator_success(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    job_id = _queue_scan(client, app, tmp_path)
    result = client.post(f"/api/jobs/{job_id}/cancel")
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "cancelled"
    assert _denials(app, job_id) == []
    # Creator's own job: cancellable by the collaborator who queued it.
    # (Seeded directly — Task 4C closed the API create path for
    # collaborators, so the job cannot be queued through it any more.)
    add_collaborator(client, COLLAB[0])
    login_as(client, *COLLAB)
    own_id = seed_own_scan_job(app, tmp_path, COLLAB[0])
    result = client.post(f"/api/jobs/{own_id}/cancel")
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "cancelled"
    assert _denials(app, own_id) == []
