"""DRAFT (in /tmp, NOT yet copied into the repo) — Task 4D.2 tests.

Manual reassessment authorization — security track (GPT 4), Task 4D.2.

Root cause (verified live, /tmp/verify_4d2.py): POST
/api/analyses/{record_id}/reassess ran under auth.require_user, so a
collaborator — and a cross-workspace user — could queue an analysis job
(202, real job row) for any analysis. The reviewer was already denied
by require_user's read-only rule.

Fix (main.py only): the route keeps require_user as its dependency and
calls auth.require_owner(request) after the two 404s (analysis,
contract) and before save_job — the Tasks 4B/4C/4D.1 placement,
preserving the NF5 404 -> 403 -> 422 order. Denials go through the
shared Task 4A auditing in auth.py: exactly one sanitized authz.denied
row each (route label "POST /api/analyses/{record_id}/reassess",
target = the analysis id). auth.py, the service-layer automatic
reassessment path (queue_reassessment / worker reassessment handler),
NF1, relationship logic, migrations and every other route are untouched.
"""
from sqlalchemy import select

from backend.app import auth
from backend.app.data_collection.service import queue_reassessment
from backend.app.database import Analysis, Audit, Job, User, Workspace
from backend.tests.gate_helpers import (
    add_collaborator, drain, login_as, make_source, sign_in, sync_and_drain,
    workspace,
)
from backend.tests.test_nf2_nf5_delete_inventory import (
    _as_collab, _as_owner, COLLAB, OWNER,
)
from backend.tests.test_step2a_invalidation_requalify import (
    B7_BOUNDS, _make_analysis, _user_id, create_contract, write_cloud_inventory,
)

REASSESS_ROUTE = "POST /api/analyses/{record_id}/reassess"


def _denials(app, target_id=None):
    with app.state.session_factory() as db:
        q = select(Audit).where(Audit.action == "authz.denied")
        if target_id is not None:
            q = q.where(Audit.target_id == target_id)
        return db.scalars(q).all()


def _analysis_jobs(app, kind="analysis"):
    """(id, params) pairs — materialised inside the session, so the JSON
    params survive after the session closes (detached rows cannot
    lazy-load them)."""
    with app.state.session_factory() as db:
        return [(j.id, dict(j.params or {}))
                for j in db.scalars(select(Job).where(Job.kind == kind)).all()]


def _analysis_summary(app, analysis_id):
    with app.state.session_factory() as db:
        return dict(db.get(Analysis, analysis_id).summary or {})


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


def _setup(workspace, tmp_path):
    """Owner-signed-in client + one real analysis (via the cloud-import
    contract path the reassessment tests already use)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    # Real bounds (B7_BOUNDS): the drained analysis job reads
    # bounds["timeout_seconds"], so a bounds={} fixture analysis makes
    # that job fail with KeyError — a pre-existing fixture artifact
    # documented in test_step2a_invalidation_requalify.py, not B7.
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"],
                                 bounds=B7_BOUNDS)
    with app.state.session_factory() as db:
        analysis = db.get(Analysis, analysis_id)
        analysis.summary = {**analysis.summary, "reassessment_needed": True}
        db.commit()
    return client, app, settings, tmp_path, analysis_id


def test_4d2_owner_reassess_succeeds(workspace, tmp_path):
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    result = client.post(f"/api/analyses/{analysis_id}/reassess")
    assert result.status_code == 202, result.text
    assert result.json()["kind"] == "analysis"
    with app.state.session_factory() as db:
        job = db.get(Job, result.json()["id"])
        assert (job.params or {}).get("reassessment_of") == analysis_id
    assert _denials(app) == []


def test_4d2_collaborator_reassess_is_403_and_creates_no_job(workspace, tmp_path):
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    summary_before = _analysis_summary(app, analysis_id)
    add_collaborator(client)
    _as_collab(client)
    result = client.post(f"/api/analyses/{analysis_id}/reassess")
    assert result.status_code == 403, result.text
    assert _analysis_jobs(app) == []
    assert _analysis_summary(app, analysis_id) == summary_before
    rows = _denials(app, analysis_id)
    assert len(rows) == 1, [(r.action, r.details) for r in rows]
    assert rows[0].details == {"route": REASSESS_ROUTE, "role": "collaborator"}


def test_4d2_collaborator_reassess_unknown_analysis_is_404_not_403(workspace, tmp_path):
    """The gate sits after the existence checks: a denied user asking
    for an analysis that does not exist gets the 404, and no denial
    row — the NF5 404 -> 403 -> 422 order, same as Tasks 4B/4C/4D.1."""
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/analyses/no-such-analysis/reassess")
    assert result.status_code == 404, result.text
    assert _analysis_jobs(app) == []
    assert _denials(app) == []


def test_4d2_reviewer_reassess_is_403_and_creates_no_job(workspace, tmp_path):
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    _as_owner(client)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    result = client.post(f"/api/analyses/{analysis_id}/reassess")
    assert result.status_code == 403, result.text
    assert _analysis_jobs(app) == []
    rows = _denials(app, analysis_id)
    assert len(rows) == 1
    assert rows[0].details == {"route": REASSESS_ROUTE, "role": "reviewer"}


def test_4d2_cross_workspace_reassess_denied(workspace, tmp_path):
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    summary_before = _analysis_summary(app, analysis_id)
    _foreign_user(app)
    login_as(client, "foreign@example.test", "Foreign passphrase 42")
    result = client.post(f"/api/analyses/{analysis_id}/reassess")
    assert result.status_code == 403, result.text
    assert _analysis_jobs(app) == []
    assert _analysis_summary(app, analysis_id) == summary_before
    rows = _denials(app, analysis_id)
    assert len(rows) == 1
    assert rows[0].details == {"route": REASSESS_ROUTE, "role": "collaborator"}


def test_4d2_automatic_reassessment_still_works(workspace, tmp_path):
    """The automatic path never touches the HTTP route: service-layer
    queue_reassessment (deduped per analysis) + the worker's
    reassessment handler. A denied manual request must not disturb it,
    and the owner gate must not gate it."""
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/analyses/{analysis_id}/reassess").status_code == 403
    _as_owner(client)
    with app.state.session_factory() as db:
        owner = db.scalars(select(User).where(
            User.email == OWNER[0])).first()
        owner_id = owner.id
    job1 = queue_reassessment(app.state.session_factory, analysis_id,
                              "GHSA-9hjg-9r4m-mvj7", "2026-02-01T00:00:00Z",
                              trigger_chain=["advisory_refresh:scan1"],
                              user_id=owner_id)
    assert job1 is not None
    job2 = queue_reassessment(app.state.session_factory, analysis_id,
                              "GHSA-9hjg-9r4m-mvj7", "2026-02-01T00:00:00Z",
                              trigger_chain=["advisory_refresh:scan1"],
                              user_id=owner_id)
    assert job2 == job1, "identical trigger returns the existing job"
    assert len(_analysis_jobs(app, "reassessment")) == 1
    drain(app)
    assert len(_analysis_jobs(app, "reassessment")) == 1, \
        "draining must not re-queue reassessments"
    analyses = _analysis_jobs(app, "analysis")
    assert any(p.get("reassessment_of") == analysis_id
               for _job_id, p in analyses), "the reassessment queued a fresh analysis job"


def test_4d2_authorized_reads_remain_functional(workspace, tmp_path):
    client, app, settings, tmp_path, analysis_id = _setup(workspace, tmp_path)
    assert client.get("/api/analyses").status_code == 200
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 200
    add_collaborator(client)
    _as_collab(client)
    assert client.get("/api/analyses").status_code == 200
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 200
    _as_owner(client)
    created = client.post("/api/team", json={
        "name": "Reader", "email": "reader@example.test",
        "password": "Reader secret passphrase 42", "role": "reviewer"})
    assert created.status_code == 201, created.text
    login_as(client, "reader@example.test", "Reader secret passphrase 42")
    assert client.get("/api/analyses").status_code == 200
    assert client.get(f"/api/analyses/{analysis_id}").status_code == 200
    assert _denials(app) == []
