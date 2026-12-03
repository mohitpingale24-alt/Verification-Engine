"""Job retry (final-gaps, worker B): POST /api/jobs/{id}/retry.

Test code only. The fixture mirrors the standard ``workspace``
fixture in gate_helpers (lifespan migration, ``alembic upgrade
head``) — that only became possible once the merged chain resolved
(``alembic heads`` reports 0022 as the single head). The 0021 DDL
itself is covered by ``test_migration_0021_upgrade_downgrade``
against a fresh database.
"""
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import (
    Audit,
    DataSource,
    Inventory,
    Job,
    RecoveryContract,
    SbomScan,
    User,
)
from backend.app.main import create_app
from backend.tests.gate_helpers import (
    add_collaborator,
    drain,
    login_as,
    sign_in,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def retry_workspace(tmp_path):
    """App + throwaway SQLite DB, migrated to head (0022).

    Identical to gate_helpers.workspace except for the local fixture
    name; the lifespan runs ``alembic upgrade head``, so the retry
    columns come from migration 0021 itself, not create_all.
    """
    with auth._lock:
        auth._attempts.clear()
    settings = Settings(tmp_path, f"sqlite:///{tmp_path / 'workspace.db'}",
                        "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=tmp_path / "frontend",
                        cloud_access_enabled=True)
    app = create_app(settings, worker_enabled=False)
    with TestClient(app) as client:
        yield client, app, settings, tmp_path


def _seed_job(app, kind, status="failed", created_by=None, params=None,
              **extra):
    with app.state.session_factory() as db:
        job = Job(kind=kind, status=status, params=params or {},
                  created_by=created_by, **extra)
        db.add(job)
        db.commit()
        return job.id


def _owner_id(client, app):
    with app.state.session_factory() as db:
        return db.scalar(select(User.id).where(
            User.email == "admin@example.test"))


def _seed_contract_inventory(app, owner_id):
    """Minimal inventory + contract a retry can revalidate against."""
    with app.state.session_factory() as db:
        inventory = Inventory(
            name="test inventory", account_id="123456789012",
            regions=["us-east-1"], source="import",
            payload={"resources": [], "principals": []},
            resource_count=0, gap_count=0, created_by=owner_id)
        db.add(inventory)
        db.flush()
        contract = RecoveryContract(
            name="test contract", snapshot_id=inventory.id,
            body={"workload_id": "i-1", "backup_ids": [],
                  "required_key_ids": []},
            created_by=owner_id)
        db.add(contract)
        db.commit()
        return inventory.id, contract.id


def _analysis_params(inventory_id, contract_id):
    return {"contract_id": contract_id, "contract_version": 1,
            "snapshot_id": inventory_id,
            "contract": {"workload_id": "i-1"},
            "bounds": {"timeout_seconds": 5}}


def test_retry_failed_analysis_creates_new_linked_job(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    inventory_id, contract_id = _seed_contract_inventory(app, owner["id"])
    original_id = _seed_job(
        app, "analysis", created_by=owner["id"],
        params=_analysis_params(inventory_id, contract_id))
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 202, result.text
    body = result.json()
    assert body["id"] != original_id
    assert body["status"] == "queued"
    assert body["kind"] == "analysis"
    assert body["retried_from_job_id"] == original_id
    assert body["retry_depth"] == 1
    assert body["duplicate"] is False
    with app.state.session_factory() as db:
        original = db.get(Job, original_id)
        assert original.retry_count == 1
        assert original.status == "failed"  # original row untouched
        new = db.get(Job, body["id"])
        assert new.retried_from_job_id == original_id
        assert new.retry_depth == 1
        assert new.retry_count == 0
        assert db.scalar(select(Audit.id).where(
            Audit.action == "job.retried",
            Audit.target_id == body["id"])) is not None


def test_retry_runs_to_success_via_worker(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    original_id = _seed_job(app, "requalification", created_by=owner["id"])
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 202, result.text
    assert drain(app) >= 1
    with app.state.session_factory() as db:
        retried = db.get(Job, result.json()["id"])
        assert retried.status == "succeeded"
        assert db.scalar(select(Audit.id).where(
            Audit.action == "job.requalification.completed",
            Audit.target_id == retried.id)) is not None


def test_retry_destructive_kind_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    # release_rebuild rebuilds a lab release: a rebuild, never retried.
    original_id = _seed_job(
        app, "release_rebuild", created_by=owner["id"],
        params={"release_version": "v1"})
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 409, result.text
    assert "cannot be retried" in result.json()["detail"]


def test_retry_unknown_kind_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    original_id = _seed_job(app, "teleport", created_by=owner["id"])
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 409, result.text
    assert "Unknown job kind" in result.json()["detail"]


def test_retry_budget_exhausted_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    original_id = _seed_job(app, "analysis", created_by=owner["id"],
                            params={"contract_id": "x"})
    for _ in range(3):
        _seed_job(app, "analysis", status="succeeded",
                  created_by=owner["id"], params={"contract_id": "x"},
                  retried_from_job_id=original_id, retry_depth=1)
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 409, result.text
    assert "3 times" in result.json()["detail"]


def test_retry_chain_depth_cap_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    previous = _seed_job(app, "analysis", created_by=owner["id"],
                         params={"contract_id": "x"})
    for depth in (1, 2, 3):
        previous = _seed_job(
            app, "analysis", created_by=owner["id"],
            params={"contract_id": "x"}, retried_from_job_id=previous,
            retry_depth=depth)
    result = client.post(f"/api/jobs/{previous}/retry")
    assert result.status_code == 409, result.text


def test_retry_cancelled_parent_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    original_id = _seed_job(app, "analysis", status="cancelled",
                            created_by=owner["id"],
                            params={"contract_id": "x"})
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 409, result.text
    assert "cancelled" in result.json()["detail"]


def test_retry_non_failed_status_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    for status in ("succeeded", "running", "queued"):
        original_id = _seed_job(app, "analysis", status=status,
                                created_by=owner["id"],
                                params={"contract_id": "x"})
        result = client.post(f"/api/jobs/{original_id}/retry")
        assert result.status_code == 409, result.text
        assert "Only failed jobs" in result.json()["detail"]


def test_retry_missing_job_is_404(retry_workspace):
    client, _, _, _ = retry_workspace
    sign_in(client)
    result = client.post(f"/api/jobs/{uuid.uuid4()}/retry")
    assert result.status_code == 404, result.text


def test_duplicate_retry_returns_existing(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    inventory_id, contract_id = _seed_contract_inventory(app, owner["id"])
    original_id = _seed_job(
        app, "analysis", created_by=owner["id"],
        params=_analysis_params(inventory_id, contract_id))
    live_id = _seed_job(app, "analysis", status="queued",
                        created_by=owner["id"],
                        params=_analysis_params(inventory_id, contract_id),
                        retried_from_job_id=original_id, retry_depth=1)
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 200, result.text
    assert result.json()["id"] == live_id
    assert result.json()["duplicate"] is True
    with app.state.session_factory() as db:
        children = db.scalars(select(Job).where(
            Job.retried_from_job_id == original_id)).all()
        assert len(children) == 1
        assert db.get(Job, original_id).retry_count == 0


def test_retry_queue_full_is_429(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    inventory_id, contract_id = _seed_contract_inventory(app, owner["id"])
    original_id = _seed_job(
        app, "analysis", created_by=owner["id"],
        params=_analysis_params(inventory_id, contract_id))
    for _ in range(50):
        _seed_job(app, "analysis", status="queued", created_by=owner["id"],
                  params=_analysis_params(inventory_id, contract_id))
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 429, result.text


def test_retry_collection_source_gone_or_disabled_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    gone_id = _seed_job(app, "collection", created_by=owner["id"],
                        params={"source_id": str(uuid.uuid4())})
    assert client.post(f"/api/jobs/{gone_id}/retry").status_code == 409
    with app.state.session_factory() as db:
        source = DataSource(name="s", kind="local_directory",
                            config={"path": "/tmp"}, created_by=owner["id"])
        db.add(source)
        db.commit()
        source_id = source.id
    disabled_id = _seed_job(app, "collection", created_by=owner["id"],
                            params={"source_id": source_id})
    with app.state.session_factory() as db:
        db.get(DataSource, source_id).enabled = False
        db.commit()
    result = client.post(f"/api/jobs/{disabled_id}/retry")
    assert result.status_code == 409, result.text
    assert "disabled" in result.json()["detail"]


def test_retry_analysis_missing_contract_is_409(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    original_id = _seed_job(
        app, "analysis", created_by=owner["id"],
        params={"contract_id": str(uuid.uuid4()), "contract_version": 1,
                "snapshot_id": str(uuid.uuid4()), "contract": {},
                "bounds": {}})
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 409, result.text
    assert "contract" in result.json()["detail"]


def test_retry_refreshes_moved_contract(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    inventory_id, contract_id = _seed_contract_inventory(app, owner["id"])
    original_id = _seed_job(
        app, "analysis", created_by=owner["id"],
        params=_analysis_params(inventory_id, contract_id))
    with app.state.session_factory() as db:
        # The contract moved on (version bump + new body) after the
        # failed run; the retry must re-run the current contract.
        from sqlalchemy import update
        db.execute(update(RecoveryContract).where(
            RecoveryContract.id == contract_id).values(
                version=2, body={"workload_id": "i-2"}))
        db.commit()
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 202, result.text
    with app.state.session_factory() as db:
        new = db.get(Job, result.json()["id"])
        assert new.params["contract_version"] == 2
        assert new.params["contract"] == {"workload_id": "i-2"}


def test_collaborator_cannot_retry_owner_only_kind(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    add_collaborator(client)
    original_id = _seed_job(app, "requalification", created_by=owner["id"])
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 403, result.text


def test_collaborator_cannot_retry_owners_job_but_can_retry_own(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    inventory_id, contract_id = _seed_contract_inventory(app, owner["id"])
    owners_job = _seed_job(
        app, "analysis", created_by=owner["id"],
        params=_analysis_params(inventory_id, contract_id))
    collab = add_collaborator(client)
    with app.state.session_factory() as db:
        source = DataSource(name="s", kind="local_directory",
                            config={"path": "/tmp"},
                            created_by=collab["id"])
        db.add(source)
        db.commit()
        source_id = source.id
    own_job = _seed_job(app, "collection", created_by=collab["id"],
                        params={"source_id": source_id})
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.post(f"/api/jobs/{owners_job}/retry").status_code == 403
    result = client.post(f"/api/jobs/{own_job}/retry")
    assert result.status_code == 202, result.text


def test_reviewer_cannot_retry(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    member = client.post("/api/team", json={
        "name": "Reviewer", "email": "reviewer@example.test",
        "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text
    original_id = _seed_job(app, "requalification", created_by=owner["id"])
    login_as(client, "reviewer@example.test", "Reviewer passphrase 42")
    result = client.post(f"/api/jobs/{original_id}/retry")
    assert result.status_code == 403, result.text


def test_late_publication_cancelled_parent_writes_no_results(retry_workspace):
    client, app, _, _ = retry_workspace
    owner = sign_in(client)["user"]
    parent_id = _seed_job(app, "requalification", status="cancelled",
                          created_by=owner["id"])
    retry_id = _seed_job(app, "requalification", status="queued",
                         created_by=owner["id"], params={},
                         retried_from_job_id=parent_id, retry_depth=1)
    assert drain(app) >= 1
    with app.state.session_factory() as db:
        retried = db.get(Job, retry_id)
        assert retried.status == "cancelled"
        assert retried.result_id is None
        # No completion audit: nothing was published for this retry.
        assert db.scalar(select(Audit.id).where(
            Audit.action == "job.requalification.completed",
            Audit.target_id == retry_id)) is None
        assert db.scalar(select(Audit.id).where(
            Audit.action == "job.cancelled",
            Audit.target_id == retry_id)) is not None
        assert db.get(Job, parent_id).status == "cancelled"


def test_migration_0021_upgrade_downgrade(tmp_path):
    """0021 against a fresh database, through the real chain.

    Upgrades to head (0022) via the real migrations directory, checks
    the three columns + index, downgrades to 0020 (columns gone),
    re-upgrades to head. The literal revision/down_revision pointers
    are asserted from the module as well.
    """
    import importlib.util

    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine, inspect

    db_path = tmp_path / "mig.db"
    url = f"sqlite:///{db_path}"
    cfg = Config()
    cfg.set_main_option(
        "script_location", str(REPO_ROOT / "backend" / "migrations"))
    cfg.attributes["database_url"] = url
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    assert "retried_from_job_id" in {
        c["name"] for c in inspect(engine).get_columns("jobs")}
    cols = {c["name"]: c for c in inspect(engine).get_columns("jobs")}
    assert cols["retried_from_job_id"]["nullable"] is True
    assert cols["retry_count"]["nullable"] is False
    assert cols["retry_depth"]["nullable"] is False
    assert "ix_jobs_retried_from_job_id" in {
        i["name"] for i in inspect(engine).get_indexes("jobs")}
    spec = importlib.util.spec_from_file_location(
        "mig0021",
        REPO_ROOT / "backend" / "migrations" / "versions"
        / "0021_gaps_job_retry.py")
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.revision == "0021" and mig.down_revision == "0020"
    command.downgrade(cfg, "0020")
    assert "retried_from_job_id" not in {
        c["name"] for c in inspect(engine).get_columns("jobs")}
    assert "retry_count" not in {
        c["name"] for c in inspect(engine).get_columns("jobs")}
    command.upgrade(cfg, "head")
    assert "retry_depth" in {
        c["name"] for c in inspect(engine).get_columns("jobs")}
