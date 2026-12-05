"""I04 — live end-to-end probe for the merged data-collection engine.

Runs against the merged tree (integrated/) on a disposable database per
engine:
- SQLite via the workspace pattern (gate_helpers), by default; or
- PostgreSQL via the per-test-schema pattern (test_task6_pg_inventory_delete)
  when CSX_I04_PG_URL points at an explicit disposable database.

Three brief-named behaviours, each through the real HTTP API + worker:
1. Reassessment dedup: two concurrent refreshes of the same finding queue
   exactly ONE reassessment job (NF1 / 5B DB-level dedup at 0016 / R05
   backfill at 0018), and a third refresh while that job is live queues
   nothing more (B7 single-reassessment behaviour).
2. Restoration survives rescan + no orphan edges: an 8B-restored link
   stays active across rescans; after deleting a sync-produced inventory
   no active edge names the deleted inventory and no collection run
   still points at it.
3. Preservation pins: G2 requalification invalidates the defective OSV
   scan's edge, and the 0014 allowlist rejects an unapproved PostgreSQL
   destination at creation (422, no source row stored).
"""

import os
import threading
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.app import auth
from backend.app.config import Settings
from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import requalify_osv_scans
from backend.app.database import (
    Audit,
    DataSource,
    DomainRelationship,
    make_database,
    migrate_database,
)
from backend.app.main import create_app
from backend.tests.gate_helpers import sign_in
from backend.tests.test_8b_restoration_corrections import (
    _rescan_with,
    _restore_setup,
    _rows,
)
from backend.tests.test_task6_inventory_delete_verification import (
    _state,
    _sync_produced_inventory_again,
)
from backend.tests.test_worker_b_nf1_nf3_nf4_restoration import (
    ADVISORY,
    _propagate_refreshed_findings,
    _reassessment_jobs,
    _release_setup,
    _scan_with_finding,
    _user_id,
)


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


_PG_DATA_BASE = Path("/var/tmp/i04pgdata")
_PG_DATA_BASE.mkdir(parents=True, exist_ok=True)


@pytest.fixture
def i04_workspace(tmp_path):
    """Disposable workspace: SQLite by default, PostgreSQL when
    CSX_I04_PG_URL is set (per-test random schema, dropped at teardown)."""
    pg_url = os.environ.get("CSX_I04_PG_URL")
    if not pg_url:
        with auth._lock:
            auth._attempts.clear()
        settings = Settings(tmp_path, f"sqlite:///{tmp_path / 'workspace.db'}",
                            "test-secret-" * 4, ("http://testserver",),
                            frontend_dist=tmp_path / "frontend",
                            cloud_access_enabled=True)
        app = create_app(settings, worker_enabled=False)
        with TestClient(app) as client:
            yield client, app, settings, tmp_path
        return
    supplied = make_url(pg_url)
    assert supplied.get_backend_name() == "postgresql"
    assert supplied.database not in {"postgres", "template0", "template1"}
    schema = "csx_i04_" + uuid4().hex
    pg_data = _PG_DATA_BASE / schema[-8:]
    pg_data.mkdir(parents=True, exist_ok=True)
    options = f"-c search_path={schema} -c lock_timeout=8000 -c statement_timeout=30000"
    scoped = supplied.update_query_dict({"options": options})
    url = scoped.render_as_string(hide_password=False)
    owner = create_engine(supplied, pool_pre_ping=True)
    engine = None
    created = False
    try:
        with owner.begin() as connection:
            connection.execute(CreateSchema(schema))
        created = True
        migrate_database(url)
        engine, factory = make_database(url)
        settings = Settings(
            data_dir=pg_data, database_url=url, secret="test-secret-" * 4,
            allowed_origins=("http://testserver",), frontend_dist=tmp_path / "frontend",
            auto_create_schema=False, embedded_worker=False, cloud_access_enabled=True,
        )
        app = create_app(settings, worker_enabled=False)
        with auth._lock:
            auth._attempts.clear()
        with TestClient(app) as client:
            yield client, app, settings, pg_data
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            with owner.begin() as connection:
                connection.execute(DropSchema(schema, cascade=True))
        owner.dispose()


def _finding():
    return {"advisory_id": ADVISORY, "component_name": "requests",
            "component_version": "2.28.0", "severity": "high",
            "fixed_version": "2.32.4", "summary": "stub", "ecosystem": "PyPI",
            "payload": {"modified": "2026-01-01T00:00:00Z"}}


def test_i04_concurrent_refresh_queues_exactly_one_reassessment(i04_workspace, tmp_path):
    """NF1 / 5B / R05: two simultaneous refreshes of one finding queue
    exactly one reassessment job for the affected analysis; a third
    refresh while that job is live (B7) queues nothing more."""
    client, app, settings, tmp_path = i04_workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    _scan_with_finding(client, app, user_id, release_dir)
    finding = _finding()
    barrier = threading.Barrier(2)
    errors = []

    def _refresh():
        try:
            barrier.wait(timeout=10)
            _propagate_refreshed_findings(factory, [finding], user_id=user_id)
        except Exception as exc:  # noqa: BLE001 - recorded, asserted below
            errors.append(repr(exc))

    threads = [threading.Thread(target=_refresh) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == [], errors
    assert len(_reassessment_jobs(factory, analysis_id)) == 1, (
        "concurrent refreshes must queue exactly one reassessment per analysis")
    with factory() as db:
        rows = db.scalars(select(Audit).where(
            Audit.action == "advisory.refresh.reassessments")).all()
    queued_total = [a for row in rows
                    for a in (row.details or {}).get("queued", [])]
    assert queued_total == [analysis_id], (
        "the two audit rows must record the analysis as queued exactly "
        f"once between them: {queued_total}")
    # B7: a third refresh while the live job stands queues nothing more.
    _propagate_refreshed_findings(factory, [finding], user_id=user_id)
    assert len(_reassessment_jobs(factory, analysis_id)) == 1


def test_i04_restoration_survives_rescan_and_delete_leaves_no_orphans(i04_workspace, tmp_path):
    """8B: a restored link stays active across rescans (provenance
    refreshed, no extra restoration audit row). Task 6: deleting a
    sync-produced inventory detaches its runs and supersedes its edges
    — no active edge names the deleted inventory afterwards."""
    client, app, settings, tmp_path = i04_workspace
    factory = app.state.session_factory
    user_id, scan1, scan2 = _restore_setup(client, app, tmp_path)
    latest = scan2
    for i in range(1, 4):
        latest = _rescan_with(client, app, user_id, scan1, [ADVISORY])
        assert _rows(factory) == [
            (0, "invalidated", scan1, "g2_requalification"),
            (1, "active", latest, None)], f"rescan {i}/3: {_rows(factory)}"
    with factory() as db:
        assert len(db.scalars(select(Audit).where(
            Audit.action == "relationship.restored")).all()) == 1

    inventory_id, run_id = _sync_produced_inventory_again(client, app, tmp_path)
    before = _state(app, inventory_id)
    assert before["active_naming"] == 4, before  # 3 CONTAINS + 1 DERIVED_FROM
    deleted = client.delete(f"/api/inventories/{inventory_id}")
    assert deleted.status_code == 204, deleted.text
    after = _state(app, inventory_id)
    assert after["exists"] is False
    assert after["runs_pointing"] == 0
    assert after["runs_detached"] >= 1
    assert after["active_naming"] == 0
    assert after["superseded_evidenced"] == 4
    assert after["superseded_reasons"] == ["inventory_deleted"]
    assert after["deleted_audits"] == 1
    # Orphan sweep: no ACTIVE edge anywhere names the deleted inventory
    # as evidence or endpoint.
    with factory() as db:
        active = db.scalars(select(DomainRelationship).where(
            DomainRelationship.status == "active")).all()
    orphans = [e for e in active
               if e.evidence_id == inventory_id
               or (e.source_type == "INVENTORY" and e.source_id == inventory_id)
               or (e.target_type == "INVENTORY" and e.target_id == inventory_id)]
    assert orphans == [], [ (e.id, e.rel_type) for e in orphans ]


def test_i04_g2_requalification_and_allowlist_preserved(i04_workspace, tmp_path):
    """G2 (0010): requalification invalidates the defective OSV scan's
    edge. Allowlist (0014): an owner creating a postgres source at an
    unapproved destination is rejected at creation (422) with no source
    row stored; approving a destination works and it lists."""
    client, app, settings, tmp_path = i04_workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, _ = _release_setup(client, app, tmp_path, with_analysis=False)
    scan1 = _scan_with_finding(client, app, user_id, release_dir)
    requalified = requalify_osv_scans(factory, user_id)
    assert scan1 in requalified
    scan = client.get(f"/api/sbom-scans/{scan1}").json()
    assert scan["status"] == "unknown", scan
    invalidated = client.get("/api/relationships",
                             params={"rel_type": "AFFECTS",
                                     "status": "invalidated"}).json()["items"]
    assert len(invalidated) == 1, invalidated
    assert invalidated[0]["invalidation_reason"] == "g2_requalification"

    unapproved = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "bad",
        "dsn": "postgresql://user:pass@1.2.3.4:5432/db?sslmode=require"})
    assert unapproved.status_code == 422, unapproved.text
    with factory() as db:
        # No postgres source row stored (a cloud_import source already
        # exists from the scan setup above, so the count must be 1, not 0).
        assert db.scalar(select(func.count()).select_from(DataSource).where(
            DataSource.kind == "postgres_db")) == 0
    approved = client.post("/api/pg-destinations",
                           json={"host": "127.0.0.1", "port": 5432})
    assert approved.status_code == 201, approved.text
    listed = client.get("/api/pg-destinations").json()
    hosts = [d["host"] for d in listed["items"]]
    assert "127.0.0.1" in hosts, listed
