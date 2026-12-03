"""Task 6 — PostgreSQL leg of the inventory-deletion verification.

Lives ONLY in the isolated Task 6 copy. Runs the key delete scenarios
against a real PostgreSQL 16 database (disposable database
csx_task6_verify, one random private schema per test, dropped at
teardown — the test_postgres_job_admission.py pattern). Set
CSX_TASK6_PG_URL to the disposable database URL to run; skipped
otherwise. The app under test is the SAME isolated copy (including the
Task 6 rowcount-checked delete fix, once applied there).
"""
import os
import threading
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import make_database, migrate_database
from backend.app.main import create_app
from backend.tests.gate_helpers import add_collaborator, login_as
from backend.tests.test_nf2_nf5_delete_inventory import _sync_produced_inventory
from backend.tests.test_task6_inventory_delete_verification import (
    COLLAB,
    OWNER,
    _as_collab,
    _as_owner,
    _import,
    _state,
    _sync_produced_inventory_again,
)
from backend.tests.test_data_collection_g3_reassessment import create_contract

pytestmark = pytest.mark.skipif(
    not os.environ.get("CSX_TASK6_PG_URL"),
    reason="Set CSX_TASK6_PG_URL to an explicit disposable PostgreSQL test database",
)

# Out-of-scope finding (NOT fixed here): the cloud_import adapter stores
# the full inventory file path as telemetry_events.resource_id
# (adapters.py _cloud_import), and that column is VARCHAR(64). With
# pytest's long tmp_path (~95 chars) the collection run fails on
# Postgres with StringDataRightTruncation (SQLite does not enforce the
# length, so it passes there). The PG fixture below therefore uses a
# SHORT data_dir (also an approved collection root, so the inventory
# file inside it is accepted) — the delete behaviour under test is
# unaffected.
from pathlib import Path as _Path
_PG_DATA_BASE = _Path("/var/tmp/qual-suite/t6pgdata")
_PG_DATA_BASE.mkdir(parents=True, exist_ok=True)


@pytest.fixture
def pg_workspace(tmp_path):
    supplied = make_url(os.environ["CSX_TASK6_PG_URL"])
    assert supplied.get_backend_name() == "postgresql"
    assert supplied.database not in {"postgres", "template0", "template1"}
    schema = "csx_t6_" + uuid4().hex
    # Short per-test data dir: keeps the inventory.json path under the
    # VARCHAR(64) telemetry limit AND inside an approved root.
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


def test_t6pg_sync_produced_delete_204_counts_and_audit(pg_workspace):
    client, app, settings, tmp_path = pg_workspace
    inventory_id, run_id = _sync_produced_inventory(client, app, settings, tmp_path)
    before = _state(app, inventory_id)
    assert before["active_naming"] == 4, before
    assert before["active_types"] == ["CONTAINS", "CONTAINS", "CONTAINS", "DERIVED_FROM"]
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404
    after = _state(app, inventory_id)
    assert after["exists"] is False
    assert after["active_naming"] == 0, after
    assert after["superseded_evidenced"] == 4, after
    assert after["runs_detached"] == 1 and after["runs_pointing"] == 0
    assert after["deleted_audits"] == 1, after
    assert after["deleted_details"] == [{"runs_detached": 1, "edges_superseded": 4}], after


def test_t6pg_imported_delete_204(pg_workspace):
    client, app, settings, tmp_path = pg_workspace
    from backend.tests.gate_helpers import sign_in
    sign_in(client)
    inventory_id = _import(client)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404


def test_t6pg_contract_reference_409_unchanged(pg_workspace):
    client, app, settings, tmp_path = pg_workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    create_contract(client, inventory_id)
    before = _state(app, inventory_id)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 409
    assert _state(app, inventory_id) == before
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200


def test_t6pg_collaborator_delete_403_unchanged(pg_workspace):
    client, app, settings, tmp_path = pg_workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    before = _state(app, inventory_id)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 403
    assert _state(app, inventory_id) == before
    _as_owner(client)
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200


def test_t6pg_repeated_delete_404_single_audit(pg_workspace):
    client, app, settings, tmp_path = pg_workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 404
    assert _state(app, inventory_id)["deleted_audits"] == 1


def test_t6pg_concurrent_double_delete_one_204_one_404(pg_workspace):
    client, app, settings, tmp_path = pg_workspace
    for trial in range(3):
        if trial == 0:
            inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
        else:
            inventory_id, _ = _sync_produced_inventory_again(client, app, tmp_path)
        second = TestClient(app)
        try:
            login_as(second, *OWNER)
            barrier = threading.Barrier(2)
            results = []

            def _delete(cli):
                barrier.wait(timeout=10)
                results.append(cli.delete(f"/api/inventories/{inventory_id}").status_code)

            t1 = threading.Thread(target=_delete, args=(client,))
            t2 = threading.Thread(target=_delete, args=(second,))
            t1.start()
            t2.start()
            t1.join(timeout=30)
            t2.join(timeout=30)
            assert not t1.is_alive() and not t2.is_alive()
            assert sorted(results) == [204, 404], f"trial {trial}: {results}"
        finally:
            second.close()
        assert _state(app, inventory_id)["deleted_audits"] == 1, \
            f"trial {trial}: duplicate inventory.deleted audit rows"
