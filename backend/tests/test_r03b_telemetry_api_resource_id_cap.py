"""Task R03B — GET /api/telemetry resource_id query cap (64 -> 2048).

Follow-on finding from Task R03: migration 0017 widened
telemetry_events.resource_id to VARCHAR(2048) and real collection
with a >64-char path now succeeds on both engines, but the API
endpoint still capped its resource_id query parameter at
max_length=64 (main.py:909), so filtering telemetry through the API
by a >64-char resource_id returned 422 even though the value was
stored exactly. The fix is one line (max_length 64 -> 2048);
the :916 exact-match filter is unchanged, as are authorization,
secret redaction and resource limits. Values over 2048 chars are
still rejected by the query cap (422, no truncation, no 500).

All filtering here goes through the REAL telemetry API (real HTTP
via TestClient). SQLite tests always run. PostgreSQL tests run only
when CSX_R03_PG_URL points at an explicit disposable database (the
Task 6 / R03 pattern: one random private schema per test, dropped
at teardown).
"""
import json
import os
import time
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import TelemetryEvent, make_database, migrate_database
from backend.app.main import create_app
from backend.app.worker import Worker

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> copy root

_PG_DATA_BASE = Path("/var/tmp/r03b-pgdata")
_PG_DATA_BASE.mkdir(parents=True, exist_ok=True)


def _inventory_doc():
    return {"account_id": "123456789012", "regions": ["us-east-1"],
            "collected_at": "2026-11-29T00:00:00Z", "source": "import",
            "resources": [{"id": "arn:aws:ec2:us-east-1:123456789012:instance/i-1",
                           "type": "ec2_instance", "account_id": "123456789012",
                           "region": "us-east-1", "name": "i-1",
                           "properties": {}, "tags": {}, "evidence": {}}],
            "principals": [], "relationships": [], "gaps": []}


def _short_base():
    """A fresh, SHORT data dir under /var/tmp (an approved root is the
    data dir itself, so collection paths under it are accepted).

    tmp_path is too long (~55 chars) to build a <64-char path under,
    so short paths use this base instead."""
    base = Path("/var/tmp/r03bt") / uuid4().hex[:8]
    base.mkdir(parents=True, exist_ok=True)
    return base


def _exact_path(base, target_len, *extra_segs):
    """A path under `base` of EXACTLY target_len characters."""
    nested = Path(base)
    for seg in extra_segs:
        nested = nested / seg
    tail = "inventory.json"
    pad_len = target_len - len(str(nested)) - 1 - 1 - len(tail)
    assert pad_len >= 1, (target_len, str(nested))
    nested = nested / ("a" * pad_len)
    nested.mkdir(parents=True, exist_ok=True)
    path = nested / tail
    assert len(str(path)) == target_len, (target_len, str(path))
    return path


def _write_inventory(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_inventory_doc()))
    return path


def _sign_in(client):
    result = client.post("/api/auth/setup", json={
        "name": "Test administrator", "email": "admin@example.test",
        "password": "Strong test passphrase 42"})
    assert result.status_code == 201, result.text
    client.headers["X-CSRF-Token"] = result.json()["csrf_token"]


def _drain(app):
    worker = Worker(app.state.session_factory, app.state.settings)
    n = 0
    while worker.run_once():
        n += 1
        if n > 20:
            break
    return n


def _collect(client, app, path):
    """Real cloud_import collection through the app; returns the run row."""
    result = client.post("/api/data-sources", json={
        "kind": "cloud_import", "name": "Exported inventory", "path": str(path)})
    assert result.status_code == 201, result.text
    source_id = result.json()["id"]
    result = client.post(f"/api/data-sources/{source_id}/sync")
    assert result.status_code == 202, result.text
    _drain(app)
    runs = client.get(f"/api/data-sources/{source_id}/runs").json()["items"]
    assert runs, "no collection run recorded"
    return source_id, runs[0]


def _insert_telemetry(app, resource_id, message="r03b probe"):
    """Insert one telemetry row directly (no filesystem path involved,
    so resource_ids of any length up to the column width can be used)."""
    with app.state.session_factory() as db:
        row = TelemetryEvent(kind="log", resource_id=resource_id,
                             message=message, details={},
                             created_at=time.time())
        db.add(row)
        db.commit()
        return row.id


def _api_filter(client, resource_id):
    """The real telemetry API filtered by resource_id."""
    return client.get("/api/telemetry", params={"resource_id": resource_id})


def _app(client_settings):
    settings = client_settings
    app = create_app(settings, worker_enabled=False)
    with auth._lock:
        auth._attempts.clear()
    return app


def _sqlite_app(base):
    url = f"sqlite:///{base / 'workspace.db'}"
    settings = Settings(base, url, "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=base / "frontend", cloud_access_enabled=True)
    return _app(settings)


# ---------------------------------------------------------------- SQLite

@pytest.mark.parametrize("label,target_len", [
    ("short", 40),
    ("exactly-64", 64),
    ("long", 120),
])
def test_r03b_sqlite_api_filter_path_lengths(tmp_path, label, target_len):
    # GPT 2's required pin: filtering by a >64-char resource_id
    # returns 200, not 422 — for every length, via the real API.
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        _sign_in(client)
        path = _exact_path(base, target_len)
        _write_inventory(path)
        source_id, run = _collect(client, app, path)
        assert run["status"] == "succeeded", run
        result = _api_filter(client, str(path))
        assert result.status_code == 200, result.text
        items = result.json()["items"]
        assert len(items) == 1, items
        assert items[0]["resource_id"] == str(path), items[0]
        assert items[0]["source_id"] == source_id


def test_r03b_sqlite_api_filter_exactly_2048(tmp_path):
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        _sign_in(client)
        rid = "r" * 2048
        _insert_telemetry(app, rid)
        result = _api_filter(client, rid)
        assert result.status_code == 200, result.text
        items = result.json()["items"]
        assert len(items) == 1, items
        assert items[0]["resource_id"] == rid
        assert len(items[0]["resource_id"]) == 2048


@pytest.mark.parametrize("oversized_len", [2049, 3000])
def test_r03b_sqlite_api_filter_oversized_rejected(tmp_path, oversized_len):
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        _sign_in(client)
        rid = "r" * 2048
        _insert_telemetry(app, rid)
        result = _api_filter(client, "r" * oversized_len)
        assert result.status_code == 422, result.text
        # The rejection is the query cap, not a server error, and
        # nothing was truncated into a match: the stored 2048-char
        # row is still exactly one row, reachable by its full id.
        ok = _api_filter(client, rid)
        assert ok.status_code == 200, ok.text
        assert len(ok.json()["items"]) == 1


def test_r03b_sqlite_api_filter_shared_prefix_long_paths_stay_distinct(tmp_path):
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        _sign_in(client)
        # Two long paths sharing the first 100 characters, differing only
        # at the tail: exact matching must keep them apart through the API.
        prefix = base / ("a" * (100 - len(str(base)) - 1))
        assert len(str(prefix)) == 100, str(prefix)
        prefix.mkdir(parents=True, exist_ok=True)
        path_a = _write_inventory(prefix / "inventory-a.json")
        path_b = _write_inventory(prefix / "inventory-b.json")
        assert str(path_a)[:100] == str(path_b)[:100]
        assert str(path_a) != str(path_b)
        assert len(str(path_a)) > 64 and len(str(path_b)) > 64
        sid_a, run_a = _collect(client, app, path_a)
        sid_b, run_b = _collect(client, app, path_b)
        assert run_a["status"] == "succeeded", run_a
        assert run_b["status"] == "succeeded", run_b
        for path, sid in ((path_a, sid_a), (path_b, sid_b)):
            result = _api_filter(client, str(path))
            assert result.status_code == 200, result.text
            items = result.json()["items"]
            assert len(items) == 1, items
            assert items[0]["resource_id"] == str(path)
            assert items[0]["source_id"] == sid


def test_r03b_sqlite_api_filter_unicode_long_path(tmp_path):
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        _sign_in(client)
        path = _exact_path(base, 110, "données-✓-üñïçødé")
        assert len(str(path)) == 110
        _write_inventory(path)
        source_id, run = _collect(client, app, path)
        assert run["status"] == "succeeded", run
        result = _api_filter(client, str(path))
        assert result.status_code == 200, result.text
        items = result.json()["items"]
        assert len(items) == 1, items
        assert items[0]["resource_id"] == str(path)


def test_r03b_sqlite_api_filter_exact_match_no_truncation(tmp_path):
    # A 64-char prefix of a 120-char stored id must NOT match it:
    # the filter is exact, nothing is truncated on either side.
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        _sign_in(client)
        path = _exact_path(base, 120)
        _write_inventory(path)
        source_id, run = _collect(client, app, path)
        assert run["status"] == "succeeded", run
        result = _api_filter(client, str(path)[:64])
        assert result.status_code == 200, result.text
        assert result.json()["items"] == []
        result = _api_filter(client, str(path))
        assert result.status_code == 200, result.text
        assert len(result.json()["items"]) == 1


def test_r03b_sqlite_api_filter_requires_auth(tmp_path):
    # The cap change must not weaken authorization: an unauthenticated
    # filter by a long resource_id is still 401, not 200 or 422.
    base = _short_base()
    app = _sqlite_app(base)
    with TestClient(app) as client:
        result = _api_filter(client, "x" * 120)
        assert result.status_code == 401, result.text


# ---------------------------------------------------------------- PostgreSQL

pytestmark_pg = pytest.mark.skipif(
    not os.environ.get("CSX_R03_PG_URL"),
    reason="Set CSX_R03_PG_URL to an explicit disposable PostgreSQL test database",
)


@pytest.fixture
def pg_workspace(tmp_path):
    supplied = make_url(os.environ["CSX_R03_PG_URL"])
    assert supplied.get_backend_name() == "postgresql"
    assert supplied.database not in {"postgres", "template0", "template1"}
    schema = "csx_r03b_" + uuid4().hex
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


@pytestmark_pg
def test_r03b_pg_api_filter_long_path(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    _sign_in(client)
    path = _exact_path(pg_data, 120)
    _write_inventory(path)
    source_id, run = _collect(client, app, path)
    assert run["status"] == "succeeded", run
    result = _api_filter(client, str(path))
    assert result.status_code == 200, result.text
    items = result.json()["items"]
    assert len(items) == 1, items
    assert items[0]["resource_id"] == str(path)
    assert items[0]["source_id"] == source_id


@pytestmark_pg
def test_r03b_pg_api_filter_exactly_2048_and_oversized(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    _sign_in(client)
    rid = "r" * 2048
    _insert_telemetry(app, rid)
    result = _api_filter(client, rid)
    assert result.status_code == 200, result.text
    items = result.json()["items"]
    assert len(items) == 1, items
    assert items[0]["resource_id"] == rid
    assert len(items[0]["resource_id"]) == 2048
    result = _api_filter(client, "r" * 2049)
    assert result.status_code == 422, result.text


@pytestmark_pg
def test_r03b_pg_api_filter_shared_prefix_long_paths_stay_distinct(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    _sign_in(client)
    prefix = pg_data / ("a" * (100 - len(str(pg_data)) - 1))
    assert len(str(prefix)) == 100, str(prefix)
    prefix.mkdir(parents=True, exist_ok=True)
    path_a = _write_inventory(prefix / "inventory-a.json")
    path_b = _write_inventory(prefix / "inventory-b.json")
    assert str(path_a)[:100] == str(path_b)[:100]
    assert str(path_a) != str(path_b)
    assert len(str(path_a)) > 64 and len(str(path_b)) > 64
    sid_a, run_a = _collect(client, app, path_a)
    sid_b, run_b = _collect(client, app, path_b)
    assert run_a["status"] == "succeeded", run_a
    assert run_b["status"] == "succeeded", run_b
    for path, sid in ((path_a, sid_a), (path_b, sid_b)):
        result = _api_filter(client, str(path))
        assert result.status_code == 200, result.text
        items = result.json()["items"]
        assert len(items) == 1, items
        assert items[0]["resource_id"] == str(path)
        assert items[0]["source_id"] == sid


@pytestmark_pg
def test_r03b_pg_api_filter_unicode_long_path(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    _sign_in(client)
    path = _exact_path(pg_data, 110, "données-✓-üñïçødé")
    assert len(str(path)) == 110
    _write_inventory(path)
    source_id, run = _collect(client, app, path)
    assert run["status"] == "succeeded", run
    result = _api_filter(client, str(path))
    assert result.status_code == 200, result.text
    items = result.json()["items"]
    assert len(items) == 1, items
    assert items[0]["resource_id"] == str(path)
