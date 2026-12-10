"""Task R03 — telemetry_events.resource_id width (VARCHAR(64) -> 2048).

The cloud_import adapter stores the full inventory file path as
telemetry_events.resource_id, and eight more _telemetry call sites
pass a filesystem path/root the same way. The column was VARCHAR(64),
so a collection run whose path exceeded 64 characters failed on
PostgreSQL with StringDataRightTruncation (reproduced live pre-fix:
113-char path, run failed, 0 telemetry rows) while SQLite — which
does not enforce the length — passed. Migration 0017 widens the
column to String(2048), model + migration, with a fail-closed
downgrade (refuses loudly if any stored resource_id exceeds 64
characters; never truncates).

SQLite tests always run. PostgreSQL tests run only when
CSX_R03_PG_URL points at an explicit disposable database (the
Task 6 pattern: one random private schema per test, dropped at
teardown).
"""
import json
import os
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from backend.app import auth
from backend.app.config import Settings
from backend.app.database import TelemetryEvent, make_database, migrate_database
from backend.app.main import create_app
from backend.app.worker import Worker

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> copy root

SECRET = "sk-abcdefghijklmnopqrstuvwx"  # 20+ alphanumerics: redact_text catches it

_PG_DATA_BASE = Path("/var/tmp/r03-pgdata")
_PG_DATA_BASE.mkdir(parents=True, exist_ok=True)


def _cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _version(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()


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
    base = Path("/var/tmp/r03t") / uuid4().hex[:8]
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


def _telemetry_for(app, source_id):
    with app.state.session_factory() as db:
        return db.scalars(select(TelemetryEvent).where(
            TelemetryEvent.source_id == source_id)).all()


def _app(client_settings):
    settings = client_settings
    app = create_app(settings, worker_enabled=False)
    with auth._lock:
        auth._attempts.clear()
    return app


# ---------------------------------------------------------------- SQLite

def test_r03_chain_single_head_0028(tmp_path):
    url = f"sqlite:///{tmp_path / 'chain.db'}"
    script = ScriptDirectory.from_config(_cfg_for(url))
    assert list(script.get_heads()) == ["0028"]
    walk = []
    rev = "0028"
    while rev is not None:
        walk.append(rev)
        rev = script.get_revision(rev).down_revision
    assert walk == [f"{i:04d}" for i in range(28, 0, -1)]
    versions = [f for f in (ROOT / "backend/migrations/versions").iterdir()
                if f.suffix == ".py"]
    assert len(versions) == 28


def test_r03_fresh_install_head_0028(tmp_path):
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    command.upgrade(_cfg_for(url), "head")
    engine = create_engine(url)
    assert _version(engine) == "0028"
    command.check(_cfg_for(url))
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from backend.app.database import Base
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == []
    with engine.connect() as conn:
        typ = conn.execute(text(
            "SELECT type FROM pragma_table_info('telemetry_events')"
            " WHERE name = 'resource_id'")).scalar_one()
    assert typ == "VARCHAR(2048)", typ


@pytest.mark.parametrize("label,target_len", [
    ("short", 40),
    ("exactly-64", 64),
    ("long", 120),
])
def test_r03_sqlite_path_lengths(tmp_path, label, target_len):
    base = _short_base()
    url = f"sqlite:///{base / 'workspace.db'}"
    settings = Settings(base, url, "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=base / "frontend", cloud_access_enabled=True)
    app = _app(settings)
    with TestClient(app) as client:
        _sign_in(client)
        path = _exact_path(base, target_len)
        if label == "exactly-64":
            assert len(str(path)) == 64, str(path)
        _write_inventory(path)
        source_id, run = _collect(client, app, path)
        assert run["status"] == "succeeded", run
        rows = _telemetry_for(app, source_id)
        assert len(rows) == 1
        assert rows[0].resource_id == str(path), rows[0].resource_id
        assert rows[0].message == f"Cloud inventory import: 1 resources"


def test_r03_sqlite_shared_prefix_long_paths_stay_distinct(tmp_path):
    base = _short_base()
    url = f"sqlite:///{base / 'workspace.db'}"
    settings = Settings(base, url, "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=base / "frontend", cloud_access_enabled=True)
    app = _app(settings)
    with TestClient(app) as client:
        _sign_in(client)
        # Two long paths sharing the first 100 characters, differing only
        # at the tail: a truncation to any prefix <= 100 would collapse them.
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
        rows_a = _telemetry_for(app, sid_a)
        rows_b = _telemetry_for(app, sid_b)
        assert [r.resource_id for r in rows_a] == [str(path_a)]
        assert [r.resource_id for r in rows_b] == [str(path_b)]
        assert rows_a[0].resource_id != rows_b[0].resource_id


def test_r03_sqlite_unicode_long_path(tmp_path):
    base = _short_base()
    url = f"sqlite:///{base / 'workspace.db'}"
    settings = Settings(base, url, "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=base / "frontend", cloud_access_enabled=True)
    app = _app(settings)
    with TestClient(app) as client:
        _sign_in(client)
        path = _exact_path(base, 110, "données-✓-üñïçødé")
        assert len(str(path)) == 110
        _write_inventory(path)
        source_id, run = _collect(client, app, path)
        assert run["status"] == "succeeded", run
        rows = _telemetry_for(app, source_id)
        assert len(rows) == 1
        assert rows[0].resource_id == str(path)


def test_r03_sqlite_secret_bearing_long_path(tmp_path):
    base = _short_base()
    url = f"sqlite:///{base / 'workspace.db'}"
    settings = Settings(base, url, "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=base / "frontend", cloud_access_enabled=True)
    app = _app(settings)
    with TestClient(app) as client:
        _sign_in(client)
        # The secret sits in a path segment; F5 seals the real path and
        # stores only the redacted display copy in the source config.
        path = _exact_path(base, 110, SECRET)
        assert len(str(path)) == 110
        _write_inventory(path)
        result = client.post("/api/data-sources", json={
            "kind": "cloud_import", "name": "Exported inventory", "path": str(path)})
        assert result.status_code == 201, result.text
        source_id = result.json()["id"]
        with app.state.session_factory() as db:
            from backend.app.database import DataSource
            stored = db.get(DataSource, source_id)
            assert SECRET not in (stored.config or {}).get("path", ""), stored.config
            assert stored.config_sealed, "secret-bearing path must be sealed"
        result = client.post(f"/api/data-sources/{source_id}/sync")
        assert result.status_code == 202, result.text
        _drain(app)
        runs = client.get(f"/api/data-sources/{source_id}/runs").json()["items"]
        assert runs and runs[0]["status"] == "succeeded", runs
        rows = _telemetry_for(app, source_id)
        assert len(rows) == 1
        # Pre-existing behaviour, unchanged by this fix: the telemetry
        # resource_id holds the real (unredacted) path, as for short
        # paths; message/details carry no secret material.
        assert rows[0].resource_id == str(path)
        assert SECRET not in rows[0].message
        assert SECRET not in json.dumps(rows[0].details)


def test_r03_sqlite_upgrade_preserves_rows_and_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'mig.db'}"
    command.upgrade(_cfg_for(url), "0016")
    engine = create_engine(url)
    assert _version(engine) == "0016"
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO telemetry_events (id, kind, resource_id, message,"
            " details, created_at) VALUES ('t-pre', 'log', '/short/path',"
            " 'pre-existing row', '{}', 1.0)"))
    command.upgrade(_cfg_for(url), "0017")
    assert _version(engine) == "0017"
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT resource_id, message FROM telemetry_events WHERE id='t-pre'")).fetchone()
        assert row == ("/short/path", "pre-existing row"), row
        typ = conn.execute(text(
            "SELECT type FROM pragma_table_info('telemetry_events')"
            " WHERE name = 'resource_id'")).scalar_one()
        assert typ == "VARCHAR(2048)", typ
        idx = conn.execute(text(
            "SELECT name FROM sqlite_master WHERE type='index'"
            " AND tbl_name='telemetry_events'")).fetchall()
        assert any("resource_id" in r[0] for r in idx), idx
    command.downgrade(_cfg_for(url), "0016")
    assert _version(engine) == "0016"
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT resource_id, message FROM telemetry_events WHERE id='t-pre'")).fetchone()
        assert row == ("/short/path", "pre-existing row"), row
        typ = conn.execute(text(
            "SELECT type FROM pragma_table_info('telemetry_events')"
            " WHERE name = 'resource_id'")).scalar_one()
        assert typ == "VARCHAR(64)", typ


def test_r03_sqlite_downgrade_refuses_long_rows(tmp_path):
    url = f"sqlite:///{tmp_path / 'mig2.db'}"
    command.upgrade(_cfg_for(url), "0017")
    engine = create_engine(url)
    assert _version(engine) == "0017"
    long_path = "/var/tmp/" + "a" * 100 + "/inventory.json"
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO telemetry_events (id, kind, resource_id, message,"
            " details, created_at) VALUES ('t-long', 'log', :rid,"
            " 'long row', '{}', 1.0)"), {"rid": long_path})
    with pytest.raises(RuntimeError, match="refusing downgrade"):
        command.downgrade(_cfg_for(url), "0016")
    assert _version(engine) == "0017"
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT resource_id FROM telemetry_events WHERE id='t-long'")).fetchone()
        assert row == (long_path,), row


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
    schema = "csx_r03_" + uuid4().hex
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
def test_r03_pg_long_path_collection(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    _sign_in(client)
    path = _exact_path(pg_data, 120)
    _write_inventory(path)
    source_id, run = _collect(client, app, path)
    assert run["status"] == "succeeded", run
    rows = _telemetry_for(app, source_id)
    assert len(rows) == 1
    assert rows[0].resource_id == str(path)


@pytestmark_pg
def test_r03_pg_shared_prefix_long_paths_stay_distinct(pg_workspace):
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
    rows_a = _telemetry_for(app, sid_a)
    rows_b = _telemetry_for(app, sid_b)
    assert [r.resource_id for r in rows_a] == [str(path_a)]
    assert [r.resource_id for r in rows_b] == [str(path_b)]
    assert rows_a[0].resource_id != rows_b[0].resource_id


@pytestmark_pg
def test_r03_pg_unicode_long_path(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    _sign_in(client)
    path = _exact_path(pg_data, 110, "données-✓-üñïçødé")
    assert len(str(path)) == 110
    _write_inventory(path)
    source_id, run = _collect(client, app, path)
    assert run["status"] == "succeeded", run
    rows = _telemetry_for(app, source_id)
    assert len(rows) == 1
    assert rows[0].resource_id == str(path)


@pytestmark_pg
def test_r03_pg_upgrade_preserves_rows_downgrade_refuses_then_allows(pg_workspace):
    client, app, settings, pg_data = pg_workspace
    # The fixture app already migrated to head (0018). Use a second,
    # schema-scoped engine at 0016 for the upgrade/downgrade leg.
    supplied = make_url(os.environ["CSX_R03_PG_URL"])
    schema = "csx_r03mig_" + uuid4().hex[:8]
    options = f"-c search_path={schema} -c lock_timeout=8000 -c statement_timeout=30000"
    scoped = supplied.update_query_dict({"options": options})
    url2 = scoped.render_as_string(hide_password=False)
    owner = create_engine(supplied, pool_pre_ping=True)
    engine = None
    try:
        with owner.begin() as connection:
            connection.execute(CreateSchema(schema))
        command.upgrade(_cfg_for(url2), "0016")
        engine = create_engine(url2)
        assert _version(engine) == "0016"
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO telemetry_events (id, kind, resource_id, message,"
                " details, created_at) VALUES ('t-pre', 'log', '/short/path',"
                " 'pre-existing row', '{}'::json, 1.0)"))
            typ = conn.execute(text(
                "SELECT character_maximum_length FROM information_schema.columns"
                " WHERE table_schema = current_schema()"
                " AND table_name='telemetry_events' AND column_name='resource_id'")).scalar_one()
            assert typ == 64, typ
        command.upgrade(_cfg_for(url2), "0017")
        assert _version(engine) == "0017"
        with engine.connect() as conn:
            row = conn.execute(text(
                "SELECT resource_id, message FROM telemetry_events WHERE id='t-pre'")).fetchone()
            assert row == ("/short/path", "pre-existing row"), row
            typ = conn.execute(text(
                "SELECT character_maximum_length FROM information_schema.columns"
                " WHERE table_schema = current_schema()"
                " AND table_name='telemetry_events' AND column_name='resource_id'")).scalar_one()
            assert typ == 2048, typ
        long_path = "/var/tmp/" + "a" * 100 + "/inventory.json"
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO telemetry_events (id, kind, resource_id, message,"
                " details, created_at) VALUES ('t-long', 'log', :rid,"
                " 'long row', '{}'::json, 1.0)"), {"rid": long_path})
        with pytest.raises(RuntimeError, match="refusing downgrade"):
            command.downgrade(_cfg_for(url2), "0016")
        assert _version(engine) == "0017"
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM telemetry_events WHERE id='t-long'"))
        command.downgrade(_cfg_for(url2), "0016")
        assert _version(engine) == "0016"
        with engine.connect() as conn:
            row = conn.execute(text(
                "SELECT resource_id, message FROM telemetry_events WHERE id='t-pre'")).fetchone()
            assert row == ("/short/path", "pre-existing row"), row
            typ = conn.execute(text(
                "SELECT character_maximum_length FROM information_schema.columns"
                " WHERE table_schema = current_schema()"
                " AND table_name='telemetry_events' AND column_name='resource_id'")).scalar_one()
            assert typ == 64, typ
    finally:
        if engine is not None:
            engine.dispose()
        with owner.begin() as connection:
            connection.execute(DropSchema(schema, cascade=True))
        owner.dispose()
