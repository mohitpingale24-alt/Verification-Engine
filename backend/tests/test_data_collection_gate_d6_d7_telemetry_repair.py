"""Gate tests — D6 telemetry re-redaction at write, D7 bounded repair batches.

All secrets below are fabricated test strings, never real credentials.
Assertions are count-only: planted values must occur 0 times in API responses
and in a direct count-scan of the temp DB.
"""
import json
import time
import uuid

import pytest
from sqlalchemy import event, func, select, text

from backend.app.data_collection import adapters
from backend.app.data_collection.service import run_collection
from backend.app.database import Audit, TelemetryEvent
from backend.app.data_collection.live_env import tick_now
from backend.tests.gate_helpers import (
    FAKE_GHP,
    api_secret_counts,
    db_secret_counts,
    fixture_project,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)

KINDS = ("log", "auth", "db_observation", "integrity", "health", "recovery", "worker")


def _plant_telemetry_rows_raw(db, rows):
    """Plant telemetry rows with literal SQL, bypassing the ORM listener.

    The sanitize_telemetry before_insert listener (backend/app/database.py:
    299-310) self-redacts any TelemetryEvent written through the ORM, so
    ORM-planted leaky rows never reach the repair endpoint — the repair
    tests then pass vacuously with repaired: 0 instead of exercising the
    repair path. These tests must exercise the repair path, so leaky rows
    are planted with raw SQL (exactly as the Phase 6 qualifier proved the
    property: repair {scanned: 5, repaired: 5}, second run 0; 250 rows ->
    {scanned: 250, repaired: 5} with >=3 bounded LIMIT SELECTs). Raw SQL
    bypasses the mapper event; the repair endpoint itself still reads and
    writes through the ORM, unchanged.
    """
    for message, details in rows:
        db.execute(text(
            "INSERT INTO telemetry_events "
            "(id, source_id, kind, resource_id, message, details, created_at) "
            "VALUES (:id, NULL, 'log', NULL, :message, :details, :created_at)"),
            {"id": str(uuid.uuid4()), "message": message,
             "details": json.dumps(details), "created_at": time.time()})
    db.commit()


def test_d6_telemetry_write_redacts_all_kinds(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Leaky", path=str(root))
    with app.state.session_factory() as db:
        from backend.app.database import DataSource
        owner_id = db.get(DataSource, source["id"]).created_by

    def leaky_discover(kind, config, **kwargs):
        return {"status": "ok", "detail": "ok", "resources": [], "gaps": [],
                "telemetry": [{"kind": kind, "resource_id": None,
                               "message": f"event with leaked credential {FAKE_GHP} here",
                               "details": {"note": f"token {FAKE_GHP}"}} for kind in KINDS],
                "latency_ms": 0}

    monkeypatch.setattr(adapters, "discover", leaky_discover)
    run_id = run_collection(app.state.session_factory, source["id"], owner_id,
                            settings.secret, settings=settings)
    assert run_id
    with app.state.session_factory() as db:
        events = db.scalars(select(TelemetryEvent).where(
            TelemetryEvent.source_id == source["id"])).all()
        assert {e.kind for e in events} == set(KINDS), [e.kind for e in events]
        assert all(FAKE_GHP not in (e.message or "") for e in events)
        assert all(FAKE_GHP not in json.dumps(e.details or {}) for e in events)
        assert all("[redacted]" in (e.message or "") for e in events)
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert api_secret_counts(client, {"ghp": FAKE_GHP}) == {"ghp": 0}


def test_d6_telemetry_nested_details_redacted_at_write(workspace, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Nested", path=str(root))
    with app.state.session_factory() as db:
        from backend.app.database import DataSource
        owner_id = db.get(DataSource, source["id"]).created_by

    def leaky_discover(kind, config, **kwargs):
        return {"status": "ok", "detail": "ok", "resources": [], "gaps": [],
                "telemetry": [{"kind": "log", "resource_id": None,
                               "message": "nested secret below",
                               "details": {"outer": {"inner": [FAKE_GHP, {"deep": FAKE_GHP}]},
                                           "url": f"https://x.example.test/?token={FAKE_GHP}"}}],
                "latency_ms": 0}

    monkeypatch.setattr(adapters, "discover", leaky_discover)
    run_collection(app.state.session_factory, source["id"], owner_id,
                   settings.secret, settings=settings)
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert api_secret_counts(client, {"ghp": FAKE_GHP}) == {"ghp": 0}


def test_d6_repair_is_idempotent(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        _plant_telemetry_rows_raw(db, [
            (f"leaked credential {FAKE_GHP} in message {index}",
             {"line": f"token {FAKE_GHP}"}) for index in range(3)
        ] + [(f"clean line {index}", {}) for index in range(2)])
    first = client.post("/api/admin/telemetry-redaction-repair")
    assert first.status_code == 200, first.text
    assert first.json() == {"scanned": 5, "repaired": 3}, first.json()
    with app.state.session_factory() as db:
        messages = [row.message for row in db.scalars(select(TelemetryEvent)).all()]
    second = client.post("/api/admin/telemetry-redaction-repair")
    assert second.status_code == 200, second.text
    assert second.json() == {"scanned": 5, "repaired": 0}, second.json()
    with app.state.session_factory() as db:
        assert [row.message for row in db.scalars(select(TelemetryEvent)).all()] == messages
        assert db.scalar(select(func.count()).select_from(Audit).where(
            Audit.action == "telemetry.redaction_repair")) == 2


def test_d6_live_env_tick_telemetry_is_clean(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    started = client.post("/api/live-environment/start").json()
    assert started["status"] == "running", started
    assert tick_now(app.state.session_factory, settings) is not None
    assert tick_now(app.state.session_factory, settings) is not None
    with app.state.session_factory() as db:
        kinds = {row.kind for row in db.scalars(select(TelemetryEvent)).all()}
    assert {"db_observation", "auth", "health"} <= kinds
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert client.post("/api/live-environment/stop").json()["status"] == "stopped"


def test_d7_repair_selects_use_bounded_batches(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        _plant_telemetry_rows_raw(db, [
            (f"leaked credential {FAKE_GHP} in message" if index % 50 == 0 else "clean line", {})
            for index in range(250)
        ])
    statements = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    event.listen(app.state.engine, "before_cursor_execute", capture)
    try:
        repaired = client.post("/api/admin/telemetry-redaction-repair")
    finally:
        event.remove(app.state.engine, "before_cursor_execute", capture)
    assert repaired.status_code == 200, repaired.text
    assert repaired.json() == {"scanned": 250, "repaired": 5}, repaired.json()
    telemetry_selects = [s for s in statements
                         if "telemetry_events" in s.lower() and s.strip().upper().startswith("SELECT")]
    assert telemetry_selects, "no telemetry SELECT was captured"
    assert len(telemetry_selects) >= 3, \
        f"expected >=3 bounded batches for 250 rows, saw {len(telemetry_selects)} SELECTs"
    for statement in telemetry_selects:
        assert "limit" in statement.lower(), f"unbounded telemetry SELECT: {statement[:200]}"
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}


def test_d7_repair_unauthenticated_is_401(workspace):
    client, app, settings, tmp_path = workspace
    result = client.post("/api/admin/telemetry-redaction-repair")
    assert result.status_code == 401, result.text


def test_d7_repair_reports_progress(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    with app.state.session_factory() as db:
        _plant_telemetry_rows_raw(db, [
            (f"leaked credential {FAKE_GHP} {index}", {}) for index in range(7)
        ])
    repaired = client.post("/api/admin/telemetry-redaction-repair")
    assert repaired.status_code == 200, repaired.text
    assert repaired.json() == {"scanned": 7, "repaired": 7}, repaired.json()
