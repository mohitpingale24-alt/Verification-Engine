"""P8 group E: history (design §7.3), routes, migration 0025, model.

History is append-only: the run rows list a result's state
transitions in order, and running requalification never edits the
original verification record (the frozen inputs are deep-compared
before/after). The routes are read-only and share the graph
routes' role gate (any authenticated user).
"""
import copy

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.tests.gate_helpers import login_as, sign_in, workspace  # noqa: F401
from backend.app.database import Job, P8RequalificationRun, User
from backend.app.requalification import (
    frozen_inputs_sha256, run_p8_requalification)
from backend.validation import manifests


def _seed_runs(factory, user_id, job_id):
    rows = [
        P8RequalificationRun(trigger="M3", result_id="finding-1",
                             result_kind="exposure_finding",
                             state_before="current", state_after="stale",
                             re_run_inputs_sha256="a" * 64,
                             re_run_output={"verdict": "exposed"},
                             verdict_changed=False, actor=user_id,
                             job_id=job_id, created_at=1000.0),
        P8RequalificationRun(trigger="M3", result_id="finding-1",
                             result_kind="exposure_finding",
                             state_before="stale", state_after="requalified",
                             re_run_inputs_sha256="b" * 64,
                             re_run_output={"verdict": "exposed"},
                             verdict_changed=False, actor=user_id,
                             job_id=job_id, created_at=2000.0),
        P8RequalificationRun(trigger="M9", result_id="finding-2",
                             result_kind="exposure_finding",
                             state_before="current", state_after="withdrawn",
                             re_run_inputs_sha256="c" * 64,
                             re_run_output={"verdict": "withdrawn"},
                             verdict_changed=True, actor=user_id,
                             job_id=job_id, created_at=1500.0),
    ]
    with factory() as db:
        db.add_all(rows)
        db.commit()


def test_history_route_lists_transitions_in_order(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory = app.state.session_factory
    with factory() as db:
        user = db.query(User).first()
        job = Job(kind="p8_requalification", params={}, created_by=user.id)
        db.add(job)
        db.commit()
        user_id, job_id = user.id, job.id
    _seed_runs(factory, user_id, job_id)
    result = client.get("/api/v4/requalification/history/finding-1")
    assert result.status_code == 200, result.text
    history = result.json()["history"]
    assert [row["state_after"] for row in history] == ["stale", "requalified"]
    assert [row["state_before"] for row in history] == ["current", "stale"]
    assert all(row["result_kind"] == "exposure_finding" for row in history)
    first = client.get("/api/v4/requalification/history/finding-1?limit=1").json()
    assert first["history"] == history[:1]
    follow = client.get("/api/v4/requalification/history/finding-1",
                        params={"limit": 1, "after": first["next_cursor"]}).json()
    assert follow["history"] == history[1:]
    assert follow["next_cursor"] is None
    # A withdrawn result's history is shown in full too -- the
    # history is never filtered, only current counts are.
    result = client.get("/api/v4/requalification/history/finding-2")
    assert result.json()["history"][0]["state_after"] == "withdrawn"


def test_runs_route_filters_by_trigger_and_state(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory = app.state.session_factory
    with factory() as db:
        user = db.query(User).first()
        job = Job(kind="p8_requalification", params={}, created_by=user.id)
        db.add(job)
        db.commit()
        _seed_runs(factory, user.id, job.id)
    result = client.get("/api/v4/requalification/runs?trigger=M3")
    assert result.status_code == 200, result.text
    assert {row["result_id"] for row in result.json()["runs"]} == {"finding-1"}
    result = client.get("/api/v4/requalification/runs?state=withdrawn")
    assert {row["result_id"] for row in result.json()["runs"]} == {"finding-2"}
    result = client.get("/api/v4/requalification/runs")
    assert len(result.json()["runs"]) == 3


def test_history_route_requires_auth(workspace):
    client, app, settings, tmp_path = workspace
    result = client.get("/api/v4/requalification/history/finding-1")
    assert result.status_code == 401


def test_requalification_never_edits_its_frozen_inputs(tmp_path):
    from backend.app import gaps_notify  # noqa: F401 -- registers models
    from backend.app.database import Base
    engine = create_engine(f"sqlite:///{tmp_path}/p8.db")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        user = User(email="owner@example.test", name="Owner", password_hash="x")
        db.add(user)
        db.commit()
        job = Job(kind="p8_requalification", params={}, created_by=user.id)
        db.add(job)
        db.commit()
        user_id, job_id = user.id, job.id
    manifest = manifests.build_manifest(
        "monitor-1", "monitor_verdict",
        dependencies={"record:cert-1": {"sha256": "a" * 64}})
    manifest["verdict"] = "stale"
    change_set = [{"dependency_id": "record:cert-1", "family": "S5",
                   "change": "changed", "before_sha256": "a" * 64,
                   "after_sha256": "b" * 64}]
    params = {"change_set": change_set, "manifests": [manifest],
              "inputs_sha256": frozen_inputs_sha256(change_set, [manifest]),
              "trigger": "M5"}
    before = copy.deepcopy(params)
    run_p8_requalification(factory, user_id, params, job_id=job_id,
                           fetch_hashes=lambda f, ms: {
                               dep_id: facts["sha256"]
                               for m in ms for dep_id, facts in m["dependencies"].items()})
    assert params == before


def test_migration_0025_round_trip(tmp_path):
    from pathlib import Path
    from alembic import command
    from alembic.config import Config
    from backend.app.database import migrate_database
    db_path = tmp_path / "mig.db"
    migrate_database(f"sqlite:///{db_path}")
    engine = create_engine(f"sqlite:///{db_path}")
    assert "p8_requalification_runs" in inspect(engine).get_table_names()
    root = Path("backend").resolve().parent
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "backend/migrations"))
    config.attributes["database_url"] = f"sqlite:///{db_path}"
    command.downgrade(config, "0023")
    names = inspect(engine).get_table_names()
    assert "p8_requalification_runs" not in names
    assert len(names) == 37  # the 0023 table count, untouched
    command.upgrade(config, "head")
    assert "p8_requalification_runs" in inspect(engine).get_table_names()


def test_model_rejects_an_unknown_trigger(tmp_path):
    from backend.app import gaps_notify  # noqa: F401 -- registers models
    from backend.app.database import Base
    engine = create_engine(f"sqlite:///{tmp_path}/p8.db")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        user = User(email="owner@example.test", name="Owner", password_hash="x")
        db.add(user)
        db.commit()
        job = Job(kind="p8_requalification", params={}, created_by=user.id)
        db.add(job)
        db.commit()
        bad = P8RequalificationRun(
            trigger="M99", result_id="finding-1",
            result_kind="exposure_finding", state_before="current",
            state_after="stale", re_run_inputs_sha256="a" * 64,
            re_run_output={}, verdict_changed=False, actor=user.id,
            job_id=job.id)
        db.add(bad)
        with pytest.raises(IntegrityError):
            db.commit()
