"""A weekly formal backstop uses genuine model checks and durable jobs."""

from dataclasses import replace

from sqlalchemy import select

from backend.app.database import Job, P8RequalificationRun
from backend.app import requalification_schedule as schedule
from backend.app.worker import Worker
from backend.tests.test_application import sign_in, workspace


def test_formal_backstop_runs_and_coalesces_weekly(workspace):
    http, app, settings = workspace
    sign_in(http)
    factory = app.state.session_factory
    now = 1_800_000_000.0

    job_id = schedule.queue_due_formal_backstop(factory, now=now)
    assert job_id
    assert schedule.queue_due_formal_backstop(factory, now=now + 1) is None
    assert Worker(factory, replace(settings, p8_requalification_schedule=True)).run_once()
    with factory() as db:
        assert db.get(Job, job_id).status == "succeeded"
        rows = db.scalars(select(P8RequalificationRun)
                          .where(P8RequalificationRun.job_id == job_id)
                          .order_by(P8RequalificationRun.created_at)).all()
        assert [row.state_after for row in rows] == ["requalified"]
        assert rows[-1].re_run_output["verdict"] == "matched"
        assert rows[-1].re_run_output["output"]["cases"] > 0
    assert schedule.queue_due_formal_backstop(factory, now=now + 100) is None
    assert schedule.queue_due_formal_backstop(factory, now=now + schedule.INTERVAL_SECONDS)


def test_formal_backstop_detects_engine_fingerprint_change(workspace, monkeypatch):
    http, app, settings = workspace
    sign_in(http)
    factory = app.state.session_factory
    now = 1_800_000_000.0
    previous = schedule.queue_due_formal_backstop(factory, now=now)
    assert Worker(factory, settings).run_once()
    monkeypatch.setattr(schedule, "extended_refinement_fingerprint", lambda _: "a" * 64)
    next_id = schedule.queue_due_formal_backstop(factory, now=now + 1)

    assert next_id and next_id != previous
    with factory() as db:
        assert db.get(Job, next_id).params["engine_fingerprint"] == "a" * 64


def test_formal_backstop_refuses_stale_binding_and_retries_early(workspace, monkeypatch):
    http, app, settings = workspace
    sign_in(http)
    factory = app.state.session_factory
    now = 1_800_000_000.0
    job_id = schedule.queue_due_formal_backstop(factory, now=now)
    original = schedule.extended_refinement_fingerprint
    monkeypatch.setattr(schedule, "extended_refinement_fingerprint", lambda _: "a" * 64)

    assert Worker(factory, settings).run_once()
    with factory() as db:
        transitions = db.scalars(select(P8RequalificationRun)
                                 .where(P8RequalificationRun.job_id == job_id)
                                 .order_by(P8RequalificationRun.created_at)).all()
        assert [row.state_after for row in transitions] == ["stale"]
        assert transitions[-1].re_run_output["verdict"] == "unknown"
        # Hold 21: the stale row still carries the fresh manifest
        # (§7.1) — its dependencies were readable at run start, even
        # though the stale binding left the verdict unknown.
        assert transitions[-1].re_run_output["manifest"] is not None
        assert transitions[-1].re_run_output["manifest"]["record"] == \
            "formal:external_recovery_model"

    monkeypatch.setattr(schedule, "extended_refinement_fingerprint", original)
    assert schedule.queue_due_formal_backstop(factory, now=now + 10) is None
    assert schedule.queue_due_formal_backstop(factory, now=now + 3600)


def test_contract_change_queues_and_creates_a_fresh_assessment(workspace):
    from backend.app.database import Analysis
    from backend.tests.test_certificate_application import saved_assessment

    previous = saved_assessment(workspace)
    http, app, settings = workspace
    factory = app.state.session_factory
    contract_id = previous["contract_id"]
    contract = http.get(f"/api/contracts/{contract_id}").json()
    body = {**previous["contract_snapshot"], "name": "Changed recovery contract"}
    updated = http.put(f"/api/contracts/{contract_id}", json=body,
                       headers={"If-Match": str(contract["version"])})
    assert updated.status_code == 200, updated.text
    now = 1_800_000_000.0
    p8_job = schedule.queue_recovery_contract_drift(factory, now=now)
    assert p8_job
    assert schedule.queue_recovery_contract_drift(factory, now=now + 1) is None

    worker = Worker(factory, settings)
    assert worker.run_once()
    assert worker.run_once()
    assert worker.run_once()
    with factory() as db:
        analyses = db.scalars(select(Analysis).where(Analysis.contract_id == contract_id)
                              .order_by(Analysis.contract_version)).all()
        assert [row.contract_version for row in analyses] == [contract["version"], updated.json()["version"]]
        assert analyses[0].summary["reassessment_needed"] is True
        assert analyses[1].summary.get("reassessment_needed") is not True
        p8_states = db.scalars(select(P8RequalificationRun.state_after)
                               .where(P8RequalificationRun.job_id == p8_job)).all()
        assert p8_states == ["stale"]
    assert schedule.queue_recovery_contract_drift(factory, now=now + 2) is None
