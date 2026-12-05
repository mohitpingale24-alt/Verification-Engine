"""Final-acceptance Item 3: job-cancellation races, pinned at the route.

The live-server legs (evidence/cancel-race-*.json) qualify the races
end to end against the real worker. These tests pin the ROUTE's
idempotency rule at the HTTP layer: a repeat cancel of a RUNNING job
is idempotent success (200) with NO second ``job.cancel.requested``
audit row (R02 precedent — repeat execution-cancel writes no second
row). Before the fix, two concurrent cancels of a running job both
returned 200 and wrote two audit rows for one cancellation event.

The "running" jobs here are rows written directly to the test DB
(worker disabled in the fixture, so no worker observes them) — the
route, its conditional UPDATE, and its audit write are all real.
"""
import threading

import pytest
from sqlalchemy import func, select

from backend.app.database import Audit, Job
from backend.tests.gate_helpers import sign_in, workspace


def _cancel_rows(app, job_id):
    with app.state.session_factory() as db:
        return db.scalar(select(func.count()).select_from(Audit).where(
            Audit.action == "job.cancel.requested", Audit.target_id == job_id))


def _make_job(app, status, cancel_requested=False):
    with app.state.session_factory() as db:
        from backend.app.database import User
        admin = db.scalars(select(User).where(User.email == "admin@example.test")).first()
        job = Job(kind="local_lab", status=status, cancel_requested=cancel_requested,
                  params={"scenario": "data_deletion"}, created_by=admin.id)
        db.add(job)
        db.flush()
        job_id = job.id
        db.commit()
        return job_id


def test_cancel_race_queued_job_exactly_one_wins(workspace):
    """Two concurrent cancels of a QUEUED job: exactly one 200, one
    409, one audit row; the job ends cancelled."""
    client, app, settings, _ = workspace
    sign_in(client)
    job_id = _make_job(app, "queued")
    results = []

    def fire():
        results.append(client.post(f"/api/jobs/{job_id}/cancel").status_code)

    t1, t2 = threading.Thread(target=fire), threading.Thread(target=fire)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert sorted(results) == [200, 409], results
    assert _cancel_rows(app, job_id) == 1
    with app.state.session_factory() as db:
        assert db.get(Job, job_id).status == "cancelled"


def test_cancel_race_running_job_one_audit_row(workspace):
    """Two concurrent cancels of a RUNNING job: both may return 200
    (the first flips the flag, the second is idempotent success), but
    exactly ONE audit row is written; the job stays running with the
    flag set (the worker, not the route, moves it to cancelled)."""
    client, app, settings, _ = workspace
    sign_in(client)
    job_id = _make_job(app, "running")
    results = []

    def fire():
        results.append(client.post(f"/api/jobs/{job_id}/cancel").status_code)

    t1, t2 = threading.Thread(target=fire), threading.Thread(target=fire)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert sorted(results) in ([200, 200], [200, 409]), results
    assert _cancel_rows(app, job_id) == 1
    with app.state.session_factory() as db:
        row = db.get(Job, job_id)
        assert row.status == "running"
        assert row.cancel_requested is True


def test_cancel_race_repeat_cancel_idempotent_no_second_row(workspace):
    """Sequential repeat cancels of a running job: first 200 (one audit
    row), second 200 (idempotent, no second row)."""
    client, app, settings, _ = workspace
    sign_in(client)
    job_id = _make_job(app, "running")
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 200
    assert _cancel_rows(app, job_id) == 1
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 200
    assert _cancel_rows(app, job_id) == 1


def test_cancel_race_cancelled_job_409s_twice_no_rows(workspace):
    """Cancelling an already-cancelled job twice: 409 + 409, no new
    audit rows, job stays cancelled."""
    client, app, settings, _ = workspace
    sign_in(client)
    job_id = _make_job(app, "cancelled")
    before = _cancel_rows(app, job_id)
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 409
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 409
    assert _cancel_rows(app, job_id) == before
