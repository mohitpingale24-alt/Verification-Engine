"""Hard-bound Mechanism 6 tests: the P5 and P8 in-process paths routed
through the spawned-child + watchdog pattern.

THESE TESTS WILL FAIL UNTIL THE ROUTING EXISTS -- that is expected.
They are written against the plan in
``hard-bound-implementation-plan.md`` section 2, not against the
current code. Do not "fix" them by weakening the assertions; implement
the routing.

Deterministic slowness comes from the test-only dotted-path seams
(``_compute`` / ``_runner``): the slow helpers below are module-level
functions, so the spawn child can import them by dotted path. The
dotted path is built from ``__name__`` so it stays correct however
pytest collects this file (``backend.tests.test_hard_bound_m6`` from
the repo root, as the existing suite is collected). If the dotted
import fails in the child, the child reports the failure through the
pipe and the test fails loudly -- never silently passes.

Run from the repo root with the backend on PYTHONPATH, e.g.:
    PYTHONPATH=. python -m pytest backend/tests/test_hard_bound_m6.py -v
Expected runtime ~25 s (the two timeout tests dominate: each waits
out its 1 s timeout + 5 s grace before the kill).
"""

import multiprocessing
import time
from types import SimpleNamespace

import pytest

from backend.app.database import make_database, migrate_database
from backend.app.requalification import (
    frozen_inputs_sha256,
    run_p8_requalification,
)
from backend.app.worker import Worker
import backend.app.worker as worker_module


# ---------------------------------------------------------------------------
# Module-level helpers: the child imports these by dotted path under
# spawn, so they must stay module-level (never closures, never
# monkeypatched -- spawn re-imports the module fresh).
# ---------------------------------------------------------------------------

SLOW_SECONDS = 30


def slow_compute(snapshot, contracts, graph, findings_output, bounds):
    time.sleep(SLOW_SECONDS)
    return {"status": "synthesized", "echo": "slow"}


def fast_compute(snapshot, contracts, graph, findings_output, bounds):
    return {"status": "synthesized", "echo": "fast",
            "contracts": [c.id for c in contracts]}


def failing_compute(snapshot, contracts, graph, findings_output, bounds):
    raise RuntimeError("boom in compute")


def slow_runner(action, *, inputs):
    time.sleep(SLOW_SECONDS)
    return {"verdict": "holds", "output": {"action": action}}


def fast_runner(action, *, inputs):
    return {"verdict": "matched", "output": {"action": action}}


def failing_runner(action, *, inputs):
    raise RuntimeError("boom in runner")


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------

SYNTHETIC_BOUNDS = {"timeout_seconds": 1}


def _make_worker(monkeypatch):
    """A Worker whose _progress is a no-op and whose session_factory
    raises if touched (the P5 tests monkeypatch the inputs phase, so
    the factory is never used; the P8 runner tests never touch it)."""
    monkeypatch.setattr(
        Worker, "_progress",
        lambda self, job_id, progress, message: None)
    factory = lambda: (_ for _ in ()).throw(  # noqa: E731
        RuntimeError("session_factory must not be called in this test"))
    return Worker(factory, None)


def _synthetic_inputs(monkeypatch):
    """Monkeypatch the P5 parent phase to return plain synthetic data
    (no DB): one contract row, an empty graph, empty findings."""
    contracts = [SimpleNamespace(id="contract-1",
                                 body={"workload_id": "workload-1"})]
    monkeypatch.setattr(
        worker_module, "_policy_synthesis_inputs",
        lambda session_factory, params: (
            {"resources": []}, contracts, {"nodes": [], "edges": []},
            {"findings": []}, dict(SYNTHETIC_BOUNDS)))


def _no_children_left():
    assert not multiprocessing.active_children(), (
        "a spawned child process was left behind")


# ---------------------------------------------------------------------------
# P5: _run_policy_synthesis_bounded
# ---------------------------------------------------------------------------

def test_p5_slow_compute_returns_unknown_within_bound(monkeypatch):
    """A slow solver call inside the P5 compute phase returns the
    unknown shape within timeout_seconds + 5 + kill latency, and no
    process is left behind."""
    worker = _make_worker(monkeypatch)
    _synthetic_inputs(monkeypatch)
    t0 = time.monotonic()
    result = worker._run_policy_synthesis_bounded(
        "job-1", {"bounds": dict(SYNTHETIC_BOUNDS)},
        _compute=f"{__name__}.slow_compute")
    dt = time.monotonic() - t0
    assert result["status"] == "unknown", result
    assert result["reason"] == "Worker time limit; no completed verification"
    assert result["stage"] == "synthesis"
    assert dt < 9, f"P5 bounded run took {dt:.2f}s (bound 1 + 5 + kill)"
    _no_children_left()


def test_p5_fast_compute_passes_through(monkeypatch):
    """A compute phase that finishes inside the bound passes its
    result through unchanged."""
    worker = _make_worker(monkeypatch)
    _synthetic_inputs(monkeypatch)
    result = worker._run_policy_synthesis_bounded(
        "job-1", {"bounds": dict(SYNTHETIC_BOUNDS)},
        _compute=f"{__name__}.fast_compute")
    assert result["status"] == "synthesized", result
    assert result["echo"] == "fast"
    assert result["contracts"] == ["contract-1"]
    _no_children_left()


def test_p5_child_failure_raises(monkeypatch):
    """A child that fails mirrors _analyze: the parent raises
    RuntimeError, it does not invent an unknown result."""
    worker = _make_worker(monkeypatch)
    _synthetic_inputs(monkeypatch)
    with pytest.raises(RuntimeError):
        worker._run_policy_synthesis_bounded(
            "job-1", {"bounds": dict(SYNTHETIC_BOUNDS)},
            _compute=f"{__name__}.failing_compute")
    _no_children_left()


# ---------------------------------------------------------------------------
# P8: _run_p8_rerun_bounded
# ---------------------------------------------------------------------------

def test_p8_slow_rerun_returns_unknown_within_bound(monkeypatch):
    """A slow solver call inside a P8 re-run returns outcome unknown
    within the per-action timeout + 5 + kill latency, and no process
    is left behind. The unknown outcome maps to state_after 'stale'
    in the loop (tested end-to-end by the job-cap test below)."""
    worker = _make_worker(monkeypatch)
    t0 = time.monotonic()
    outcome = worker._run_p8_rerun_bounded(
        "job-1", "reverify_recoverability",
        {"snapshot": {}, "contract": {},
         "bounds": {"timeout_seconds": 1}},
        _runner=f"{__name__}.slow_runner")
    dt = time.monotonic() - t0
    assert outcome["verdict"] == "unknown", outcome
    assert outcome["output"]["reason"] == (
        "Worker time limit; no completed verification")
    assert outcome["output"]["action"] == "reverify_recoverability"
    assert dt < 9, f"P8 bounded re-run took {dt:.2f}s (bound 1 + 5 + kill)"
    _no_children_left()


def test_p8_fast_rerun_passes_through(monkeypatch):
    """A re-run that finishes inside the bound passes its outcome
    through unchanged."""
    worker = _make_worker(monkeypatch)
    outcome = worker._run_p8_rerun_bounded(
        "job-1", "recrosscheck", {"timeout": 1, "scenarios": []},
        _runner=f"{__name__}.fast_runner")
    assert outcome == {"verdict": "matched",
                       "output": {"action": "recrosscheck"}}, outcome
    _no_children_left()


def test_p8_child_failure_raises(monkeypatch):
    """A child that fails mirrors _analyze: the parent raises
    RuntimeError, exactly as a direct execute_rerun raise does
    today."""
    worker = _make_worker(monkeypatch)
    with pytest.raises(RuntimeError):
        worker._run_p8_rerun_bounded(
            "job-1", "reverify_recoverability",
            {"snapshot": {}, "contract": {},
             "bounds": {"timeout_seconds": 1}},
            _runner=f"{__name__}.failing_runner")
    _no_children_left()


# ---------------------------------------------------------------------------
# P8: job-level cap in run_p8_requalification
# ---------------------------------------------------------------------------

def _cap_fixture(tmp_path):
    """A disposable SQLite DB (migrated to head) and a minimal frozen
    job whose plan has exactly one rerun: manifest rec-1
    (recovery_dependency) affected by a change to dep-1, so the
    planned action is reverify_recoverability. The fetch_hashes stub
    reports the dependency hash unchanged, so preservation holds and
    the plan is incremental (not full_rerun). The run rows reference
    their job and actor by foreign key, so the disposable DB also
    seeds the user + job rows the worker would have claimed in
    production."""
    db_path = tmp_path / "p8-cap.db"
    url = f"sqlite:///{db_path}"
    _, factory = make_database(url)
    migrate_database(url)
    manifest = {"record": "rec-1", "record_kind": "recovery_dependency",
                "dependencies": {"dep-1": {"sha256": "a" * 64}}}
    change_set = [{"dependency_id": "dep-1", "family": "S1",
                   "change": "modified"}]
    params = {"change_set": change_set, "manifests": [manifest],
              "inputs_sha256": frozen_inputs_sha256(change_set, [manifest])}
    fetch_hashes = lambda factory, manifests: {"dep-1": "a" * 64}  # noqa: E731
    from backend.app.database import Job, User
    with factory() as db:
        db.add(User(id="test-user", email="test-user@example.invalid",
                    name="Test User", password_hash="not-a-real-hash"))
        db.flush()  # the Job insert below references this user; flush
        # first (a same-flush add of both trips the FK in this tree).
        db.add(Job(id="job-cap-1", kind="p8_requalification",
                   status="running", created_by="test-user", params=params))
        db.commit()
    return factory, params, fetch_hashes


def test_p8_job_cap_stops_further_reruns(tmp_path):
    """With the job deadline already passed, no rerun is executed:
    the counting runner is never called, and the planned rerun is
    recorded unknown (state_after 'stale') with the job-limit reason.
    The pre-loop pending-row writes still happen, so this test needs
    a real disposable DB -- see _cap_fixture."""
    factory, params, fetch_hashes = _cap_fixture(tmp_path)
    calls = []

    def counting_runner(action, inputs):
        calls.append(action)
        return {"verdict": "matched", "output": {}}

    outcome = run_p8_requalification(
        factory, "test-user", params, job_id="job-cap-1",
        now=1700000000.0, fetch_hashes=fetch_hashes,
        rerun_runner=counting_runner,
        job_deadline=time.monotonic() - 1)
    assert calls == [], f"reruns executed after the cap tripped: {calls}"
    assert outcome["decision"] == "incremental", outcome
    assert len(outcome["rows"]) == 1, outcome
    row = outcome["rows"][0]
    assert row["state_after"] == "stale", row
    assert row["re_run_output"]["verdict"] == "unknown", row
    assert row["re_run_output"]["output"]["reason"] == (
        "Job time limit; no completed verification"), row
    _no_children_left()
