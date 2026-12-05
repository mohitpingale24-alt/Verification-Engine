"""Residuals worker — O4 / O2 / T1 / T2 + RemoteDisconnected scan e2e.

r4 verdict named residuals (FINAL-VERDICT-stab-20261129-r4.md), re-confirmed
by the r4 independent review and the Phase 1 re-verification:

- O4 — persistently dead DB leaves a scan queued (_fail_scan itself cannot
  persist). Fix: the worker reaper. The expired-lease sweep in
  Worker.claim() already reconciled a scan whose job died mid-run once
  the DB recovered; this file adds the missing half — an orphan-scan sweep
  in the same claim transaction for a queued scan with NO live job at all
  (job went terminal without the scan being marked, job never created
  because save_job 429s after the scan commit, or the scan was driven
  outside the worker). A grace period of one lease length covers the
  sub-second scan-then-job creation window.
- O2 — exceptions inside the `except ConnectionError:` fallback handler
  (_cached_for / _findings_from_cache) escaped and left the scan queued.
  Fix: the fallback paths degrade to the same terminal handling as the
  primary failure (_fail_scan in the scan path, ConnectionError in
  refresh_advisories).
- T1 — advisory-cache upsert select-then-insert is not atomic under
  concurrent writers (29 IntegrityErrors in 40 two-thread rounds).
  Fix: single INSERT ... ON CONFLICT DO UPDATE on both dialects.
- T2 — the S2 guard sat after dedupe, so a duplicate advisory's malformed
  copy was silently skipped. Fix: the guard now runs before dedupe.

RemoteDisconnected (V1, fixed in Step 1): the last test here reproduces
the re-verification's live proof end to end — seeded cache, dropped
connection mid-response, scan ends unknown with finished_at set and the
cached finding, never propagated / zombie / false-clean.
"""
import http.client
import threading
import time

import pytest
from sqlalchemy import func, select

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection import service as service_module
from backend.app.data_collection.service import (
    _advisory_cache_upsert_stmt,
    _run_sbom_scan,
    _upsert_advisory_cache,
    refresh_advisories,
    run_sbom_scan,
)
from backend.app.database import AdvisoryCache, Audit, Job, SbomScan
from backend.app.worker import Worker
from backend.tests.gate_helpers import fixture_project, sign_in, workspace
from backend.tests.test_data_collection_g2_osv_correctness import (
    REQUESTS,
    detail_fetcher_factory,
    minimal_batch,
)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

class _DeadSession:
    """Session proxy whose commit always raises: a database that answers
    reads but cannot persist (dead DB mid-scan). Used for the O4 repro."""

    def __init__(self, real):
        self._real = real

    def commit(self):
        raise RuntimeError("simulated dead database")

    def __getattr__(self, name):
        return getattr(self._real, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)


def _dead_factory(live_factory):
    def make():
        return _DeadSession(live_factory())

    return make


def _cache_read_boom(factory, components):
    raise RuntimeError("cache read boom")


class _DisconnectingHandle:
    """urlopen stand-in whose read() drops the connection mid-response."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *args):
        raise http.client.RemoteDisconnected("Connection closed by OSV mid-response")


def _drop_connection(request, timeout=None):
    return _DisconnectingHandle()


def _make_scan(client, tmp_path, offline=False):
    root = fixture_project(tmp_path)
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": offline})
    assert created.status_code == 201, created.text
    return created.json()["id"]


# --------------------------------------------------------------------------
# O4 — dead-DB scan zombie: worker reaper
# --------------------------------------------------------------------------

def test_o4_dead_db_scan_reconciled_by_lease_reaper_after_recovery(workspace):
    """O4 repro, then recovery. With every commit raising, _run_sbom_scan
    escapes and the scan stays ('queued', None) — the exact r4 reviewer
    repro. Once the DB recovers, the next Worker.claim() lease sweep
    marks the expired running job failed and finish_collection_job marks
    the scan failed: never stuck queued after recovery."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    scan_id = _make_scan(client, tmp_path, offline=True)
    factory = app.state.session_factory
    worker = Worker(factory, settings)
    assert worker.claim() is not None
    with factory() as db:
        job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).one()
        job_id = job.id
        assert job.status == "running"
    # The DB dies mid-scan.
    with pytest.raises(RuntimeError, match="simulated dead database"):
        run_sbom_scan(_dead_factory(factory), scan_id, "test-user",
                      offline=True, settings=settings)
    with factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert (scan.status, scan.finished_at) == ("queued", None)
    # The DB recovers; the job's lease has expired.
    with factory() as db:
        job = db.get(Job, job_id)
        job.lease_until = time.time() - 10
        db.commit()
    assert Worker(factory, settings).claim() is None
    with factory() as db:
        job = db.get(Job, job_id)
        assert job.status == "failed"
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "failed"
        assert scan.finished_at is not None


def test_o4_orphan_scan_with_no_job_is_failed_by_claim(workspace):
    """O4, jobless half: a queued scan older than the grace period whose
    job is gone (never created, or went terminal without marking the
    scan) is failed by the claim-time orphan sweep with an honest error
    and an audit row — it can never run, so it must not sit queued."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    scan_id = _make_scan(client, tmp_path, offline=True)
    factory = app.state.session_factory
    with factory() as db:
        job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).one()
        db.delete(job)
        scan = db.get(SbomScan, scan_id)
        scan.created_at = time.time() - 120  # past the 60s grace period
        db.commit()
    assert Worker(factory, settings).claim() is None
    with factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "failed"
        assert scan.finished_at is not None
        assert "no live job" in (scan.error or "")
        assert db.scalar(select(func.count()).select_from(Audit).where(
            Audit.action == "sbom_scan.orphaned",
            Audit.target_id == scan_id)) == 1


def test_o4_jobless_scan_inside_grace_period_is_not_touched(workspace):
    """The grace period protects the scan-then-job creation window: a
    jobless scan created moments ago stays queued, even with no job."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    scan_id = _make_scan(client, tmp_path, offline=True)
    factory = app.state.session_factory
    with factory() as db:
        job = db.scalars(select(Job).where(Job.kind == "sbom_scan")).one()
        db.delete(job)
        db.commit()
    assert Worker(factory, settings).claim() is None
    with factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "queued"
        assert scan.finished_at is None


def test_o4_fresh_queued_scan_with_live_job_is_not_touched(workspace):
    """A queued scan whose job is live (queued, then claimed to running)
    is never touched by either sweep."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    scan_id = _make_scan(client, tmp_path, offline=True)
    factory = app.state.session_factory
    assert Worker(factory, settings).claim() is not None
    with factory() as db:
        scan = db.get(SbomScan, scan_id)
        assert scan.status == "queued"
        assert scan.finished_at is None


# --------------------------------------------------------------------------
# O2 — exceptions inside the ConnectionError fallback handler
# --------------------------------------------------------------------------

def test_o2_cache_read_failure_in_osv_fallback_fails_scan(workspace, monkeypatch):
    """O2 repro (r4 review): fetcher raises ConnectionError while the
    stubbed _cached_for raises — the scan must end failed, never escape
    with the scan left queued."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    scan_id = _make_scan(client, tmp_path)
    monkeypatch.setattr(service_module, "_cached_for", _cache_read_boom)

    def _boom_fetcher(payload):
        raise ConnectionError("OSV unreachable in test")

    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=_boom_fetcher, settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "failed", scan
    assert scan["finished_at"] is not None
    # The API serializer has no `error` field — the error lives on the
    # DB row (same note as the r4 review's S1d probe).
    with app.state.session_factory() as db:
        assert "cache read boom" in (db.get(SbomScan, scan_id).error or "")


def test_o2_cache_read_failure_in_offline_scan_fails_scan(workspace, monkeypatch):
    """Same failure mode on the offline branch, which reads the cache
    with no live fetch at all: a failing cache read ends the scan
    failed, never escapes."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    scan_id = _make_scan(client, tmp_path, offline=True)
    monkeypatch.setattr(service_module, "_cached_for", _cache_read_boom)
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   offline=True, settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "failed", scan
    assert scan["finished_at"] is not None


def test_o2_refresh_advisories_cache_read_failure_is_connection_error(workspace, monkeypatch):
    """refresh_advisories: a failing cache read degrades to the same
    terminal handling as the primary failure — ConnectionError, never a
    raw DB error leaking the caller's contract. Both the live-fallback
    path and the offline path."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(service_module, "_cached_for", _cache_read_boom)

    def _boom_fetcher(payload):
        raise ConnectionError("OSV unreachable in test")

    with pytest.raises(ConnectionError, match="Advisory cache unavailable"):
        refresh_advisories(app.state.session_factory, [REQUESTS],
                           fetcher=_boom_fetcher)
    with pytest.raises(ConnectionError, match="Advisory cache unavailable"):
        refresh_advisories(app.state.session_factory, [REQUESTS], offline=True)


# --------------------------------------------------------------------------
# T1 — advisory-cache upsert race
# --------------------------------------------------------------------------

_T1_FINDING = {"advisory_id": "GHSA-T1-1", "ecosystem": "PyPI",
              "component_name": "requests", "component_version": "2.28.0",
              "severity": "high", "summary": "v1"}


def test_t1_upsert_updates_existing_row(workspace):
    """Single-threaded behaviour is unchanged: a re-found advisory
    updates the cached payload and fetched_at in place, never a second
    row."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory = app.state.session_factory
    with factory() as db:
        _upsert_advisory_cache(db, _T1_FINDING, 1000.0)
        db.commit()
    with factory() as db:
        _upsert_advisory_cache(db, {**_T1_FINDING, "summary": "v2"}, 2000.0)
        db.commit()
    with factory() as db:
        rows = db.scalars(select(AdvisoryCache)).all()
        assert len(rows) == 1
        assert rows[0].payload["summary"] == "v2"
        assert rows[0].fetched_at == 2000.0


def test_t1_concurrent_upserts_never_raise_integrity_error(workspace):
    """T1 repro shape (r4 review: 29 IntegrityErrors in 40 two-thread
    rounds on select-then-insert): two threads upserting the same
    advisory at once, 25 rounds, must never raise and must leave
    exactly one row per round. Each round uses a fresh advisory id so
    every round is a genuine insert race — once a row exists the old
    code takes the update path and the race hides."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory = app.state.session_factory
    errors = []

    def writer(barrier, round_no):
        try:
            barrier.wait(timeout=30)
            with factory() as db:
                _upsert_advisory_cache(
                    db, {**_T1_FINDING, "advisory_id": f"GHSA-T1-{round_no}",
                         "summary": f"round-{round_no}"}, float(round_no))
                db.commit()
        except Exception as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    for round_no in range(25):
        barrier = threading.Barrier(2)
        threads = [threading.Thread(target=writer, args=(barrier, round_no))
                   for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive()
    assert errors == []
    with factory() as db:
        rows = db.scalars(select(AdvisoryCache)).all()
        assert len(rows) == 25


def test_t1_postgres_upsert_statement_compiles():
    """No live Postgres exists in this VM, so the Postgres branch is
    verified by compilation: the statement must carry ON CONFLICT
    against the named unique constraint. Unknown dialects stay on the
    old select-then-insert via ValueError."""
    from sqlalchemy.dialects import postgresql, sqlite

    pg = _advisory_cache_upsert_stmt("postgresql", _T1_FINDING, 123.0)
    pg_sql = str(pg.compile(dialect=postgresql.dialect()))
    assert "ON CONFLICT" in pg_sql
    assert "uq_advisory_cache_entry" in pg_sql
    lite = _advisory_cache_upsert_stmt("sqlite", _T1_FINDING, 123.0)
    lite_sql = str(lite.compile(dialect=sqlite.dialect()))
    assert "ON CONFLICT" in lite_sql
    with pytest.raises(ValueError):
        _advisory_cache_upsert_stmt("oracle", _T1_FINDING, 123.0)


# --------------------------------------------------------------------------
# T2 — S2 guard sits after dedupe
# --------------------------------------------------------------------------

def _t2_payload(second_summary):
    return {"results": [{"vulns": [
        {"id": "GHSA-T2-1",
         "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"}}],
         "summary": "first copy"},
        {"id": "GHSA-T2-1",
         "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"}}],
         "summary": second_summary}]}]}


def test_t2_duplicate_malformed_copy_raises():
    """T2: a duplicate advisory whose second copy carries a malformed
    (non-string) summary must raise like a single malformed copy —
    the guard now runs before dedupe, so the malformed copy is no
    longer silently skipped."""
    with pytest.raises(ConnectionError, match="malformed"):
        sbom_module.osv_findings(_t2_payload(12345), [REQUESTS])


def test_t2_duplicate_wellformed_copy_dedupes_to_one_finding():
    """Control: a duplicate advisory with two well-formed copies is
    still one finding — the guard-before-dedupe move changes nothing
    for clean data."""
    findings = sbom_module.osv_findings(_t2_payload("second copy"), [REQUESTS])
    assert [f["advisory_id"] for f in findings] == ["GHSA-T2-1"]


def test_t2_duplicate_malformed_copy_scan_ends_unknown(workspace, monkeypatch):
    """End to end: the malformed duplicate copy fails the scan closed
    (unknown via the cache fallback), never failed and never queued."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    root = tmp_path / "t2-project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user",
                   fetcher=lambda payload: _t2_payload(12345),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["finished_at"] is not None


# --------------------------------------------------------------------------
# RemoteDisconnected (V1, Step 1 fix) — scan end to end
# --------------------------------------------------------------------------

def test_remote_disconnected_scan_ends_unknown_with_cached_findings(workspace, monkeypatch):
    """Re-verification live proof, end to end: the advisory cache is
    seeded, then the connection drops mid-response (RemoteDisconnected
    from handle.read()). The scan must end unknown with finished_at
    set and the cached finding — never propagated, never queued, never
    reported clean."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))
    requests_231 = {"name": "requests", "version": "2.31.0", "ecosystem": "PyPI",
                    "purl": "pkg:pypi/requests@2.31.0", "digest": None}
    findings, _fetched_at, stale = refresh_advisories(
        app.state.session_factory, [requests_231],
        fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
        detail_fetcher=detail_fetcher_factory())
    assert stale is False
    assert [f["advisory_id"] for f in findings] == ["GHSA-9hjg-9r4m-mvj7"]
    scan_id = _make_scan(client, tmp_path)
    monkeypatch.setattr(sbom_module.urllib.request, "urlopen", _drop_connection)
    _run_sbom_scan(app.state.session_factory, scan_id, "test-user", settings=settings, secret=settings.secret)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown", scan
    assert scan["finished_at"] is not None
    assert scan["finding_count"] == 1
