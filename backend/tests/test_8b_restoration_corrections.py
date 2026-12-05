"""Task 8B — correction tests for the two confirmed Task 8 defects.

Defect 1 (medium): a restored link did not survive the next rescan —
the rescan-completion supersede step superseded the restored row
because the B8 provenance refresh never touched it (the v0 key is
skipped-invalidated). Fix: `_refresh_restored_edge_provenance` in the
scan-completion path, before the supersede step.

Defect 2 (minor): concurrent restores wrote one
``relationship.restored`` audit row per caller instead of one per
actual restoration. Fix: the restore write is a plain INSERT against
``uq_domain_relationship`` inside a per-edge savepoint; a unique
violation means another restorer won and writes no audit row.

New tests only; no existing test is changed. All tests run against
the dev working tree only; no frozen tree is touched.
"""
import threading
from multiprocessing import get_context

import pytest
from sqlalchemy import select

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import _run_sbom_scan
from backend.app.database import Audit, DomainRelationship, Job
from backend.app.relationships import (
    invalidate_edges_by_evidence, restore_invalidated_edges)
from backend.tests.gate_helpers import drain, login_as, sign_in, workspace
from backend.tests.test_data_collection_g2_osv_correctness import (
    detail_fetcher_factory, minimal_batch)
from backend.tests.test_worker_b_nf1_nf3_nf4_restoration import (
    ADVISORY, _g2_invalidated_scan, _user_id)


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


COMPONENT = "pkg:pypi/requests@2.28.0"
AFFECTS = {"source_type": "ADVISORY", "source_id": ADVISORY,
           "rel_type": "AFFECTS", "target_type": "COMPONENT",
           "target_id": COMPONENT}


def _rows(factory):
    with factory() as db:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY,
            DomainRelationship.rel_type == "AFFECTS")).all()
        return [(r.source_version, r.status, r.evidence_id,
                 r.invalidation_reason) for r in rows]


def _audit_count(factory, action):
    with factory() as db:
        return len(db.scalars(select(Audit).where(Audit.action == action)).all())


def _rescan_with(client, app, user_id, scan1, findings):
    """Owner rescan run directly with a mocked fetcher (deterministic:
    the same _run_sbom_scan completion the worker calls). Returns the
    new scan id. The queued job row is removed afterwards so no later
    drain re-runs the scan (same hygiene as the Task 8 setup)."""
    rescan = client.post(f"/api/sbom-scans/{scan1}/rescan")
    assert rescan.status_code == 201, rescan.text
    scan_id = rescan.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, user_id,
                   fetcher=lambda payload: minimal_batch(findings),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=app.state.settings, secret=app.state.settings.secret)
    with app.state.session_factory() as db:
        for job in db.scalars(select(Job).where(
                Job.kind == "sbom_scan", Job.status == "queued")).all():
            db.delete(job)
        db.commit()
    return scan_id


def _restore_setup(client, app, tmp_path):
    """Invalidated v0 + owner restoration to v1. Returns
    (user_id, scan1, scan2)."""
    user_id, release_dir, scan1 = _g2_invalidated_scan(client, app, tmp_path)
    factory = app.state.session_factory
    with factory() as db:
        for job in db.scalars(select(Job).where(
                Job.kind == "sbom_scan", Job.status == "queued")).all():
            db.delete(job)
        db.commit()
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    scan2 = _rescan_with(client, app, user_id, scan1, [ADVISORY])
    assert _rows(factory) == [(0, "invalidated", scan1, "g2_requalification"),
                              (1, "active", scan2, None)], _rows(factory)
    assert _audit_count(factory, "relationship.restored") == 1
    return user_id, scan1, scan2


def test_8b_restored_link_survives_five_rescans(workspace, tmp_path):
    """Defect 1: five consecutive rescans with unchanged supporting
    evidence must leave the restored v1 row active, its evidence
    refreshed to the latest scan, with no new version and no extra
    restoration audit row. Before the fix the second rescan
    superseded v1 (no active row) and the third re-restored it at v2."""
    client, app, settings, tmp_path = workspace
    user_id, scan1, scan2 = _restore_setup(client, app, tmp_path)
    factory = app.state.session_factory
    latest = scan2
    for i in range(1, 6):
        latest = _rescan_with(client, app, user_id, scan1, [ADVISORY])
        assert _rows(factory) == [
            (0, "invalidated", scan1, "g2_requalification"),
            (1, "active", latest, None)], (
            "rescan %d/5: %s" % (i, _rows(factory)))
        assert _audit_count(factory, "relationship.restored") == 1, (
            "rescan %d/5 wrote an extra restoration audit row" % i)
        with factory() as db:
            active = db.scalars(select(DomainRelationship).where(
                DomainRelationship.source_id == ADVISORY,
                DomainRelationship.rel_type == "AFFECTS",
                DomainRelationship.status == "active")).all()
        assert len(active) == 1 and active[0].source_version == 1
        assert active[0].producer_ref == latest
        assert active[0].evidence_kind == "sbom_scan"


def test_8b_rescan_with_removed_evidence_supersedes_restored_link(workspace, tmp_path):
    """Defect 1, other side of the pin: a rescan that genuinely stops
    verifying the link MUST still supersede the restored row — the
    refresh only fires for edges the scan re-verified."""
    client, app, settings, tmp_path = workspace
    user_id, scan1, scan2 = _restore_setup(client, app, tmp_path)
    factory = app.state.session_factory
    _rescan_with(client, app, user_id, scan1, [])
    assert _rows(factory) == [
        (0, "invalidated", scan1, "g2_requalification"),
        (1, "superseded", scan2, "superseded_by_new_scan")], _rows(factory)
    assert _audit_count(factory, "relationship.restored") == 1


def test_8b_restoration_after_evidence_returns(workspace, tmp_path):
    """Defect 1, return leg: after a justified supersede, a rescan
    that re-verifies the link brings it back live. The write
    addresses the v0 key (invalidated, so skipped); the superseded v1
    row lives under a different key, so the link returns through the
    versioned-restoration path as a new v2 row with one restoration
    audit row — one row per actual restoration."""
    client, app, settings, tmp_path = workspace
    user_id, scan1, scan2 = _restore_setup(client, app, tmp_path)
    factory = app.state.session_factory
    _rescan_with(client, app, user_id, scan1, [])
    assert _rows(factory)[1][1] == "superseded"
    returned = _rescan_with(client, app, user_id, scan1, [ADVISORY])
    assert _rows(factory) == [
        (0, "invalidated", scan1, "g2_requalification"),
        (1, "superseded", scan2, "superseded_by_new_scan"),
        (2, "active", returned, None)], _rows(factory)
    assert _audit_count(factory, "relationship.restored") == 2


def test_8b_concurrent_restores_threads_one_audit_row(workspace, tmp_path):
    """Defect 2 (threads): two simultaneous graph-layer restores of
    the same invalidated link yield exactly one active row and
    exactly one new ``relationship.restored`` audit row."""
    client, app, settings, tmp_path = workspace
    user_id, scan1, scan2 = _restore_setup(client, app, tmp_path)
    factory = app.state.session_factory
    with factory() as db:
        invalidate_edges_by_evidence(
            db, evidence_ids=[scan2], reason="t8b_test_setup",
            invalidated_by=user_id)
        db.commit()
    assert [r for r in _rows(factory) if r[1] == "active"] == []
    restored_before = _audit_count(factory, "relationship.restored")
    errors = []

    def restore_thread():
        try:
            with factory() as db:
                restore_invalidated_edges(
                    db, producer="scan_completion", producer_ref=scan2,
                    evidence_id=scan2, evidence_kind="sbom_scan",
                    edges=[dict(AFFECTS)], actor=user_id,
                    reason="t8b_concurrent_probe")
                db.commit()
        except Exception as exc:  # noqa: BLE001 - record, do not crash the test
            errors.append(repr(exc))

    threads = [threading.Thread(target=restore_thread) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [], errors
    rows = _rows(factory)
    assert len([r for r in rows if r[1] == "active"]) == 1, rows
    assert _audit_count(factory, "relationship.restored") == restored_before + 1, (
        "restored rows: %s -> %s" % (restored_before,
                                     _audit_count(factory, "relationship.restored")))


def _restore_child(db_url, barrier, queue, evidence_id, actor):
    """Independent-process restorer for
    test_8b_concurrent_restores_processes_one_audit_row: own engine,
    own session, same evidence and actor as its sibling."""
    try:
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        engine = create_engine(db_url)
        child_factory = sessionmaker(bind=engine, expire_on_commit=False)
        barrier.wait(timeout=30)
        with child_factory() as db:
            out = restore_invalidated_edges(
                db, producer="scan_completion", producer_ref=evidence_id,
                evidence_id=evidence_id, evidence_kind="sbom_scan",
                edges=[dict(AFFECTS)], actor=actor,
                reason="t8b_process_probe")
            db.commit()
        queue.put({"restored": out, "error": None})
    except Exception as exc:  # noqa: BLE001 - record, do not crash the test
        try:
            queue.put({"restored": [], "error": repr(exc)})
        except Exception:
            pass


def test_8b_concurrent_restores_processes_one_audit_row(workspace, tmp_path):
    """Defect 2 (processes): the brief requires concurrency across
    independent processes, which no threading lock can serialize.
    Two forked processes restoring the same invalidated link must
    yield exactly one active row and exactly one new
    ``relationship.restored`` audit row — the unique constraint, not
    a lock, is the arbiter."""
    client, app, settings, tmp_path = workspace
    user_id, scan1, scan2 = _restore_setup(client, app, tmp_path)
    factory = app.state.session_factory
    with factory() as db:
        invalidate_edges_by_evidence(
            db, evidence_ids=[scan2], reason="t8b_test_setup",
            invalidated_by=user_id)
        db.commit()
    assert [r for r in _rows(factory) if r[1] == "active"] == []
    restored_before = _audit_count(factory, "relationship.restored")
    ctx = get_context("fork")
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()
    procs = [ctx.Process(target=_restore_child,
                         args=(settings.database_url, barrier, queue, scan2, user_id))
             for _ in range(2)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=60)
    assert all(p.exitcode == 0 for p in procs), [p.exitcode for p in procs]
    results = []
    while not queue.empty():
        results.append(queue.get())
    assert len(results) == 2, results
    assert all(r["error"] is None for r in results), results
    assert sum(1 for r in results if r["restored"]) == 1, results
    rows = _rows(factory)
    assert len([r for r in rows if r[1] == "active"]) == 1, rows
    assert _audit_count(factory, "relationship.restored") == restored_before + 1, (
        "restored rows: %s -> %s" % (restored_before,
                                     _audit_count(factory, "relationship.restored")))
