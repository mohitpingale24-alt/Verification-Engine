"""Worker B — consolidated fix round (round-2 review).

NF1 (B7 silent-skip), NF3 (B5 TOCTOU guard), NF4 (HAS_SCAN supersede),
§5a (versioned restoration of invalidated edges). All tests run against
the dev working tree only; no frozen tree is touched.
"""
import multiprocessing as mp
import os
import threading
from unittest import mock

import pytest
from sqlalchemy import Insert, select
from sqlalchemy.orm import Session

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import (
    _propagate_refreshed_findings, _queue_reassessment_detailed, _run_sbom_scan,
    queue_reassessment, requalify_osv_scans)
from backend.app.database import (
    Analysis, Audit, DomainRelationship, Job, SbomScan, User, make_database)
from backend.app.relationships import (
    invalidate_edges_by_evidence, restore_invalidated_edges,
    write_relationships)
from backend.tests.gate_helpers import (
    add_collaborator, drain, login_as, make_source, sign_in, sync_and_drain,
    workspace)
from backend.tests.test_data_collection_g3_reassessment import create_contract
from backend.tests.test_data_collection_g2_osv_correctness import (
    detail_fetcher_factory, minimal_batch)
from backend.tests.test_step2a_invalidation_requalify import (
    B7_BOUNDS, _cloud_with_release, _make_analysis, _scan_with_finding)
from backend.tests.test_step2a_relationships import _factory_user, _seed_run


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


ADVISORY = "GHSA-9hjg-9r4m-mvj7"


def _user_id(app):
    with app.state.session_factory() as db:
        return db.scalars(select(User)).first().id


def _release_setup(client, app, tmp_path, with_analysis=True):
    """Cloud inventory with a release artifact + contract (+ analysis)."""
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    path = _cloud_with_release(tmp_path, str(release_dir))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    contract = create_contract(client, run["inventory_id"])
    analysis_id = None
    if with_analysis:
        analysis_id = _make_analysis(app.state.session_factory, _user_id(app),
                                     contract["id"], run["inventory_id"],
                                     bounds=B7_BOUNDS)
    return str(release_dir), analysis_id


def _reassessment_jobs(factory, analysis_id=None):
    """Reassessment job params, materialized INSIDE the session.

    Job.params is a deferred JSON column: reading it after the session
    closes raises DetachedInstanceError (expire_on_commit=False
    factory) — the same fresh-session trap the NF3 fix documents, so
    the params are copied to plain dicts before the session closes.
    Returns a list of {"id", "params"} dicts."""
    with factory() as db:
        jobs = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        out = [{"id": j.id, "params": dict(j.params or {})} for j in jobs]
    if analysis_id is None:
        return out
    return [j for j in out if j["params"].get("analysis_id") == analysis_id]


def _latest_reassessment_audit(factory):
    with factory() as db:
        rows = db.scalars(select(Audit).where(
            Audit.action == "advisory.refresh.reassessments")).all()
    assert rows, "no advisory.refresh.reassessments audit row was written"
    return rows[-1].details or {}


def test_nf1_preflagged_analysis_gets_reassessment_on_refresh(workspace, tmp_path, monkeypatch):
    """NF1 (round-2 review §4): the common production sequence.

    Scan completes WITH findings -> the dependent analysis is flagged
    stale at scan completion and NO reassessment is queued (scan
    completion never queues). A later vuln-intel refresh surfacing the
    same finding must then queue EXACTLY ONE reassessment for that
    already-flagged analysis — before the fix it queued zero jobs and
    wrote zero audit rows. Live path (real vuln-intel sync + drain),
    not the offline-scan sequence the B7 test used.
    """
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    assert client.get(f"/api/sbom-scans/{scan_id}").json()["finding_count"] == 1
    flagged = client.get(f"/api/analyses/{analysis_id}").json()
    assert flagged["summary"]["reassessment_needed"] is True
    assert flagged["summary"]["stale_as_of_run_id"] == scan_id
    assert _reassessment_jobs(factory) == [], (
        "scan completion must flag without queueing a reassessment")
    from backend.app.data_collection import sbom as sbom_module
    monkeypatch.setattr(sbom_module, "osv_query", lambda components, **kwargs: (
        [{"advisory_id": ADVISORY, "component_name": "requests",
          "component_version": "2.28.0", "severity": "high", "fixed_version": "2.32.4",
          "summary": "stub", "ecosystem": "PyPI", "payload": {}}], 1700000000.0, False))
    vuln = make_source(client, "vuln_intel", "Vuln intel")
    vrun = sync_and_drain(client, app, vuln["id"])
    assert vrun["status"] == "succeeded", vrun
    jobs = _reassessment_jobs(factory, analysis_id)
    assert len(jobs) == 1, (
        f"refresh after a scan-with-findings must queue exactly 1 reassessment "
        f"for the pre-flagged analysis, got {len(jobs)}")
    assert jobs[0]["params"]["advisory_id"] == ADVISORY
    details = _latest_reassessment_audit(factory)
    assert details.get("queued") == [analysis_id], details
    assert details.get("already_flagged") == [analysis_id], details
    # Second identical refresh: no duplicate for the original analysis.
    # (The fresh analysis row created by draining the first reassessment
    # gets its own single job — total 2, still one per analysis, as in
    # the B7 live test.)
    vrun2 = sync_and_drain(client, app, vuln["id"])
    assert vrun2["status"] == "succeeded", vrun2
    assert len(_reassessment_jobs(factory)) == 2, (
        "second refresh must not duplicate a reassessment for one analysis")
    assert len(_reassessment_jobs(factory, analysis_id)) == 1, (
        "second identical refresh queued a duplicate for the original analysis")


def test_nf1_audit_written_when_nothing_new_queued(workspace, tmp_path):
    """NF1 audit rule: the advisory.refresh.reassessments row must be
    written even when nothing is queued, with the reason recorded.
    Here the pre-flagged analysis already has a queued reassessment,
    so the refresh queues nothing new — but the disposition must still
    be audited (before the fix, no row was written at all)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    assert client.get(f"/api/analyses/{analysis_id}").json()["summary"][
        "reassessment_needed"] is True
    existing = queue_reassessment(factory, analysis_id, ADVISORY, "",
                                  trigger_chain=[f"advisory_refresh:{scan_id}"],
                                  user_id=user_id)
    assert existing is not None
    finding = {"advisory_id": ADVISORY, "component_name": "requests",
               "component_version": "2.28.0", "severity": "high",
               "fixed_version": "2.32.4", "summary": "stub",
               "ecosystem": "PyPI", "payload": {}}
    _propagate_refreshed_findings(factory, [finding], user_id=user_id)
    assert len(_reassessment_jobs(factory)) == 1, (
        "refresh must not queue a duplicate while one is already queued")
    details = _latest_reassessment_audit(factory)
    assert details.get("queued") == [], details
    assert details.get("already_queued") == [analysis_id], details
    assert details.get("already_flagged") == [analysis_id], details
    assert "already has a queued/running" in details.get("reason_nothing_queued", ""), details


def test_nf3_concurrent_invalidation_cannot_resurrect(workspace):
    """NF3 (round-2 review §4): TOCTOU resurrection window.

    Deterministically reproduces the race: the writer's pre-select
    sees the edge active, a concurrent invalidation lands before the
    upsert executes (injected by patching Session.execute so the
    invalidation runs first, from a separate session), and the upsert
    must then be a no-op — the row stays invalidated with its reason
    and original evidence, and the re-write returns []. Without the
    WHERE guard the upsert would clear the invalidation and resurrect
    the row. State is verified in fresh sessions throughout (the
    factory uses expire_on_commit=False — see the fresh-session rule
    in write_relationships).
    """
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _source_id, run_id = _seed_run(factory, user_id)
    with factory() as db:
        from backend.app.database import AdvisoryCache, SbomComponent
        scan1 = SbomScan(target="/proj", tool="osv", status="completed",
                         advisory_stale=False, created_by=user_id)
        scan2 = SbomScan(target="/proj", tool="osv", status="completed",
                         advisory_stale=False, created_by=user_id)
        db.add(scan1)
        db.add(scan2)
        db.flush()
        db.add(SbomComponent(scan_id=scan1.id, name="requests", version="2.28.0",
                             ecosystem="PyPI", purl="pkg:pypi/requests@2.28.0"))
        db.add(AdvisoryCache(advisory_id=ADVISORY, ecosystem="PyPI",
                             package="requests", version="2.28.0", payload={}))
        db.commit()
        scan1_id, scan2_id = scan1.id, scan2.id
    edge = {"source_type": "ADVISORY", "source_id": ADVISORY,
            "rel_type": "AFFECTS", "target_type": "COMPONENT",
            "target_id": "pkg:pypi/requests@2.28.0"}
    with factory() as db:
        written = write_relationships(db, producer="scan_completion", producer_ref=scan1_id,
                                      evidence_id=scan1_id, evidence_kind="sbom_scan",
                                      edges=[edge], actor=user_id)
        assert len(written) == 1
        db.commit()
    orig_execute = Session.execute
    fired = {"done": False}

    def _execute(self, statement, *args, **kwargs):
        if (not fired["done"] and isinstance(statement, Insert)
                and getattr(statement, "table", None) is not None
                and statement.table.name == "domain_relationships"):
            fired["done"] = True
            # Concurrent invalidation lands AFTER the pre-select
            # (which already saw the row active) and BEFORE the upsert.
            with factory() as other:
                invalidate_edges_by_evidence(
                    other, evidence_ids=[scan1_id], reason="g2_requalification",
                    invalidated_by="requalification")
                other.commit()
        return orig_execute(self, statement, *args, **kwargs)

    with factory() as db:
        with mock.patch.object(Session, "execute", _execute):
            written = write_relationships(
                db, producer="scan_completion", producer_ref=scan2_id,
                evidence_id=scan2_id, evidence_kind="sbom_scan",
                edges=[edge], actor=user_id)
        assert fired["done"], "the TOCTOU injection never fired"
        assert written == [], (
            "guarded upsert must not claim a write for an invalidated row")
        audit_rows = db.scalars(select(Audit).where(
            Audit.action == "relationship.written")).all()
        assert (audit_rows[-1].details or {}).get("skipped_invalidated") == 1, (
            audit_rows[-1].details if audit_rows else None)
        db.commit()
    with factory() as db:
        row = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY)).one()
        assert row.status == "invalidated", "upsert resurrected an invalidated row"
        assert row.invalidation_reason == "g2_requalification"
        assert row.invalidated_at is not None
        assert row.evidence_id == scan1_id, "upsert refreshed evidence on an invalidated row"


def test_nf4_rescan_supersedes_prior_has_scan(workspace, tmp_path):
    """NF4 (round-2 review §4): prior scans' HAS_SCAN edges must not
    stay active after a rescan — the rescan-completion supersede set
    now includes HAS_SCAN alongside CONTAINS/AFFECTS, so an impact
    query lists only the latest scan for a release."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir, _ = _release_setup(client, app, tmp_path, with_analysis=False)
    scan1 = _scan_with_finding(client, app, user_id, release_dir)
    has_scan = client.get("/api/relationships",
                          params={"rel_type": "HAS_SCAN"}).json()["items"]
    assert len(has_scan) == 1 and has_scan[0]["target"]["id"] == scan1
    assert has_scan[0]["status"] == "active"
    scan2 = _scan_with_finding(client, app, user_id, release_dir)
    assert scan2 != scan1
    has_scan = client.get("/api/relationships",
                          params={"rel_type": "HAS_SCAN", "limit": 500}).json()["items"]
    assert len(has_scan) == 2, has_scan
    by_scan = {e["target"]["id"]: e["status"] for e in has_scan}
    assert by_scan == {scan1: "superseded", scan2: "active"}, by_scan
    assert next(e for e in has_scan
                if e["target"]["id"] == scan1)["invalidation_reason"] == "superseded_by_new_scan"


def _g2_invalidated_scan(client, app, tmp_path):
    """S1 scan with one finding, then g2 requalification invalidates
    its edges. Returns (user_id, release_dir, scan1_id)."""
    sign_in(client)
    user_id = _user_id(app)
    release_dir, _ = _release_setup(client, app, tmp_path, with_analysis=False)
    scan1 = _scan_with_finding(client, app, user_id, release_dir)
    assert client.get(f"/api/sbom-scans/{scan1}").json()["status"] == "completed"
    requalified = requalify_osv_scans(app.state.session_factory, user_id)
    assert scan1 in requalified
    invalidated = client.get("/api/relationships",
                             params={"rel_type": "AFFECTS",
                                     "status": "invalidated"}).json()["items"]
    assert len(invalidated) == 1, invalidated
    assert invalidated[0]["invalidation_reason"] == "g2_requalification"
    return user_id, release_dir, scan1


def test_s5a_g2_requalify_rescan_restores_link(workspace, tmp_path):
    """§5a (round-2 review §5a): g2 requalification invalidates a
    scan's AFFECTS edge; an owner rescan with the fixed correlator
    re-verifying the same advisory->component link restores it as a
    NEW row under a bumped source_version — the old invalidated row
    is preserved as history, never resurrected. No migration was
    needed: the unique key already includes source_version."""
    client, app, settings, tmp_path = workspace
    user_id, release_dir, scan1 = _g2_invalidated_scan(client, app, tmp_path)
    factory = app.state.session_factory
    scan2 = _scan_with_finding(client, app, user_id, release_dir)
    assert scan2 != scan1
    assert client.get(f"/api/sbom-scans/{scan2}").json()["finding_count"] == 1
    with factory() as db:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY,
            DomainRelationship.rel_type == "AFFECTS")).all()
        assert len(rows) == 2, [(r.source_version, r.status, r.evidence_id) for r in rows]
        old, new = sorted(rows, key=lambda r: r.source_version)
        assert old.source_version == 0 and old.status == "invalidated"
        assert old.evidence_id == scan1
        assert old.invalidation_reason == "g2_requalification"
        assert old.invalidated_at is not None
        assert new.source_version == 1 and new.status == "active"
        assert new.evidence_id == scan2
        assert new.invalidation_reason is None
        restored_rows = db.scalars(select(Audit).where(
            Audit.action == "relationship.restored")).all()
        assert restored_rows, "no relationship.restored audit row"
        details = restored_rows[-1].details or {}
        assert details.get("old_source_version") == 0, details
        assert details.get("new_source_version") == 1, details
        assert details.get("old_invalidation_reason") == "g2_requalification", details
    active = client.get("/api/relationships",
                        params={"rel_type": "AFFECTS", "status": "active"}).json()["items"]
    assert len(active) == 1 and active[0]["evidence_id"] == scan2, active
    assert active[0]["source_version"] == 1
    # One-way invalidation still holds: an identical re-write of the
    # invalidated v0 key (same evidence, same edge) returns [] and
    # changes nothing.
    with factory() as db:
        written = write_relationships(
            db, producer="scan_completion", producer_ref=scan1,
            evidence_id=scan1, evidence_kind="sbom_scan",
            edges=[{"source_type": "ADVISORY", "source_id": ADVISORY,
                    "rel_type": "AFFECTS", "target_type": "COMPONENT",
                    "target_id": "pkg:pypi/requests@2.28.0"}],
            actor=user_id)
        assert written == []
        db.commit()
    with factory() as db:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY,
            DomainRelationship.rel_type == "AFFECTS")).all()
        assert len(rows) == 2, "identical re-write created or removed a row"
        assert sorted(r.status for r in rows) == ["active", "invalidated"]


def test_s5a_collaborator_rescan_forbidden_owner_rescan_restores(workspace, tmp_path):
    """§5a, reworked for the Task 4C owner-only scan policy (Task 4D.2B;
    matrix rows 7.1/7.2): scan creation and manual rescanning are
    owner-only, so the pre-4C scenario — a collaborator triggering a
    rescan through the API — no longer exists. What this pins instead:
    (1) a collaborator rescan attempt is refused at the endpoint gate
    (403 + exactly one authz.denied row), creates no scan row or job,
    and leaves the invalidated edge untouched; (2) the graph-layer
    restore gate still refuses a non-owner actor, audited
    (relationship.restore.refused); (3) an owner rescan restores the
    link as a NEW v1 row, the v0 row preserved as history.
    Supersedes test_s5a_collaborator_rescan_does_not_restore, whose
    setup (collaborator creates the rescan via POST /api/sbom-scans)
    the 4C gate now forbids."""
    client, app, settings, tmp_path = workspace
    user_id, release_dir, scan1 = _g2_invalidated_scan(client, app, tmp_path)
    factory = app.state.session_factory
    add_collaborator(client, "collab@example.test")
    with factory() as db:
        collab_id = db.scalars(select(User).where(
            User.email == "collab@example.test")).one().id
    assert collab_id != user_id
    # (1) Collaborator rescan attempt: refused at the endpoint gate.
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    with factory() as db:
        scans_before = len(db.scalars(select(SbomScan)).all())
        jobs_before = len(db.scalars(select(Job).where(
            Job.kind == "sbom_scan")).all())
    result = client.post(f"/api/sbom-scans/{scan1}/rescan")
    assert result.status_code == 403, result.text
    with factory() as db:
        assert len(db.scalars(select(SbomScan)).all()) == scans_before
        assert len(db.scalars(select(Job).where(
            Job.kind == "sbom_scan")).all()) == jobs_before
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY,
            DomainRelationship.rel_type == "AFFECTS")).all()
        assert len(rows) == 1, [(r.source_version, r.status) for r in rows]
        assert rows[0].status == "invalidated"
        assert rows[0].source_version == 0
        assert db.scalars(select(Audit).where(
            Audit.action == "relationship.restored")).all() == []
        assert db.scalars(select(Audit).where(
            Audit.action == "relationship.restore.refused")).all() == []
        denied = db.scalars(select(Audit).where(
            Audit.action == "authz.denied",
            Audit.target_id == scan1)).all()
        assert len(denied) == 1, [(r.details) for r in denied]
        assert denied[0].details == {
            "route": "POST /api/sbom-scans/{record_id}/rescan",
            "role": "collaborator"}
    # Collaborator cannot create a scan either (Task 4C, pinned here
    # in context).
    result = client.post("/api/sbom-scans", json={"target": str(release_dir)})
    assert result.status_code == 403, result.text
    # (2) Graph-layer refusal, preserved: a non-owner actor restores
    # nothing, and the refusal is audited.
    with factory() as db:
        restored = restore_invalidated_edges(
            db, producer="scan_completion", producer_ref=scan1,
            evidence_id=scan1, evidence_kind="sbom_scan",
            edges=[{"source_type": "ADVISORY", "source_id": ADVISORY,
                    "rel_type": "AFFECTS", "target_type": "COMPONENT",
                    "target_id": "pkg:pypi/requests@2.28.0"}],
            actor=collab_id,
            reason="rescan_reverification_after_g2_requalification")
        assert restored == []
        db.commit()
    with factory() as db:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY,
            DomainRelationship.rel_type == "AFFECTS")).all()
        assert len(rows) == 1 and rows[0].status == "invalidated"
        refused = db.scalars(select(Audit).where(
            Audit.action == "relationship.restore.refused")).all()
        assert len(refused) == 1, [(r.details) for r in refused]
        assert "not the workspace owner" in (refused[-1].details or {}).get("reason", ""), (
            refused[-1].details)
    # (3) Owner rescan restores the link as a NEW row; v0 preserved.
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    rescan = client.post(f"/api/sbom-scans/{scan1}/rescan")
    assert rescan.status_code == 201, rescan.text
    scan2 = rescan.json()["id"]
    assert scan2 != scan1
    _run_sbom_scan(app.state.session_factory, scan2, user_id,
                   fetcher=lambda payload: minimal_batch([ADVISORY]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=app.state.settings, secret=app.state.settings.secret)
    assert client.get(f"/api/sbom-scans/{scan2}").json()["finding_count"] == 1
    with factory() as db:
        rows = db.scalars(select(DomainRelationship).where(
            DomainRelationship.source_id == ADVISORY,
            DomainRelationship.rel_type == "AFFECTS")).all()
        assert len(rows) == 2, [(r.source_version, r.status) for r in rows]
        old, new = sorted(rows, key=lambda r: r.source_version)
        assert old.source_version == 0 and old.status == "invalidated"
        assert old.evidence_id == scan1
        assert new.source_version == 1 and new.status == "active"
        assert new.evidence_id == scan2
        restored_rows = db.scalars(select(Audit).where(
            Audit.action == "relationship.restored")).all()
        assert restored_rows, "no relationship.restored audit row"
        details = restored_rows[-1].details or {}
        assert details.get("old_source_version") == 0, details
        assert details.get("new_source_version") == 1, details
        assert details.get("old_invalidation_reason") == "g2_requalification", details
    active = client.get("/api/relationships",
                        params={"rel_type": "AFFECTS", "status": "active"}).json()["items"]
    assert len(active) == 1 and active[0]["evidence_id"] == scan2, active
    assert active[0]["source_version"] == 1


def test_nf1_third_refresh_audit_records_completed_dedup(workspace, tmp_path):
    """Task 5 (NF1 verification), Defect 1: after a refresh + drain, a
    later identical refresh must NOT list the original analysis under
    "queued" — its reassessment already ran to completion, so the
    disposition is a dedup, recorded under "already_completed". Before
    the fix the audit row read queued == [fresh, original] while only
    the fresh job was new.
    """
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    finding = {"advisory_id": ADVISORY, "component_name": "requests",
               "component_version": "2.28.0", "severity": "high",
               "fixed_version": "2.32.4", "summary": "stub", "ecosystem": "PyPI",
               "payload": {"modified": "2026-01-01T00:00:00Z"}}
    _propagate_refreshed_findings(factory, [finding], user_id=user_id)
    assert len(_reassessment_jobs(factory, analysis_id)) == 1
    drain(app)  # reassessment -> fresh analysis job -> fresh analysis row
    with factory() as db:
        fresh_rows = [a for a in db.scalars(select(Analysis)).all()
                      if a.id != analysis_id]
    assert len(fresh_rows) == 1, "draining must produce exactly one fresh assessment row"
    fresh_id = fresh_rows[0].id
    _propagate_refreshed_findings(factory, [finding], user_id=user_id)
    assert len(_reassessment_jobs(factory)) == 2, "one reassessment per analysis"
    assert len(_reassessment_jobs(factory, analysis_id)) == 1
    assert len(_reassessment_jobs(factory, fresh_id)) == 1
    details = _latest_reassessment_audit(factory)
    assert details.get("queued") == [fresh_id], details
    assert details.get("already_completed") == [analysis_id], details
    assert details.get("already_flagged") == [analysis_id], details


def test_nf1_concurrent_refresh_queues_one_reassessment(workspace, tmp_path):
    """Task 5 (NF1 verification), Defect 2: two simultaneous refreshes
    of the same finding must queue exactly ONE reassessment job for the
    affected analysis, and the audit rows must record it once between
    them — one thread queues, the other records already_queued. Before
    the fix both threads queued, giving 2 jobs for one analysis.
    """
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    finding = {"advisory_id": ADVISORY, "component_name": "requests",
               "component_version": "2.28.0", "severity": "high",
               "fixed_version": "2.32.4", "summary": "stub", "ecosystem": "PyPI",
               "payload": {"modified": "2026-01-01T00:00:00Z"}}
    barrier = threading.Barrier(2)
    errors = []

    def _refresh():
        try:
            barrier.wait(timeout=10)
            _propagate_refreshed_findings(factory, [finding], user_id=user_id)
        except Exception as exc:  # noqa: BLE001 - recorded, asserted below
            errors.append(repr(exc))

    threads = [threading.Thread(target=_refresh) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == [], errors
    assert len(_reassessment_jobs(factory, analysis_id)) == 1, (
        "concurrent refreshes must queue exactly one reassessment per analysis")
    with factory() as db:
        rows = db.scalars(select(Audit).where(
            Audit.action == "advisory.refresh.reassessments")).all()
    queued_total = [a for row in rows
                    for a in (row.details or {}).get("queued", [])]
    assert queued_total == [analysis_id], (
        "the two audit rows must record the analysis as queued exactly "
        f"once between them: {queued_total}")


# --- Task 5B: cross-process children (module level: forked workers) ---
#
# Each child builds its OWN engine/factory against the same SQLite file
# (make_database) — that is the point: independent processes, independent
# connections. The parent's app/factory is inherited by fork but never
# touched by a child; children exit via os._exit so no parent cleanup
# runs in the child. Results travel back over a Pipe (synchronous send,
# no feeder thread to lose a message on _exit).

MP_VERSION = "2026-01-01T00:00:00Z"


def _mp_child_propagate(db_url, barrier, conn, analysis_id, user_id, finding):
    try:
        _, factory = make_database(db_url)
        barrier.wait(timeout=15)
        _propagate_refreshed_findings(factory, [finding], user_id=user_id)
        conn.send(("ok", None))
    except Exception as exc:  # noqa: BLE001 - returned, asserted by parent
        try:
            conn.send(("error", repr(exc)))
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
        os._exit(0)


def _mp_child_queue(db_url, barrier, conn, analysis_id, advisory_id, advisory_version):
    try:
        _, factory = make_database(db_url)
        barrier.wait(timeout=15)
        job_id = queue_reassessment(factory, analysis_id, advisory_id, advisory_version)
        conn.send(("ok", job_id))
    except Exception as exc:  # noqa: BLE001 - returned, asserted by parent
        try:
            conn.send(("error", repr(exc)))
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
        os._exit(0)


def _mp_run_pair(target, db_url, *args):
    """Fork two children against the same DB; return their (status, payload) pairs."""
    ctx = mp.get_context("fork")
    barrier = ctx.Barrier(2)
    parent_conns, procs = [], []
    for _ in range(2):
        parent_conn, child_conn = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=target, args=(db_url, barrier, child_conn, *args))
        proc.start()
        child_conn.close()
        parent_conns.append(parent_conn)
        procs.append(proc)
    results = [c.recv() for c in parent_conns]
    for proc in procs:
        proc.join(timeout=20)
    return results


def _mp_finding():
    return {"advisory_id": ADVISORY, "component_name": "requests",
            "component_version": "2.28.0", "severity": "high",
            "fixed_version": "2.32.4", "summary": "stub", "ecosystem": "PyPI",
            "payload": {"modified": MP_VERSION}}


def test_nf1_multiprocess_refresh_queues_one_reassessment(workspace, tmp_path):
    """Task 5B: two INDEPENDENT processes refreshing the same finding
    must queue exactly ONE reassessment job, and the two audit rows
    must record the analysis as queued exactly once between them.
    Before the fix both processes queued (2 jobs, queued twice) — the
    Task 5 RLock is process-local.
    """
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    results = _mp_run_pair(_mp_child_propagate,
                           f"sqlite:///{tmp_path / 'workspace.db'}",
                           analysis_id, user_id, _mp_finding())
    assert results == [("ok", None), ("ok", None)], results
    assert len(_reassessment_jobs(factory, analysis_id)) == 1, (
        "two processes must queue exactly one reassessment per analysis")
    with factory() as db:
        rows = db.scalars(select(Audit).where(
            Audit.action == "advisory.refresh.reassessments")).all()
    queued_total = [a for row in rows for a in (row.details or {}).get("queued", [])]
    assert queued_total == [analysis_id], (
        "the two audit rows must record the analysis as queued exactly "
        f"once between them: {queued_total}")


def test_nf1_multiprocess_queue_reassessment_dedup(workspace, tmp_path):
    """Task 5B: two INDEPENDENT processes calling queue_reassessment
    for the same triple must get the SAME job id — exactly one job row.
    Before the fix each process inserted its own (2 jobs, 2 ids)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    results = _mp_run_pair(_mp_child_queue,
                           f"sqlite:///{tmp_path / 'workspace.db'}",
                           analysis_id, ADVISORY, MP_VERSION)
    assert results[0][0] == "ok" and results[1][0] == "ok", results
    assert results[0][1] == results[1][1] and results[0][1] is not None, (
        f"both processes must receive the same job id: {results}")
    assert len(_reassessment_jobs(factory, analysis_id)) == 1


def test_nf1_detailed_queue_return_contract(workspace, tmp_path):
    """Task 5B: _queue_reassessment_detailed returns (job id, created,
    status) — created True on insert, created False with the existing
    job's status on dedup (queued here, succeeded below). _propagate's
    audit classification depends on this contract."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    job_id, created, status = _queue_reassessment_detailed(
        factory, analysis_id, ADVISORY, MP_VERSION, user_id=user_id)
    assert (created, status) == (True, "queued")
    assert job_id is not None
    job_id2, created2, status2 = _queue_reassessment_detailed(
        factory, analysis_id, ADVISORY, MP_VERSION, user_id=user_id)
    assert (job_id2, created2, status2) == (job_id, False, "queued")
    with factory() as db:
        job = db.get(Job, job_id)
        job.status = "succeeded"
        db.commit()
    job_id3, created3, status3 = _queue_reassessment_detailed(
        factory, analysis_id, ADVISORY, MP_VERSION, user_id=user_id)
    assert (job_id3, created3, status3) == (job_id, False, "succeeded")


def test_nf1_failed_reassessment_frees_triple(workspace, tmp_path):
    """Task 5B: a FAILED reassessment must not block a re-queue of the
    same triple — the partial unique index covers queued/running/
    succeeded only, so the retry inserts a NEW row carrying the SAME
    dedupe key (both rows coexist: the failed one is outside the
    index). A succeeded job still blocks the same triple."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    job1 = queue_reassessment(factory, analysis_id, ADVISORY, MP_VERSION)
    assert job1 is not None
    with factory() as db:
        job = db.get(Job, job1)
        key1 = job.dedupe_key
        job.status = "failed"
        db.commit()
    assert key1 == f"reassessment:{analysis_id}:{ADVISORY}:{MP_VERSION}"
    job2 = queue_reassessment(factory, analysis_id, ADVISORY, MP_VERSION)
    assert job2 is not None and job2 != job1, (
        "a failed job must free the triple for a retry")
    with factory() as db:
        job = db.get(Job, job2)
        assert job.dedupe_key == key1, "same triple, same dedupe key"
        job.status = "succeeded"
        db.commit()
    assert queue_reassessment(factory, analysis_id, ADVISORY, MP_VERSION) == job2, (
        "a succeeded job still blocks the same triple")
    assert len(_reassessment_jobs(factory, analysis_id)) == 2


def test_nf1_new_evidence_revision_queues_despite_completed(workspace, tmp_path):
    """Task 5B: a new evidence revision (different advisory version)
    legitimately queues a NEW reassessment even though the old
    revision's job succeeded — different dedupe key, no conflict —
    while the old revision still dedups to its own job."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    job1 = queue_reassessment(factory, analysis_id, ADVISORY, MP_VERSION)
    assert job1 is not None
    with factory() as db:
        job = db.get(Job, job1)
        job.status = "succeeded"
        db.commit()
    job2 = queue_reassessment(factory, analysis_id, ADVISORY, "2026-02-01T00:00:00Z")
    assert job2 is not None and job2 != job1, (
        "a new evidence revision must queue a new reassessment")
    assert queue_reassessment(factory, analysis_id, ADVISORY, MP_VERSION) == job1
    assert len(_reassessment_jobs(factory, analysis_id)) == 2


def test_nf1_queued_reassessment_survives_worker_restart(workspace, tmp_path):
    """Task 5B (requirement 6): a reassessment queued before a worker
    restart is executed exactly once by the new worker — no duplicate
    reassessment job is created and no duplicate analysis job runs. A
    drain() call constructs a fresh Worker, so the second drain IS the
    restart."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    factory = app.state.session_factory
    release_dir, analysis_id = _release_setup(client, app, tmp_path)
    scan_id = _scan_with_finding(client, app, user_id, release_dir)
    created = _propagate_refreshed_findings(factory, [_mp_finding()], user_id=user_id)
    # The finding already exists on the scan, so nothing new is created —
    # and the return is the finding count (int), never the queueing
    # boolean: a loop variable once shadowed it and corrupted the
    # propagated_findings telemetry. Pin the type, not just the value.
    assert created == 0 and type(created) is int, created
    assert len(_reassessment_jobs(factory, analysis_id)) == 1
    drain(app)  # fresh worker: reassessment -> fresh analysis job -> fresh row
    with factory() as db:
        fresh_rows = [a for a in db.scalars(select(Analysis)).all()
                      if a.id != analysis_id]
    assert len(fresh_rows) == 1, "the restart must run the queued job exactly once"
    drain(app)  # second restart: nothing new may appear
    assert len(_reassessment_jobs(factory, analysis_id)) == 1
    with factory() as db:
        fresh_rows = [a for a in db.scalars(select(Analysis)).all()
                      if a.id != analysis_id]
    assert len(fresh_rows) == 1
