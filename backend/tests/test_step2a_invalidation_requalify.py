"""Step 2a / P2+P3 — invalidation, requalification wiring, advisory
refresh propagation, automatic reassessment (dedupe + loop prevention),
release rebuild chain, and real records for JSON-only domains.
"""
import json

import pytest
from sqlalchemy import select

from backend.app.data_collection import sbom as sbom_module
from backend.app.data_collection.service import (_propagate_refreshed_findings, _run_sbom_scan,
                                               queue_reassessment, requalify_osv_scans)
from backend.app.database import Analysis, Audit, Job, SbomScan
from backend.app.lab.rebuild import tool_availability
from backend.tests.gate_helpers import (drain, login_as, make_source,
                                        sign_in, sync_and_drain, workspace)
from backend.tests.test_data_collection_g2_osv_correctness import (
    REQUESTS, detail_fetcher_factory, full_detail, minimal_batch)
from backend.tests.test_data_collection_g3_reassessment import (
    create_contract, write_cloud_inventory)


@pytest.fixture(autouse=True)
def _pin_osv_branch(monkeypatch):
    """F2: pin the OSV branch — a present grype/trivy/pip-audit must not
    hijack stubbed OSV scans (detect_scanner prefers a real scanner)."""
    monkeypatch.setattr(sbom_module, "detect_scanner", lambda: (None, None))


DEVOPS = "arn:aws:iam::123456789012:role/DevOpsRole"
RECOVERY = "arn:aws:iam::123456789012:role/RecoveryRole"


def _user_id(app):
    from backend.app.database import User
    with app.state.session_factory() as db:
        return db.scalars(select(User)).first().id


def _make_analysis(factory, user_id, contract_id, snapshot_id, bounds=None):
    with factory() as db:
        analysis = Analysis(contract_id=contract_id, snapshot_id=snapshot_id,
                            contract_version=1, contract_snapshot={}, bounds=bounds if bounds is not None else {},
                            result={}, status="holds_within_bounds", summary={},
                            coverage=[], created_by=user_id)
        db.add(analysis)
        db.commit()
        return analysis.id


# Realistic bounds (Bounds schema defaults): a reassessment queues an
# analysis job whose worker reads bounds["timeout_seconds"], so a
# bounds={} fixture analysis makes that job fail with KeyError — a
# pre-existing fixture artifact, not B7. B7 tests pass real bounds.
B7_BOUNDS = {"attack_depth": 3, "recovery_depth": 8, "max_states": 20000, "timeout_seconds": 60}


def _cloud_with_release(tmp_path, release_path):
    """Cloud inventory: workload + backup + key + a release artifact whose
    id is the absolute path of a real scannable directory."""
    payload = {"account_id": "123456789012", "regions": ["ap-south-1"],
               "collected_at": "2026-11-29T00:00:00Z", "source": "import",
               "resources": [
                   {"id": "i-payments", "type": "ec2_instance", "account_id": "123456789012",
                    "region": "ap-south-1", "name": "i-payments", "properties": {}, "tags": {}, "evidence": {}},
                   {"id": "rp-a", "type": "recovery_point", "account_id": "123456789012",
                    "region": "ap-south-1", "name": "rp-a", "properties": {}, "tags": {}, "evidence": {}},
                   {"id": "key-x", "type": "kms_key", "account_id": "123456789012",
                    "region": "ap-south-1", "name": "key-x", "properties": {},
                    "tags": {}, "evidence": {}},
                   {"id": release_path, "type": "release_artifact", "account_id": "123456789012",
                    "region": "local", "name": "release", "properties": {}, "tags": {}, "evidence": {}}],
               "principals": [{"arn": DEVOPS, "account_id": "123456789012", "name": "DevOpsRole"},
                              {"arn": RECOVERY, "account_id": "123456789012", "name": "RecoveryRole"}],
               "relationships": [], "gaps": []}
    path = tmp_path / "cloud-release.json"
    path.write_text(json.dumps(payload))
    return path


def _scan_with_finding(client, app, user_id, target):
    created = client.post("/api/sbom-scans", json={"target": target})
    assert created.status_code == 201, created.text
    scan_id = created.json()["id"]
    # settings= must be passed, as the production worker does
    # (worker.py sbom_scan branch): without it validate_filesystem_path
    # sees settings=None, the approved roots shrink to the repo root
    # only, and a tmp_path target fails as "outside the approved
    # collection roots" — the deterministic cause of the verdict §4
    # scan-failed tests, not environment/load.
    _run_sbom_scan(app.state.session_factory, scan_id, user_id,
                   fetcher=lambda payload: minimal_batch(["GHSA-9hjg-9r4m-mvj7"]),
                   detail_fetcher=detail_fetcher_factory(),
                   settings=app.state.settings, secret=app.state.settings.secret)
    return scan_id


def test_scan_finding_flags_dependent_analysis_via_release_chain(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    path = _cloud_with_release(tmp_path, str(release_dir))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    contract = create_contract(client, run["inventory_id"])
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"])
    scan_id = _scan_with_finding(client, app, user_id, str(release_dir))
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "completed", scan
    assert scan["finding_count"] == 1
    has_scan = client.get("/api/relationships", params={"rel_type": "HAS_SCAN"}).json()["items"]
    assert len(has_scan) == 1 and has_scan[0]["target"]["id"] == scan_id
    affects = client.get("/api/relationships", params={"rel_type": "AFFECTS"}).json()["items"]
    assert len(affects) == 1
    assert affects[0]["source"]["id"] == "GHSA-9hjg-9r4m-mvj7"
    # The dependent analysis is flagged stale; history is untouched.
    flagged = client.get(f"/api/analyses/{analysis_id}").json()
    assert flagged["summary"]["reassessment_needed"] is True
    assert flagged["summary"]["stale_reason"].startswith("A new advisory finding")
    stale_list = client.get("/api/analyses", params={"stale": "true"}).json()["items"]
    assert [a["id"] for a in stale_list] == [analysis_id]


def test_scan_finding_without_release_link_flags_nothing(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"])
    release_dir = tmp_path / "unlinked"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    scan_id = _scan_with_finding(client, app, user_id, str(release_dir))
    assert client.get(f"/api/sbom-scans/{scan_id}").json()["finding_count"] == 1
    # No HAS_SCAN edge (the target is not a collected release), so no
    # analysis is flagged: flagging without the chain would be fabrication.
    assert client.get("/api/relationships", params={"rel_type": "HAS_SCAN"}).json()["items"] == []
    flagged = client.get(f"/api/analyses/{analysis_id}").json()
    assert flagged["summary"].get("reassessment_needed") is not True


def test_requalify_endpoint_auth_and_edge_invalidation(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    scan_id = _scan_with_finding(client, app, user_id, str(release_dir))
    # Make the scan look like a defective OSV verdict (completed, fresh).
    with app.state.session_factory() as db:
        scan = db.get(SbomScan, scan_id)
        scan.tool, scan.status, scan.advisory_stale = "osv", "completed", False
        db.commit()
    assert len(client.get("/api/relationships", params={"status": "active"}).json()["items"]) >= 2
    queued = client.post("/api/admin/sbom-scans/requalify")
    assert queued.status_code == 202, queued.text
    assert queued.json()["kind"] == "requalification"
    # The API creation also queued a sbom_scan job for this scan; remove
    # it so the drain below runs only the requalification (a live OSV
    # re-scan is not part of this test).
    with app.state.session_factory() as db:
        for job in db.scalars(select(Job).where(Job.kind == "sbom_scan")).all():
            db.delete(job)
        db.commit()
    drain(app)
    scan = client.get(f"/api/sbom-scans/{scan_id}").json()
    assert scan["status"] == "unknown" and scan["correction_notice"], scan
    invalidated = client.get("/api/relationships", params={"status": "invalidated"}).json()["items"]
    assert invalidated, "requalification must invalidate the scan's edges"
    assert all(e["invalidation_reason"] == "g2_requalification" for e in invalidated)
    impact = client.get("/api/impact", params={"entity_type": "ADVISORY",
                                               "entity_id": "GHSA-9hjg-9r4m-mvj7",
                                               "include_stale": "true"}).json()
    assert any(e["freshness"] == "invalidated" for e in impact["edges"])


def test_b8_rescan_keeps_active_affects_edges_for_own_findings(workspace, tmp_path):
    """B8 (Phase 6 verdict §2): after an S1 rescan, the rescan's own
    findings keep ACTIVE AFFECTS edges pointing at the rescan's
    evidence. Before the fix the shared (advisory, component) rows kept
    the original scan's evidence_id, so the rescan-completion step
    (which supersedes prior scans' edges matched by evidence_id)
    superseded the rows the rescan had just re-verified, leaving NO
    active AFFECTS edge for the rescan's findings — and requalification
    (active-edges-only) then touched none of them."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    advisory_ids = [f"GHSA-b8{i:02d}-0000-000{i:02d}" for i in range(1, 11)]
    details = {aid: full_detail(aid, "requests", "2.32.4") for aid in advisory_ids}
    fetcher = lambda payload: minimal_batch(advisory_ids)  # noqa: E731
    detail_fetcher = detail_fetcher_factory(details)
    # S1: the original scan, 10 findings on one component.
    created = client.post("/api/sbom-scans", json={"target": str(release_dir)})
    assert created.status_code == 201, created.text
    scan1 = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan1, user_id,
                   fetcher=fetcher, detail_fetcher=detail_fetcher,
                   settings=settings, secret=settings.secret)
    scan1_row = client.get(f"/api/sbom-scans/{scan1}").json()
    assert scan1_row["status"] == "completed", scan1_row
    assert scan1_row["finding_count"] == 10, scan1_row
    # Rescan: a new scan row for the same target, same 10 findings.
    created2 = client.post("/api/sbom-scans", json={"target": str(release_dir)})
    assert created2.status_code == 201, created2.text
    scan2 = created2.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan2, user_id,
                   fetcher=fetcher, detail_fetcher=detail_fetcher,
                   settings=settings, secret=settings.secret)
    scan2_row = client.get(f"/api/sbom-scans/{scan2}").json()
    assert scan2_row["status"] == "completed", scan2_row
    assert scan2_row["finding_count"] == 10, scan2_row
    affects = client.get("/api/relationships",
                         params={"rel_type": "AFFECTS", "limit": 500}).json()["items"]
    assert len(affects) == 10, affects
    active = [e for e in affects if e["status"] == "active"]
    assert len(active) == 10, affects
    assert {e["evidence_id"] for e in active} == {scan2}, active
    assert {e["source"]["id"] for e in active} == set(advisory_ids)
    assert all(e["target"]["id"] == "pkg:pypi/requests@2.28.0" for e in active)
    # Consequence: requalification (active-edges-only by design) now
    # reaches the rescan's edges.
    requalified = requalify_osv_scans(app.state.session_factory, user_id)
    assert scan2 in requalified
    after = client.get("/api/relationships",
                       params={"rel_type": "AFFECTS", "limit": 500}).json()["items"]
    assert len(after) == 10
    assert all(e["status"] == "invalidated" for e in after), after
    assert all(e["invalidation_reason"] == "g2_requalification" for e in after)


def test_requalify_endpoint_requires_owner(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    member = client.post("/api/team", json={"name": "Rev", "email": "rev@example.test",
                                            "password": "Reviewer passphrase 42", "role": "reviewer"})
    assert member.status_code == 201, member.text
    login_as(client, "rev@example.test", "Reviewer passphrase 42")
    result = client.post("/api/admin/sbom-scans/requalify")
    assert result.status_code == 403, result.text


def test_advisory_refresh_propagates_to_findings_and_reassessment(workspace, tmp_path, monkeypatch):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    path = _cloud_with_release(tmp_path, str(release_dir))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"])
    # Seed a scan with the component but no findings (offline scan).
    created = client.post("/api/sbom-scans", json={"target": str(release_dir), "offline": True})
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, user_id, offline=True,
                   settings=settings, secret=settings.secret)
    assert client.get(f"/api/sbom-scans/{scan_id}").json()["finding_count"] == 0
    # The refresh now returns a real finding for the known component.
    from backend.app.data_collection import sbom as sbom_module
    monkeypatch.setattr(sbom_module, "osv_query", lambda components, **kwargs: (
        [{"advisory_id": "GHSA-9hjg-9r4m-mvj7", "component_name": "requests",
          "component_version": "2.28.0", "severity": "high", "fixed_version": "2.32.4",
          "summary": "stub", "ecosystem": "PyPI", "payload": {}}], 1700000000.0, False))
    vuln = make_source(client, "vuln_intel", "Vuln intel")
    vrun = sync_and_drain(client, app, vuln["id"])
    assert vrun["status"] == "succeeded", vrun
    findings = client.get(f"/api/sbom-scans/{scan_id}").json()["findings"]
    assert [f["advisory_id"] for f in findings] == ["GHSA-9hjg-9r4m-mvj7"], findings
    affects = client.get("/api/relationships", params={"rel_type": "AFFECTS"}).json()["items"]
    assert len(affects) == 1
    flagged = client.get(f"/api/analyses/{analysis_id}").json()
    assert flagged["summary"]["reassessment_needed"] is True
    with app.state.session_factory() as db:
        jobs = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        assert len(jobs) == 1, "one deduped reassessment job for the flagged analysis"
        assert jobs[0].params["advisory_id"] == "GHSA-9hjg-9r4m-mvj7"


def _b7_findings(n=76):
    """B7 reproduction scale: n distinct advisories on the one known
    component (requests 2.28.0). The qualifier's refresh surfaced 76."""
    return [{"advisory_id": f"GHSA-b7{i:02d}-0000-000{i:02d}", "component_name": "requests",
             "component_version": "2.28.0", "severity": "high", "fixed_version": "2.32.4",
             "summary": "stub", "ecosystem": "PyPI", "payload": {}}
            for i in range(1, n + 1)]


def test_b7_advisory_refresh_queues_one_reassessment_per_analysis(workspace, tmp_path, monkeypatch):
    """B7 (Phase 6 verdict §2): a refresh surfacing 76 advisories on one
    component must queue exactly ONE reassessment job for the one
    affected analysis — not one per advisory (the old caller looped
    queue_reassessment per advisory: 76 jobs, each then queueing a
    duplicate analysis job and saturating the 50-job cap). A second
    identical refresh must not queue a duplicate for the same analysis.
    Live path: real vuln-intel sync through the service, real drain."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    path = _cloud_with_release(tmp_path, str(release_dir))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"], bounds=B7_BOUNDS)
    created = client.post("/api/sbom-scans", json={"target": str(release_dir), "offline": True})
    scan_id = created.json()["id"]
    _run_sbom_scan(app.state.session_factory, scan_id, user_id, offline=True,
                   settings=settings, secret=settings.secret)
    assert client.get(f"/api/sbom-scans/{scan_id}").json()["finding_count"] == 0
    findings = _b7_findings(76)
    from backend.app.data_collection import sbom as sbom_module
    monkeypatch.setattr(sbom_module, "osv_query", lambda components, **kwargs: (
        findings, 1700000000.0, False))
    vuln = make_source(client, "vuln_intel", "Vuln intel")
    vrun = sync_and_drain(client, app, vuln["id"])
    assert vrun["status"] == "succeeded", vrun
    assert len(client.get(f"/api/sbom-scans/{scan_id}").json()["findings"]) == 76
    with app.state.session_factory() as db:
        reassessments = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        assert len(reassessments) == 1, (
            f"76 advisories must queue 1 reassessment, not 1 per advisory: "
            f"got {len(reassessments)}")
        assert reassessments[0].params["analysis_id"] == analysis_id
        assert reassessments[0].params["advisory_id"] in {f["advisory_id"] for f in findings}
        analyses = [j for j in db.scalars(select(Job).where(Job.kind == "analysis")).all()
                    if (j.params or {}).get("reassessment_of") == analysis_id]
        assert len(analyses) == 1, (
            f"one reassessment must queue one analysis job, no duplicates: got {len(analyses)}")
    # Second identical refresh: no duplicate reassessment for the same
    # analysis (queue-level dedupe on the identical triple returns the
    # existing job). The fresh analysis row created by the first
    # reassessment is a distinct analysis, so it gets its own single
    # job — total 2, still one per analysis, never two for one analysis.
    vrun2 = sync_and_drain(client, app, vuln["id"])
    assert vrun2["status"] == "succeeded", vrun2
    with app.state.session_factory() as db:
        reassessments = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        assert len(reassessments) == 2, reassessments
        for_aid = [j for j in reassessments
                   if (j.params or {}).get("analysis_id") == analysis_id]
        assert len(for_aid) == 1, "second identical refresh queued a duplicate reassessment"
        analyses = [j for j in db.scalars(select(Job).where(Job.kind == "analysis")).all()
                    if (j.params or {}).get("reassessment_of") == analysis_id]
        assert len(analyses) == 1, "duplicate analysis job for the same analysis"


def test_b7_propagate_respects_queue_cap_and_stays_pending(workspace, tmp_path):
    """B7 cap behaviour (direct _propagate_refreshed_findings call, no
    drain): with the queue at 49/50 and TWO affected analyses, the
    deduped set (2) exceeds the available capacity (1) — exactly one
    reassessment is queued (lowest analysis id first) and the other is
    recorded as skipped-queue-full in the audit trail, never silently
    dropped: it stays flagged stale so a later refresh retries it. A
    repeat of the same refresh queues nothing new."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    release_dir = tmp_path / "release"
    release_dir.mkdir()
    (release_dir / "requirements.txt").write_text("requests==2.28.0\n")
    path = _cloud_with_release(tmp_path, str(release_dir))
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    factory = app.state.session_factory
    analysis_ids = sorted(_make_analysis(factory, user_id, contract["id"], run["inventory_id"],
                                       bounds=B7_BOUNDS)
                          for _ in range(2))
    created = client.post("/api/sbom-scans", json={"target": str(release_dir), "offline": True})
    scan_id = created.json()["id"]
    _run_sbom_scan(factory, scan_id, user_id, offline=True, settings=settings, secret=settings.secret)
    # Top the queue up to exactly 49 queued/running jobs (whatever the
    # setup already queued — e.g. the sbom_scan job — counts toward it).
    with factory() as db:
        from sqlalchemy import func as _func
        queued = db.scalar(select(_func.count()).select_from(Job).where(
            Job.status.in_(["queued", "running"])))
        for _ in range(49 - queued):
            db.add(Job(kind="analysis", params={"contract_id": "dummy-cap-fill"},
                       created_by=user_id))
        db.commit()
    findings = _b7_findings(76)
    created_count = _propagate_refreshed_findings(factory, findings, user_id=user_id)
    assert created_count == 76, created_count
    with factory() as db:
        from sqlalchemy import func as _func
        total_queued = db.scalar(select(_func.count()).select_from(Job).where(
            Job.status.in_(["queued", "running"])))
        assert total_queued == 50, f"queue must stop at the 50-job cap, got {total_queued}"
        reassessments = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        assert len(reassessments) == 1, f"expected 1 deduped reassessment, got {len(reassessments)}"
        assert reassessments[0].params["analysis_id"] == analysis_ids[0], reassessments[0].params
        skipped_rows = db.scalars(select(Audit).where(
            Audit.action == "advisory.refresh.reassessments")).all()
        assert skipped_rows, "no audit record of the reassessment disposition"
        details = skipped_rows[-1].details or {}
        assert details.get("skipped_queue_full") == [analysis_ids[1]], details
        assert details.get("queued") == [analysis_ids[0]], details
        assert details.get("cap") == 50, details
        skipped_analysis = db.get(Analysis, analysis_ids[1])
        assert (skipped_analysis.summary or {}).get("reassessment_needed") is True, (
            "skipped analysis must stay flagged stale (pending), not silently dropped")
    # Repeat of the same refresh: nothing new is queued.
    _propagate_refreshed_findings(factory, findings, user_id=user_id)
    with factory() as db:
        reassessments = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        assert len(reassessments) == 1, reassessments
        assert not [j for j in db.scalars(select(Job)).all()
                    if (j.params or {}).get("reassessment_of")], (
            "repeat refresh must not queue analysis jobs either")


def test_reassessment_dedupe_and_loop_prevention(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"])
    job1 = queue_reassessment(app.state.session_factory, analysis_id,
                              "GHSA-9hjg-9r4m-mvj7", "2026-01-01T00:00:00Z",
                              trigger_chain=["advisory_refresh:scan1"], user_id=user_id)
    job2 = queue_reassessment(app.state.session_factory, analysis_id,
                              "GHSA-9hjg-9r4m-mvj7", "2026-01-01T00:00:00Z",
                              trigger_chain=["advisory_refresh:scan1"], user_id=user_id)
    assert job1 is not None and job2 == job1, "two identical triggers -> one job"
    # A different advisory version is a different trigger.
    job3 = queue_reassessment(app.state.session_factory, analysis_id,
                              "GHSA-9hjg-9r4m-mvj7", "2026-02-01T00:00:00Z",
                              trigger_chain=["advisory_refresh:scan1"], user_id=user_id)
    assert job3 is not None and job3 != job1
    # Loop prevention: depth cap and a chain that already contains the step.
    assert queue_reassessment(app.state.session_factory, analysis_id, "GHSA-X", "v1",
                              trigger_chain=[], depth=4, user_id=user_id) is None
    assert queue_reassessment(app.state.session_factory, analysis_id, "GHSA-9hjg-9r4m-mvj7", "v1",
                              trigger_chain=[f"{analysis_id}:GHSA-9hjg-9r4m-mvj7"],
                              user_id=user_id) is None
    # Draining the reassessment queues an analysis job — and no new
    # reassessment job. (The analysis itself is flagged stale, which is
    # what the reassessment consumes.)
    with app.state.session_factory() as db:
        analysis = db.get(Analysis, analysis_id)
        summary = dict(analysis.summary or {})
        summary["reassessment_needed"] = True
        analysis.summary = summary
        db.commit()
    drain(app)
    with app.state.session_factory() as db:
        reassessments = db.scalars(select(Job).where(Job.kind == "reassessment")).all()
        assert len(reassessments) == 2, "draining must not re-queue reassessments"
        analyses = db.scalars(select(Job).where(Job.kind == "analysis")).all()
        assert any((j.params or {}).get("reassessment_of") == analysis_id for j in analyses)


def test_reassess_endpoint_queues_analysis_job(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    analysis_id = _make_analysis(app.state.session_factory, user_id,
                                 contract["id"], run["inventory_id"])
    with app.state.session_factory() as db:
        analysis = db.get(Analysis, analysis_id)
        analysis.summary = {**analysis.summary, "reassessment_needed": True}
        db.commit()
    queued = client.post(f"/api/analyses/{analysis_id}/reassess")
    assert queued.status_code == 202, queued.text
    assert queued.json()["kind"] == "analysis"
    with app.state.session_factory() as db:
        job = db.get(Job, queued.json()["id"])
        assert (job.params or {}).get("reassessment_of") == analysis_id


def test_release_rebuild_unsupported_and_approval_independent(workspace, tmp_path):
    # F4: this test pins the no-Docker honesty path (status "unsupported",
    # "Docker is not available"). Where Docker is installed the rebuild is
    # attempted instead — its outcome then depends on the host's Docker
    # daemon and Dockerfile build, which this test does not pin — so the
    # test only applies where the app's own tool check reports Docker
    # absent. Same skip as 4d3 (test_4d3_rebuild_authorization.py).
    if tool_availability()["docker"]:
        pytest.skip("Docker is installed on this host; the rebuild is "
                    "attempted rather than reported unsupported.")
    client, app, settings, tmp_path = workspace
    sign_in(client)
    queued = client.post("/api/lab/releases/2.0/rebuild")
    assert queued.status_code == 202, queued.text
    drain(app)
    rebuilds = client.get("/api/lab/releases/2.0/rebuilds").json()["items"]
    assert len(rebuilds) == 1, rebuilds
    row = rebuilds[0]
    assert row["status"] == "unsupported", row
    assert row["approved"] is False
    assert "Docker is not available" in (row["error"] or ""), row
    assert row["detail"]["tools"]["docker"] is False
    assert row["sbom_scan_id"] is None, "no scan is faked for a build that never ran"
    # Approval without a succeeded rebuild is refused, and a rebuild
    # never approves itself.
    assert client.post("/api/lab/releases/2.0/approve").status_code == 409
    assert client.post("/api/lab/releases/9.9/rebuild").status_code == 404


def test_sbom_generation_from_local_directory(workspace):
    """The rebuild chain's SBOM step runs in this VM on a real directory."""
    from backend.app.data_collection.sbom import generate_sbom
    client, app, settings, tmp_path = workspace
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\nflask==2.0.0\n")
    sbom, components = generate_sbom(str(root), settings=settings,
                                     factory=app.state.session_factory)
    assert sbom["bomFormat"] == "CycloneDX"
    assert {c["name"] for c in components} == {"requests", "flask"}
    assert all(c["purl"].startswith("pkg:pypi/") for c in components)


def test_incidents_containment_workloads_identities(workspace, tmp_path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    user_id = _user_id(app)
    # A failed scan is a real incident row.
    created = client.post("/api/sbom-scans", json={"target": str(tmp_path / "nope")})
    assert created.status_code == 201, created.text
    drain(app)
    assert client.get(f"/api/sbom-scans/{created.json()['id']}").json()["status"] == "failed"
    incidents = client.get("/api/incidents").json()["items"]
    assert len(incidents) == 1 and incidents[0]["kind"] == "sbom_scan_failed"
    assert incidents[0]["status"] == "open"
    # L1: /resolve enforces the status machine — an open incident cannot
    # be resolved before any investigation, so walk it to investigating
    # first (open -> resolved is 409; pinned by
    # test_l1_incident_status_machine.py).
    assert client.post(
        f"/api/incidents/{incidents[0]['id']}/resolve").status_code == 409
    moved = client.post(f"/api/incidents/{incidents[0]['id']}/status",
                        json={"status": "investigating"})
    assert moved.status_code == 200, moved.text
    resolved = client.post(f"/api/incidents/{incidents[0]['id']}/resolve")
    assert resolved.status_code == 200 and resolved.json()["status"] == "resolved"
    # Operator-reported incident.
    reported = client.post("/api/incidents", json={"kind": "manual", "severity": "high",
                                                   "title": "Operator report"})
    assert reported.status_code == 201, reported.text
    # Workloads + identities from a real cloud import.
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    contract = create_contract(client, run["inventory_id"])
    workloads = client.get("/api/workloads").json()["items"]
    assert any(w["kind"] == "ec2_instance" and contract["id"] in w["contract_ids"]
               for w in workloads), workloads
    identities = client.get("/api/identities").json()["items"]
    assert any(i["arn"] == RECOVERY and contract["id"] in i["contract_ids"]
               for i in identities), identities
    # Containment policy: a real row linked to the contract.
    policy = client.post("/api/containment-policies", json={
        "contract_id": contract["id"], "name": "Isolate payments",
        "operations": ["iam:PutRolePolicy", "kms:EnableKey"]})
    assert policy.status_code == 201, policy.text
    listed = client.get("/api/containment-policies",
                        params={"contract_id": contract["id"]}).json()["items"]
    assert len(listed) == 1 and listed[0]["operations"] == ["iam:PutRolePolicy", "kms:EnableKey"]
    assert client.post("/api/containment-policies", json={
        "contract_id": "missing", "name": "x"}).status_code == 404
    # Hardening recommendations: none invented for an analysis with no
    # selected controls.
    assert client.get("/api/hardening-recommendations").json()["items"] == []
