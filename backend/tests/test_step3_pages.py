"""Step 3 — the five new pages, API-level.

Covers every endpoint added in Step 3: components (list / rederive /
flag-stale), vulnerabilities (list / review / link-incident / rescan),
incidents (status lifecycle / evidence attach / recovery decision),
recovery selections (analysis + lab sources, independent approval) and
lab release reject (symmetric with approve). All state is asserted
through the API and the database — no fixture pretends a worker ran.
"""
import time

import pytest
from sqlalchemy import select

from backend.app.database import (
    Analysis, Audit, CollectionRoot, DomainRelationship, Incident,
    Inventory, Job, LabRun, RecoveryContract, RecoverySelection, ReleaseRebuild,
    SbomComponent, SbomScan, User, VulnerabilityFinding,
    VulnerabilityFindingReview,
)
from backend.app.relationships import (
    canonical_advisory_id, canonical_component_id, write_relationships,
)
from backend.tests.gate_helpers import sign_in, workspace

CYCLONEDX = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "components": [
        {"name": "requests", "version": "2.31.0",
         "purl": "pkg:pypi/requests@2.31.0"},
        {"name": "flask", "version": "3.0.0",
         "purl": "pkg:pypi/flask@3.0.0"},
        {"name": "urllib3", "version": "2.0.7",
         "purl": "pkg:pypi/urllib3@2.0.7"},
    ],
}


def _factory_user(app):
    with app.state.session_factory() as db:
        user = db.scalars(select(User)).first()
        return app.state.session_factory, user.id


def _seed_scan(factory, user_id, target="/proj/app", with_sbom=True,
               components=("requests", "oldpkg")):
    """A completed scan with component + finding rows and stored SBOM."""
    with factory() as db:
        scan = SbomScan(target=target, tool="osv", status="completed",
                        component_count=len(components), finding_count=1,
                        advisory_fetched_at=time.time(), advisory_stale=False,
                        sbom=dict(CYCLONEDX) if with_sbom else None,
                        finished_at=time.time(), created_by=user_id)
        db.add(scan)
        db.flush()
        for name in components:
            version = "2.31.0" if name == "requests" else "0.1.0"
            ecosystem = "PyPI" if name == "requests" else "generic"
            purl = f"pkg:pypi/{name}@{version}" if name == "requests" else None
            db.add(SbomComponent(scan_id=scan.id, name=name, version=version,
                                 ecosystem=ecosystem, purl=purl))
        db.add(VulnerabilityFinding(
            scan_id=scan.id, advisory_id="GHSA-xxxx-yyyy-zzzz",
            component_name="requests", component_version="2.31.0",
            severity="High", fixed_version="2.32.0",
            summary="Test advisory for requests"))
        db.commit()
        return scan.id


def _seed_scan_edges(factory, user_id, scan_id):
    """CONTAINS edges for the seeded component rows + AFFECTS for the finding."""
    with factory() as db:
        edges = []
        for component in db.scalars(select(SbomComponent).where(
                SbomComponent.scan_id == scan_id)).all():
            edges.append({"source_type": "SBOM_SCAN", "source_id": scan_id,
                          "rel_type": "CONTAINS", "target_type": "COMPONENT",
                          "target_id": canonical_component_id(
                              component.ecosystem, component.name,
                              component.version, component.purl)})
        edges.append({"source_type": "ADVISORY",
                      "source_id": canonical_advisory_id("GHSA-xxxx-yyyy-zzzz"),
                      "rel_type": "AFFECTS", "target_type": "COMPONENT",
                      "target_id": "pkg:pypi/requests@2.31.0"})
        write_relationships(db, producer="scan_completion", producer_ref=scan_id,
                            evidence_id=scan_id, evidence_kind="sbom_scan",
                            edges=edges, actor=user_id)
        db.commit()


def _seed_analysis(factory, user_id):
    """Inventory + contract + analysis with two recorded recovery plans."""
    with factory() as db:
        inventory = Inventory(name="seed", account_id="123456789012",
                              regions=["eu-west-1"], source="import",
                              payload={"resources": [], "principals": [],
                                       "relationships": [], "gaps": []},
                              created_by=user_id)
        db.add(inventory)
        db.flush()
        contract = RecoveryContract(name="seed contract",
                                    snapshot_id=inventory.id, body={},
                                    created_by=user_id)
        db.add(contract)
        db.flush()
        analysis = Analysis(contract_id=contract.id, snapshot_id=inventory.id,
                            contract_version=1, contract_snapshot={},
                            bounds={}, status="holds_within_bounds",
                            result={"recovery_plans": [
                                {"backup_id": "backup-a", "feasible": True,
                                 "steps": ["restore"], "unmet": []},
                                {"backup_id": "backup-b", "feasible": False,
                                 "steps": [], "unmet": ["key missing"]}]},
                            summary={}, coverage=[], created_by=user_id)
        db.add(analysis)
        db.commit()
        return inventory.id, contract.id, analysis.id


def _seed_lab_run(factory, user_id):
    with factory() as db:
        run = LabRun(status="completed", created_by=user_id, result={
            "report": {"runs": [{
                "software_selection": {
                    "status": "selected",
                    "selected": {"release": "1.0", "point": "point-a",
                                 "observed_sha256": "x" * 64},
                    "pairs": [
                        {"release": "1.0", "point": "point-a",
                         "decision": "selected",
                         "requirements": {"backup": "verified"}},
                        {"release": "1.0", "point": "point-b",
                         "decision": "rejected",
                         "requirements": {"backup": "missing"}},
                    ]}}]}})
        db.add(run)
        db.commit()
        return run.id


def _audit_count(factory, action):
    with factory() as db:
        return len(db.scalars(
            select(Audit).where(Audit.action == action)).all())


# ---------------------------------------------------------------- components

def test_components_list_from_real_scans(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id)
    result = client.get("/api/components")
    assert result.status_code == 200, result.text
    items = result.json()["items"]
    assert {item["name"] for item in items} == {"requests", "oldpkg"}
    requests = next(item for item in items if item["name"] == "requests")
    assert requests["canonical_id"] == "pkg:pypi/requests@2.31.0"
    assert requests["finding_count"] == 1
    assert requests["scan_target"] == "/proj/app"
    assert requests["stale"] is False
    assert next(item for item in items if item["name"] == "oldpkg")["finding_count"] == 0


def test_components_search_and_scan_filter(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id)
    other = _seed_scan(factory, user_id, target="/proj/other")
    result = client.get("/api/components", params={"q": "requests"})
    items = result.json()["items"]
    # One row per (scan, component): both scans recorded a requests row.
    assert [item["name"] for item in items] == ["requests", "requests"]
    assert {item["scan_id"] for item in items} == {scan_id, other}
    result = client.get("/api/components", params={"scan_id": other})
    assert len(result.json()["items"]) == 2
    assert all(item["scan_id"] == other for item in result.json()["items"])
    result = client.get("/api/components", params={"ecosystem": "PyPI"})
    assert all(item["ecosystem"] == "PyPI" for item in result.json()["items"])
    assert result.json()["items"]


def test_rederive_rewrites_components_and_edges(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id)
    _seed_scan_edges(factory, user_id, scan_id)
    result = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["components"] == 3 and body["edges"] == 4, body
    assert body["skipped_advisories"] == []
    with factory() as db:
        names = sorted(c.name for c in db.scalars(
            select(SbomComponent).where(SbomComponent.scan_id == scan_id)).all())
        assert names == ["flask", "requests", "urllib3"]
        edges = db.scalars(select(DomainRelationship).where(
            DomainRelationship.evidence_id == scan_id)).all()
        active = {(e.source_id, e.rel_type, e.target_id)
                  for e in edges if e.status == "active"}
        assert ("GHSA-xxxx-yyyy-zzzz", "AFFECTS", "pkg:pypi/requests@2.31.0") in active
        assert any(e.rel_type == "AFFECTS" and e.status == "active"
                   for e in edges)
        superseded = [e for e in edges if e.status == "superseded"]
        assert any("oldpkg" in e.target_id for e in superseded), [
            (e.rel_type, e.target_id, e.status) for e in edges]
        scan = db.get(SbomScan, scan_id)
        assert scan.component_count == 3
    assert _audit_count(factory, "sbom_scan.rederived") == 1


def test_rederive_without_stored_sbom_is_409(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id, with_sbom=False)
    result = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert result.status_code == 409, result.text
    result = client.post("/api/sbom-scans/no-such-scan/rederive")
    assert result.status_code == 404


def test_flag_component_stale_invalidates_affects(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id)
    _seed_scan_edges(factory, user_id, scan_id)
    with factory() as db:
        component = db.scalars(select(SbomComponent).where(
            SbomComponent.scan_id == scan_id,
            SbomComponent.name == "requests")).first()
        component_id = component.id
    result = client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale")
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["invalidated_edges"] == 1, body
    assert body["canonical_id"] == "pkg:pypi/requests@2.31.0"
    assert body["flagged_analyses"] == []
    items = client.get("/api/components", params={"scan_id": scan_id}).json()["items"]
    flagged = next(item for item in items if item["name"] == "requests")
    assert flagged["stale"] is True
    assert next(item for item in items if item["name"] == "oldpkg")["stale"] is False
    stale_only = client.get("/api/components", params={"stale": "true"}).json()["items"]
    assert [item["name"] for item in stale_only] == ["requests"]
    assert _audit_count(factory, "component.flagged_stale") == 1
    result = client.post(
        f"/api/sbom-scans/{scan_id}/components/no-such-component/flag-stale")
    assert result.status_code == 404


# ---------------------------------------------------------------- vulnerabilities

def test_vulnerabilities_list_review_and_link(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id)
    result = client.get("/api/vulnerabilities")
    assert result.status_code == 200, result.text
    items = result.json()["items"]
    assert len(items) == 1
    finding = items[0]
    assert finding["advisory_id"] == "GHSA-xxxx-yyyy-zzzz"
    assert finding["component_name"] == "requests"
    assert finding["scan_target"] == "/proj/app"
    assert finding["reviewed_by"] is None and finding["incident_ids"] == []
    result = client.get("/api/vulnerabilities", params={"severity": "Low"})
    assert result.json()["items"] == []
    result = client.get("/api/vulnerabilities", params={"reviewed": "false"})
    assert len(result.json()["items"]) == 1


def test_review_finding_persists_and_re_review_replaces(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _seed_scan(factory, user_id)
    finding_id = client.get("/api/vulnerabilities").json()["items"][0]["id"]
    result = client.post(f"/api/vulnerabilities/{finding_id}/review",
                         json={"note": "Confirmed; fix in next rebuild."})
    assert result.status_code == 200, result.text
    assert result.json()["review_note"] == "Confirmed; fix in next rebuild."
    assert result.json()["reviewed_by"] == user_id
    result = client.post(f"/api/vulnerabilities/{finding_id}/review",
                         json={"note": "Second look: still open."})
    assert result.status_code == 200, result.text
    assert result.json()["review_note"] == "Second look: still open."
    with factory() as db:
        rows = db.scalars(select(VulnerabilityFindingReview).where(
            VulnerabilityFindingReview.finding_id == finding_id)).all()
        assert len(rows) == 1, "one review per finding: re-review replaces"
    assert _audit_count(factory, "vulnerability.reviewed") == 2
    result = client.get("/api/vulnerabilities", params={"reviewed": "true"})
    assert len(result.json()["items"]) == 1
    result = client.post("/api/vulnerabilities/no-such/review", json={})
    assert result.status_code == 404


def test_link_finding_creates_real_incident(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _seed_scan(factory, user_id)
    finding_id = client.get("/api/vulnerabilities").json()["items"][0]["id"]
    result = client.post(f"/api/vulnerabilities/{finding_id}/incidents",
                         json={"severity": "high",
                               "message": "Requests advisory affects the payments image."})
    assert result.status_code == 201, result.text
    incident = result.json()
    assert incident["kind"] == "vulnerability"
    assert incident["finding_id"] == finding_id
    assert incident["status"] == "open"
    assert incident["details"]["advisory_id"] == "GHSA-xxxx-yyyy-zzzz"
    assert incident["details"]["component_name"] == "requests"
    with factory() as db:
        assert db.get(Incident, incident["id"]) is not None
    finding = client.get("/api/vulnerabilities").json()["items"][0]
    assert finding["incident_ids"] == [incident["id"]]
    result = client.post("/api/vulnerabilities/no-such/incidents", json={})
    assert result.status_code == 404


def test_rescan_queues_new_scan_for_same_target(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    target_dir = tmp_path / "app"
    target_dir.mkdir()
    with factory() as db:
        db.add(CollectionRoot(path=str(tmp_path), created_by=user_id))
        db.commit()
    scan_id = _seed_scan(factory, user_id, target=str(target_dir))
    result = client.post(f"/api/sbom-scans/{scan_id}/rescan")
    assert result.status_code == 201, result.text
    new_scan = result.json()
    assert new_scan["id"] != scan_id
    assert new_scan["status"] == "queued"
    assert new_scan["target"] == str(target_dir)
    with factory() as db:
        assert db.get(SbomScan, scan_id) is not None, "original scan is kept"
        jobs = db.scalars(select(Job).where(Job.kind == "sbom_scan")).all()
        assert len(jobs) == 1 and jobs[0].params["scan_id"] == new_scan["id"]


def test_rescan_non_filesystem_target_is_422(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id, target="docker-image://cloudsentinel-payments:1.0")
    result = client.post(f"/api/sbom-scans/{scan_id}/rescan")
    assert result.status_code == 422, result.text


# ---------------------------------------------------------------- incidents

def test_incident_status_lifecycle(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    incident = client.post("/api/incidents", json={
        "kind": "manual", "severity": "high", "title": "Suspicious restore attempt",
        "message": "Operator report."}).json()
    incident_id = incident["id"]
    assert incident["status"] == "open"
    for status in ("investigating", "contained", "resolved"):
        result = client.post(f"/api/incidents/{incident_id}/status",
                             json={"status": status})
        assert result.status_code == 200, result.text
        assert result.json()["status"] == status
    resolved = client.get("/api/incidents").json()["items"][0]
    assert resolved["resolved_at"] is not None
    result = client.post(f"/api/incidents/{incident_id}/status",
                         json={"status": "open"})
    assert result.status_code == 200, result.text
    assert result.json()["resolved_at"] is None, "reopening clears resolved_at"
    result = client.post(f"/api/incidents/{incident_id}/status",
                         json={"status": "open"})
    assert result.status_code == 409
    result = client.post(f"/api/incidents/{incident_id}/status",
                         json={"status": "bogus"})
    assert result.status_code == 422
    result = client.post("/api/incidents/no-such/status",
                         json={"status": "open"})
    assert result.status_code == 404
    assert _audit_count(factory, "incident.status_changed") == 4


def test_incident_attach_evidence_verifies_reference(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    scan_id = _seed_scan(factory, user_id)
    incident = client.post("/api/incidents", json={
        "kind": "manual", "title": "Needs evidence"}).json()
    incident_id = incident["id"]
    result = client.post(f"/api/incidents/{incident_id}/evidence",
                         json={"kind": "sbom_scan", "reference": scan_id,
                               "note": "Scan that found the advisory."})
    assert result.status_code == 200, result.text
    links = result.json()["details"]["evidence_links"]
    assert len(links) == 1 and links[0]["kind"] == "sbom_scan"
    assert links[0]["reference"] == scan_id
    result = client.post(f"/api/incidents/{incident_id}/evidence",
                         json={"kind": "analysis", "reference": "no-such"})
    assert result.status_code == 404, "references must exist, never free text"
    result = client.post(f"/api/incidents/{incident_id}/evidence",
                         json={"kind": "note", "note": "Called the on-call engineer."})
    assert result.status_code == 200, result.text
    assert len(result.json()["details"]["evidence_links"]) == 2
    assert _audit_count(factory, "incident.evidence_attached") == 2


def test_incident_recovery_decision_requires_selection(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _inventory_id, contract_id, analysis_id = _seed_analysis(factory, user_id)
    incident = client.post("/api/incidents", json={
        "kind": "manual", "title": "Restore decision needed"}).json()
    incident_id = incident["id"]
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision",
                         json={"alternative_id": "backup-a",
                               "rationale": "Use plan A.",
                               "source": "analysis"})
    assert result.status_code == 404, "no selection exists yet"
    selection = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-a", "rationale": "Feasible plan."}).json()
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision",
                         json={"alternative_id": "backup-a",
                               "rationale": "Chosen: feasible plan A.",
                               "source": "analysis"})
    assert result.status_code == 200, result.text
    decision = result.json()["details"]["recovery_decision"]
    assert decision["alternative_id"] == "backup-a"
    assert decision["selection_id"] == selection["id"]
    assert decision["selection_status"] == "selected"
    assert decision["rationale"] == "Chosen: feasible plan A."
    assert _audit_count(factory, "incident.recovery_decision") == 1


# ---------------------------------------------------------------- recovery selections

def test_recovery_selection_analysis_flow(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _inventory_id, contract_id, analysis_id = _seed_analysis(factory, user_id)
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-z"})
    assert result.status_code == 404, "alternative must exist on the analysis"
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "analysis_id": analysis_id,
        "alternative_id": "backup-a", "rationale": "Only feasible plan."})
    assert result.status_code == 201, result.text
    selection = result.json()
    assert selection["status"] == "selected", "selection never approves"
    assert selection["contract_id"] == contract_id
    assert selection["detail"]["feasible"] is True
    assert selection["approved_by"] is None
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/approve")
    assert result.status_code == 200, result.text
    assert result.json()["status"] == "approved"
    assert result.json()["approved_by"] == user_id
    assert result.json()["approved_at"] is not None
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/approve")
    assert result.status_code == 409
    assert _audit_count(factory, "recovery_selection.created") == 1
    assert _audit_count(factory, "recovery_selection.approved") == 1
    listed = client.get("/api/recovery-selections",
                        params={"analysis_id": analysis_id}).json()["items"]
    assert [item["id"] for item in listed] == [selection["id"]]
    listed = client.get("/api/recovery-selections",
                        params={"status": "selected"}).json()["items"]
    assert listed == []


def test_recovery_selection_lab_flow(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    run_id = _seed_lab_run(factory, user_id)
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id,
        "alternative_id": "1.0@point-z"})
    assert result.status_code == 404
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id,
        "alternative_id": "1.0@point-a", "rationale": "Lab pair selected."})
    assert result.status_code == 201, result.text
    selection = result.json()
    assert selection["status"] == "selected"
    assert selection["detail"]["decision"] == "selected"
    assert selection["contract_id"] is None
    result = client.post("/api/recovery-selections", json={
        "source": "lab", "lab_run_id": run_id, "analysis_id": "x",
        "alternative_id": "1.0@point-a"})
    assert result.status_code == 422, "exactly one source"
    result = client.post("/api/recovery-selections", json={
        "source": "analysis", "lab_run_id": run_id,
        "alternative_id": "1.0@point-a"})
    assert result.status_code == 422, "source must match the id given"


def test_recovery_selection_approve_unknown_404(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    result = client.post("/api/recovery-selections/no-such/approve")
    assert result.status_code == 404


# ---------------------------------------------------------------- release reject

def _seed_rebuild(factory, user_id, version="1.0", status="succeeded"):
    with factory() as db:
        record = ReleaseRebuild(release_version=version, status=status,
                                artifact_digest="a" * 64, created_by=user_id)
        db.add(record)
        db.commit()
        return record.id


def test_release_reject_flow(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    result = client.post("/api/lab/releases/9.9/reject", json={"reason": "none"})
    assert result.status_code == 409, "no succeeded rebuild exists"
    _seed_rebuild(factory, user_id, version="1.0")
    result = client.post("/api/lab/releases/1.0/reject",
                         json={"reason": "Advisory findings unresolved."})
    assert result.status_code == 200, result.text
    assert result.json()["approved"] is False
    assert result.json()["detail"]["rejected"]["reason"] == "Advisory findings unresolved."
    assert result.json()["detail"]["rejected"]["by"] == user_id
    result = client.post("/api/lab/releases/1.0/reject", json={})
    assert result.status_code == 409, "already rejected"
    result = client.post("/api/lab/releases/1.0/approve")
    assert result.status_code == 409, "a rejected rebuild cannot be approved"
    assert _audit_count(factory, "lab.release.rebuild.rejected") == 1


def test_release_approve_then_reject_is_409(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _seed_rebuild(factory, user_id, version="2.0")
    result = client.post("/api/lab/releases/2.0/approve")
    assert result.status_code == 200, result.text
    assert result.json()["approved"] is True
    result = client.post("/api/lab/releases/2.0/reject", json={})
    assert result.status_code == 409, "an approved rebuild cannot be rejected"
