"""Role-permission matrix tests — final-gaps item 7 (worker D), ported
by Task I02 to the merged tree.

Source of truth: the merged ``acceptance/ROLE_PERMISSION_MATRIX.md``
(dev/ 400-line base + §14.5 rewrite + §11.5 merged-state, gate lines
re-pointed to the merged main.py). One test per matrix row changed by
this track: the owner is allowed, the collaborator and the reviewer
(the system's read-only role — no separate "read-only" role exists) are
denied with 403, and read-only GETs stay allowed for all roles.

NF2 rows (contract PUT/DELETE, incident resolve/status, job cancel,
containment-policy create, live-env start/stop, inventory delete) are
marked MERGE-CONFIRMATION: the fix round owns NF2 and already enforced
those gates in this copy (head 0015). These tests only assert the current
behaviour matches the matrix so the fix round can confirm at merge; they
do not claim worker D fixed NF2.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy import func, select

from backend.app import main as main_module
from backend.app.database import SbomComponent, SbomScan, User
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    make_source,
    sign_in,
    workspace,
)
from backend.tests.test_certificate_application import saved_assessment
from backend.tests.test_data_collection_g3_reassessment import cloud_payload
from backend.tests.test_nf2_nf5_delete_inventory import _contract_body

OWNER = ("admin@example.test", "Strong test passphrase 42")
COLLAB = ("collab@example.test", "Colleague passphrase 42")
REVIEWER = ("rev@example.test", "Reader passphrase 42")
OWNER_ONLY = "Only the workspace owner can perform this action"


def _as_owner(client):
    login_as(client, *OWNER)


def _as_collab(client):
    login_as(client, *COLLAB)


def _add_reviewer(client):
    member = client.post("/api/team", json={"name": "Reader", "email": REVIEWER[0],
                                            "password": REVIEWER[1], "role": "reviewer"})
    assert member.status_code == 201, member.text


def _as_reviewer(client):
    login_as(client, *REVIEWER)


def _project(tmp_path):
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text("requests==2.28.0\n")
    return root


def _owner_id(app):
    with app.state.session_factory() as db:
        return db.scalars(select(User).where(User.email == OWNER[0])).one().id


def _plant_scan(app, owner_id, *, sbom=None, with_component=False):
    with app.state.session_factory() as db:
        scan = SbomScan(target="/tmp/gaps-matrix-scan", tool="pending",
                        status="completed", created_by=owner_id, sbom=sbom)
        db.add(scan)
        db.flush()
        component_id = None
        if with_component:
            component = SbomComponent(scan_id=scan.id, name="requests",
                                      version="2.28.0", ecosystem="PyPI",
                                      purl="pkg:pypi/requests@2.28.0")
            db.add(component)
            db.flush()
            component_id = component.id
        db.commit()
        return scan.id, component_id


def _import_payload(client):
    payload = cloud_payload()
    imported = client.post("/api/inventories/import",
                           json={"name": "Matrix import", "payload": payload})
    assert imported.status_code == 201, imported.text
    return imported.json()


# --- §2 data sources: all kinds ---------------------------------------------

def test_gaps_owner_can_create_local_source_collaborator_and_reviewer_denied(workspace, tmp_path):
    """Matrix §2.1: create is owner-only for every kind (was postgres-only)."""
    client, app, settings, _ = workspace
    sign_in(client)
    root = _project(tmp_path)
    _as_owner(client)
    created = client.post("/api/data-sources", json={
        "kind": "local_directory", "name": "Owner project", "path": str(root)})
    assert created.status_code == 201, created.text
    add_collaborator(client)
    _as_collab(client)
    denied = client.post("/api/data-sources", json={
        "kind": "local_directory", "name": "Collab project", "path": str(root)})
    assert denied.status_code == 403, denied.text
    assert denied.json()["detail"] == OWNER_ONLY
    with app.state.session_factory() as db:
        from backend.app.database import DataSource
        assert db.scalar(select(func.count()).select_from(DataSource)) == 1
    _as_owner(client)
    _add_reviewer(client)
    _as_reviewer(client)
    assert client.post("/api/data-sources", json={
        "kind": "local_directory", "name": "Reader project",
        "path": str(root)}).status_code == 403


def test_gaps_owner_can_update_local_source_collaborator_denied_and_unchanged(workspace, tmp_path):
    """Matrix §2.2: PUT (incl. rename/disable) is owner-only for every kind."""
    client, app, settings, _ = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "Project", path=str(_project(tmp_path)))
    add_collaborator(client)
    _as_collab(client)
    denied = client.put(f"/api/data-sources/{source['id']}",
                        json={"name": "renamed by collaborator"})
    assert denied.status_code == 403, denied.text
    _as_owner(client)
    renamed = client.put(f"/api/data-sources/{source['id']}",
                         json={"name": "renamed by owner"})
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["name"] == "renamed by owner"
    _add_reviewer(client)
    _as_reviewer(client)
    assert client.put(f"/api/data-sources/{source['id']}",
                      json={"name": "renamed by reviewer"}).status_code == 403
    _as_owner(client)
    assert client.get(f"/api/data-sources/{source['id']}").json()["name"] == "renamed by owner"


def test_gaps_owner_can_test_and_sync_local_source_collaborator_denied(workspace, tmp_path):
    """Matrix §2.3/§2.4: test + sync are owner-only for every kind."""
    client, app, settings, _ = workspace
    sign_in(client)
    source = make_source(client, "local_directory", "Project", path=str(_project(tmp_path)))
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/data-sources/{source['id']}/test").status_code == 403
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 403
    _as_owner(client)
    assert client.post(f"/api/data-sources/{source['id']}/test").status_code == 200
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 202
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(f"/api/data-sources/{source['id']}/test").status_code == 403
    assert client.post(f"/api/data-sources/{source['id']}/sync").status_code == 403


def test_gaps_missing_source_is_404_for_collaborator_not_403(workspace):
    """Gate-after-404: a collaborator probing a missing source learns 404."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.put("/api/data-sources/missing", json={"name": "x"}).status_code == 404
    assert client.post("/api/data-sources/missing/test").status_code == 404
    assert client.post("/api/data-sources/missing/sync").status_code == 404


# --- §7 SBOM scans: all scans -------------------------------------------------

def test_gaps_owner_can_create_unlinked_and_local_scan_collaborator_denied(workspace, tmp_path):
    """Matrix §7.1: scan create is owner-only, linked or unlinked."""
    client, app, settings, _ = workspace
    sign_in(client)
    root = _project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    _as_owner(client)
    unlinked = client.post("/api/sbom-scans", json={"target": str(root)})
    assert unlinked.status_code == 201, unlinked.text
    linked = client.post("/api/sbom-scans",
                         json={"target": str(root), "source_id": source["id"]})
    assert linked.status_code == 201, linked.text
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/sbom-scans", json={"target": str(root)}).status_code == 403
    assert client.post("/api/sbom-scans",
                       json={"target": str(root), "source_id": source["id"]}).status_code == 403
    _as_owner(client)
    _add_reviewer(client)
    _as_reviewer(client)
    assert client.post("/api/sbom-scans", json={"target": str(root)}).status_code == 403


def test_gaps_collaborator_create_scan_missing_source_is_404_and_bad_path_is_403(workspace, tmp_path):
    """Matrix §7.1 + NF5 ordering kept: 404 (missing source) -> 403
    (collaborator) -> 422 (bad path, owner only)."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/sbom-scans", json={
        "target": "/nonexistent/path-xyz", "source_id": "missing"}).status_code == 404
    assert client.post("/api/sbom-scans", json={
        "target": "/nonexistent/path-xyz"}).status_code == 403
    _as_owner(client)
    assert client.post("/api/sbom-scans", json={
        "target": "/nonexistent/path-xyz"}).status_code == 422


def test_gaps_owner_can_rescan_collaborator_and_reviewer_denied(workspace, tmp_path):
    """Matrix §7.2: rescan is owner-only for every scan."""
    client, app, settings, _ = workspace
    sign_in(client)
    scan = client.post("/api/sbom-scans", json={"target": str(_project(tmp_path))}).json()
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/sbom-scans/{scan['id']}/rescan").status_code == 403
    _as_owner(client)
    rescanned = client.post(f"/api/sbom-scans/{scan['id']}/rescan")
    assert rescanned.status_code == 201, rescanned.text
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(f"/api/sbom-scans/{scan['id']}/rescan").status_code == 403


def test_gaps_owner_can_rederive_planted_sbom_collaborator_denied(workspace):
    """Matrix §7.3: rederive is owner-only; owner re-derive succeeds."""
    client, app, settings, _ = workspace
    sign_in(client)
    scan_id, _ = _plant_scan(app, _owner_id(app), sbom={
        "bomFormat": "CycloneDX",
        "components": [{"name": "requests", "version": "2.28.0",
                        "purl": "pkg:pypi/requests@2.28.0"}]})
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/sbom-scans/{scan_id}/rederive").status_code == 403
    _as_owner(client)
    rederived = client.post(f"/api/sbom-scans/{scan_id}/rederive")
    assert rederived.status_code == 200, rederived.text
    assert rederived.json()["components"] == 1
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(f"/api/sbom-scans/{scan_id}/rederive").status_code == 403


def test_gaps_owner_can_flag_stale_collaborator_denied(workspace):
    """Matrix §7.4: flag-stale is owner-only for every scan."""
    client, app, settings, _ = workspace
    sign_in(client)
    scan_id, component_id = _plant_scan(app, _owner_id(app), with_component=True)
    add_collaborator(client)
    _as_collab(client)
    assert client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale").status_code == 403
    _as_owner(client)
    flagged = client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale")
    assert flagged.status_code == 200, flagged.text
    assert flagged.json()["component_id"] == component_id
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(
        f"/api/sbom-scans/{scan_id}/components/{component_id}/flag-stale").status_code == 403


# --- §5.1 inventory import / §9 monitors / §12.4 incident attach ----------

def test_gaps_owner_can_import_inventory_collaborator_and_reviewer_denied(workspace):
    """Matrix §5.1: inventory import is owner-only (evidence ingestion)."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    denied = client.post("/api/inventories/import",
                         json={"name": "Collab import", "payload": cloud_payload()})
    assert denied.status_code == 403, denied.text
    _as_owner(client)
    imported = client.post("/api/inventories/import",
                           json={"name": "Owner import", "payload": cloud_payload()})
    assert imported.status_code == 201, imported.text
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post("/api/inventories/import",
                       json={"name": "Reader import",
                             "payload": cloud_payload()}).status_code == 403


def _monitor_setup(client, app, settings):
    """A saved assessment with a certificate + a bound evidence source."""
    saved = saved_assessment((client, app, settings))
    snapshot = client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]
    source = client.post("/api/evidence-sources", json={
        "name": "Matrix evidence feed", "account_id": snapshot["account_id"],
        "regions": snapshot["regions"]})
    assert source.status_code == 201, source.text
    submitted = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": saved["snapshot_id"], "idempotency_key": "gaps-matrix-1"})
    assert submitted.status_code == 201, submitted.text
    return saved, source.json()


def test_gaps_owner_can_create_and_update_evidence_monitor(workspace):
    """Matrix §9.1/§9.2: evidence monitors are owner-only."""
    client, app, settings, tmp_path = workspace
    # NOTE: saved_assessment() signs in as the owner itself; do not
    # sign in before calling it (a second setup would 409).
    saved, source = _monitor_setup(client, app, settings)
    body = {"source_id": source["id"], "interval_seconds": 10,
            "max_snapshot_age_seconds": 60, "enabled": True}
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                       json=body).status_code == 403
    _as_owner(client)
    created = client.post(f"/api/analyses/{saved['id']}/evidence-monitors", json=body)
    assert created.status_code == 201, created.text
    monitor = created.json()
    edit = {key: monitor[key] for key in
            ("interval_seconds", "max_snapshot_age_seconds", "enabled")}
    _as_collab(client)
    assert client.put(f"/api/evidence-monitors/{monitor['id']}", json=edit,
                      headers={"If-Match": str(monitor["revision"])}).status_code == 403
    _as_owner(client)
    updated = client.put(f"/api/evidence-monitors/{monitor['id']}",
                         json={**edit, "enabled": False},
                         headers={"If-Match": str(monitor["revision"])})
    assert updated.status_code == 200, updated.text
    assert updated.json()["enabled"] is False
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(f"/api/analyses/{saved['id']}/evidence-monitors",
                       json=body).status_code == 403


def test_gaps_owner_can_attach_incident_evidence_collaborator_reports_but_cannot_attach(workspace):
    """Matrix §12.4 (owner-only attach) + §12.1 (collaborator may report)."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    reported = client.post("/api/incidents", json={
        "kind": "manual", "severity": "high", "title": "Collab report",
        "message": "Reported by the collaborator."})
    assert reported.status_code == 201, reported.text
    incident_id = reported.json()["id"]
    denied = client.post(f"/api/incidents/{incident_id}/evidence",
                         json={"kind": "note", "reference": "",
                               "note": "Collaborator note."})
    assert denied.status_code == 403, denied.text
    _as_owner(client)
    attached = client.post(f"/api/incidents/{incident_id}/evidence",
                           json={"kind": "note", "reference": "",
                                 "note": "Owner note."})
    assert attached.status_code == 200, attached.text
    assert attached.json()["details"]["evidence_links"][0]["note"] == "Owner note."
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(f"/api/incidents/{incident_id}/evidence",
                       json={"kind": "note", "reference": "",
                             "note": "Reader note."}).status_code == 403


# --- §15.3 evidence review / §14.7 rebuild / §11.1 live AWS scan ----------

def test_gaps_owner_can_create_evidence_review_collaborator_denied(workspace, monkeypatch):
    """Matrix §15.3: creating an evidence review is owner-only."""
    client, app, settings, tmp_path = workspace
    # NOTE: saved_assessment() signs in as the owner itself; do not
    # sign in before calling it (a second setup would 409).
    saved = saved_assessment((client, app, settings))
    snapshot = client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]
    instant = datetime.fromisoformat(
        snapshot["collected_at"].replace("Z", "+00:00")).astimezone(timezone.utc)
    monkeypatch.setattr(main_module, "evidence_review_time", lambda: instant)
    body = {"comparison_snapshot_id": saved["snapshot_id"],
            "max_snapshot_age_seconds": 60}
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/analyses/{saved['id']}/evidence-reviews",
                       json=body).status_code == 403
    _as_owner(client)
    created = client.post(f"/api/analyses/{saved['id']}/evidence-reviews", json=body)
    assert created.status_code == 201, created.text
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post(f"/api/analyses/{saved['id']}/evidence-reviews",
                       json=body).status_code == 403


def test_gaps_owner_can_rebuild_release_collaborator_and_reviewer_denied(workspace):
    """Matrix §14.7: lab-release rebuild is owner-only (execution)."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/lab/releases/1.0/rebuild").status_code == 403
    _as_owner(client)
    queued = client.post("/api/lab/releases/1.0/rebuild")
    assert queued.status_code == 202, queued.text
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post("/api/lab/releases/1.0/rebuild").status_code == 403


def test_gaps_owner_can_queue_live_aws_scan_job_collaborator_denied(workspace):
    """Matrix §11.1: queuing a live AWS scan job is owner-only."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/jobs/scan",
                       json={"regions": ["us-east-1"]}).status_code == 403
    _as_owner(client)
    queued = client.post("/api/jobs/scan", json={"regions": ["us-east-1"]})
    assert queued.status_code == 202, queued.text
    _add_reviewer(client)
    _as_owner(client)
    _as_reviewer(client)
    assert client.post("/api/jobs/scan",
                       json={"regions": ["us-east-1"]}).status_code == 403


# --- Collaborator-operable rows + reads stay allowed -------------------------

def test_gaps_collaborator_operable_rows_still_allowed(workspace):
    """Matrix §6.1/§6.2, §8.1 (missing-row 404, not 403), §11.2, §14.2:
    routine collaborator work is unchanged — except evidence intake,
    which is owner-only since Addendum 401 (a collaborator could
    otherwise create an evidence source)."""
    client, app, settings, _ = workspace
    sign_in(client)
    imported = _import_payload(client)
    add_collaborator(client)
    _as_collab(client)
    # Evidence intake is owner-only (Addendum 401): the collaborator
    # is denied at creation, the owner creates and submits, and the
    # collaborator is denied at submission too.
    denied = client.post("/api/evidence-sources", json={
        "name": "Collab feed", "account_id": "123456789012",
        "regions": ["ap-south-1"]})
    assert denied.status_code == 403, denied.text
    _as_owner(client)
    source = client.post("/api/evidence-sources", json={
        "name": "Owner feed", "account_id": "123456789012",
        "regions": ["ap-south-1"]})
    assert source.status_code == 201, source.text
    submitted = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": imported["id"], "idempotency_key": "gaps-allow-1"})
    assert submitted.status_code == 201, submitted.text
    _as_collab(client)
    blocked = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": imported["id"], "idempotency_key": "gaps-allow-2"})
    assert blocked.status_code == 403, blocked.text
    # Vulnerability review on a missing finding is 404, not 403: the
    # collaborator is not gated out of triage.
    assert client.post("/api/vulnerabilities/missing/review",
                       json={"note": "checked"}).status_code == 404
    # Lab verify is a pure computation + audit row.
    assert client.post("/api/lab/verify", json={}).status_code == 200
    # Analysis job queueing stays collaborator-operable (contract pinned).
    _as_owner(client)
    contract = client.post("/api/contracts", json=_contract_body(imported["id"]))
    assert contract.status_code == 201, contract.text
    _as_collab(client)
    queued = client.post("/api/jobs/analyze", json={
        "contract_id": contract.json()["id"],
        "bounds": {"attack_depth": 3, "recovery_depth": 8, "max_states": 20000,
                   "timeout_seconds": 60}})
    assert queued.status_code == 202, queued.text


def test_gaps_reads_allowed_for_all_roles_except_owner_only_reads(workspace):
    """Matrix §1.8 + rows 1.3/3.3: every GET is open to all roles except
    GET /api/team and the pg-destination audit trail (owner-only)."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _add_reviewer(client)
    dest = client.post("/api/pg-destinations", json={"host": "127.0.0.1"})
    assert dest.status_code == 201, dest.text
    for who in (_as_collab, _as_reviewer):
        who(client)
        for path in ("/api/overview", "/api/inventories", "/api/data-sources",
                     "/api/sbom-scans", "/api/contracts", "/api/analyses",
                     "/api/jobs", "/api/incidents", "/api/evidence-sources",
                     "/api/pg-destinations", "/api/team/access"):
            assert client.get(path).status_code == 200, (who.__name__, path)
        assert client.get("/api/team").status_code == 403
        assert client.get(f"/api/pg-destinations/{dest.json()['id']}/audit").status_code == 403
    _as_owner(client)
    assert client.get("/api/team").status_code == 200
    assert client.get(f"/api/pg-destinations/{dest.json()['id']}/audit").status_code == 200


# --- NF2 MERGE-CONFIRMATION (fix-round-owned; behaviour asserted, not fixed here)

def test_gaps_merge_confirmation_nf2_contract_put_delete_are_403(workspace):
    """MERGE-CONFIRMATION (NF2, fix-round-owned): collaborator PUT/DELETE
    on a contract is 403 and the contract is unchanged. Worker D changed
    nothing on these routes."""
    client, app, settings, _ = workspace
    sign_in(client)
    imported = _import_payload(client)
    contract = client.post("/api/contracts", json=_contract_body(imported["id"]))
    assert contract.status_code == 201, contract.text
    contract_id = contract.json()["id"]
    add_collaborator(client)
    _as_collab(client)
    # A well-formed update body (the verdict's exact case: rpo 60 -> 0).
    # Built from the create body, not the contract view: the view carries
    # id/version/created_at fields the Strict body model rejects, which
    # would 422 before the gate runs.
    body = _contract_body(imported["id"])
    body["rpo_minutes"] = 0
    assert client.put(f"/api/contracts/{contract_id}", json=body).status_code == 403
    assert client.delete(f"/api/contracts/{contract_id}").status_code == 403
    _as_owner(client)
    kept = client.get(f"/api/contracts/{contract_id}").json()
    assert kept["rpo_minutes"] == 60, kept


def test_gaps_merge_confirmation_nf2_incident_resolve_status_are_403(workspace):
    """MERGE-CONFIRMATION (NF2, fix-round-owned): collaborator incident
    resolve/status/recovery-decision are 403; status is unchanged."""
    client, app, settings, _ = workspace
    sign_in(client)
    incident = client.post("/api/incidents", json={
        "kind": "manual", "severity": "high", "title": "NF2 confirm",
        "message": "Confirm the incident gate."})
    assert incident.status_code == 201, incident.text
    incident_id = incident.json()["id"]
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/incidents/{incident_id}/resolve").status_code == 403
    assert client.post(f"/api/incidents/{incident_id}/status",
                       json={"status": "investigating"}).status_code == 403
    assert client.post(f"/api/incidents/{incident_id}/recovery-decision",
                       json={"alternative_id": "rp-a", "source": "analysis",
                             "rationale": "confirm"}).status_code == 403
    _as_owner(client)
    assert client.get("/api/incidents").json()["items"][0]["status"] == "open"


def test_gaps_merge_confirmation_nf2_job_cancel_is_owner_or_creator_only(workspace, tmp_path):
    """MERGE-CONFIRMATION (NF2 same-class, fix-round-owned): a
    collaborator may cancel their own queued job but not the owner's."""
    client, app, settings, _ = workspace
    sign_in(client)
    add_collaborator(client)
    _as_owner(client)
    owner_scan = client.post("/api/sbom-scans", json={"target": str(_project(tmp_path))})
    assert owner_scan.status_code == 201, owner_scan.text
    jobs = client.get("/api/jobs", params={"limit": 200}).json()["items"]
    # job_view exposes no params: the owner's scan is the only sbom_scan
    # job in this fresh workspace, so kind + status identifies it.
    owner_jobs = [j for j in jobs if j["kind"] == "sbom_scan"
                  and j["status"] in ("queued", "running")]
    assert len(owner_jobs) == 1, jobs
    owner_job_id = owner_jobs[0]["id"]
    _as_collab(client)
    assert client.post(f"/api/jobs/{owner_job_id}/cancel").status_code == 403
    own_scan = client.post("/api/sbom-scans", json={"target": str(_project(tmp_path))})
    assert own_scan.status_code == 403, own_scan.text  # scans are owner-only (§7.1)
    # The collaborator's own job: a local-lab job is collaborator-operable (§11.3).
    own_job = client.post("/api/jobs/local-lab", json={
        "adapter": "sqlite", "authorize_disposable_failure": True})
    assert own_job.status_code == 202, own_job.text
    cancelled = client.post(f"/api/jobs/{own_job.json()['id']}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"


def test_gaps_merge_confirmation_nf2_same_class_routes_are_403(workspace):
    """MERGE-CONFIRMATION (NF2 same-class, fix-round-owned): containment
    create, live-env start/stop and inventory delete are 403 for a
    collaborator; evidence sources stay collaborator-operable (§6)."""
    client, app, settings, _ = workspace
    sign_in(client)
    imported = _import_payload(client)
    contract = client.post("/api/contracts", json=_contract_body(imported["id"]))
    assert contract.status_code == 201, contract.text
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/containment-policies", json={
        "contract_id": contract.json()["id"], "name": "Block",
        "operations": ["deny"]}).status_code == 403
    assert client.post("/api/live-environment/start").status_code == 403
    assert client.post("/api/live-environment/stop").status_code == 403
    assert client.delete(f"/api/inventories/{imported['id']}").status_code == 403
    _as_owner(client)
    assert client.get(f"/api/inventories/{imported['id']}").status_code == 200
