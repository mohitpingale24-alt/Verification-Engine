"""NF2 + NF5 + DELETE-inventory 500 — consolidated fix round (Worker C).

Sources: formal round-2 verdict
`acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md` §2 (independent
confirmations) and §7 items 1, 3, 6 (fix list); independent review
`acceptance/independent-review-integrated-r2.md` §4 NF2/NF5.

NF2 (verdict §2 + §7.1): as collaborator, PUT /api/contracts/{id}
(rename + rpo_minutes 60->0) -> 200, version 1->2, rpo now 0; DELETE a
second owner contract -> 204, owner GET -> 404 (really gone); incident
open->investigating -> 200, POST /resolve -> 200, status resolved.
Fix: contract create/update/delete and incident
resolve/status/recovery-decision are owner-only, matching the existing
owner-only approval endpoints. The tests below reproduce the verdict's
exact cases (PUT rpo 60->0, DELETE really gone, resolve 200/200) and
assert they are now 403 with the objects unchanged. Same-class routes
are dispositioned in the same file, each with a pinning regression
test (verdict §7.1 requires one per decision):
DELETE /api/inventories/{id} owner-only; POST /api/containment-policies
owner-only; POST /api/jobs/{id}/cancel owner-or-creator (verdict §2
spot-check: collaborator cancel of the owner's queued job -> 200
pre-fix, now 403 — pinned by its own test);
POST /api/live-environment/start|stop owner-only;
POST /api/evidence-sources + /submissions stay collaborator-operable
(accepted scope: evidence intake, idempotent + audited, references
existing inventories only).

DELETE-inventory 500 (verdict §2 + §7.3): DELETE of a sync-produced
inventory returned 500 (sqlite FK: collection_runs.inventory_id, NO
ACTION) because the 409 guard never checked collection_runs, leaving
3 CONTAINS + 1 DERIVED_FROM edges active (4 total — the reviewer's
"3" counted only the CONTAINS set). Fix: null the run's inventory_id
(the column is already nullable — run history is preserved, it just no
longer points at a deleted snapshot) and supersede the inventory's
derived edges (remove_data_source precedent: rows survive as
superseded history, never deleted), so no active orphan edges remain.
Guarding the run with 409 was rejected: every sync-produced inventory
has a run, so it would make those inventories undeletable forever. The
live-reference 409s (contract / analysis / evidence review /
submission / active job) are unchanged.

NF5: POST /api/sbom-scans validated the filesystem path BEFORE the
source lookup (404) and the postgres owner gate (403), so a
collaborator could distinguish a missing source from an existing
postgres source. Fix: resolve the source and apply the gate first, as
rescan/rederive/flag-stale already do.
"""
import json
from sqlalchemy import select

from backend.app.database import (
    CollectionRun,
    DomainRelationship,
    Job,
    RecoverySelection,
    User,
)
from backend.app.worker import Worker
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    make_source,
    seed_own_scan_job,
    sign_in,
    sync_and_drain,
    workspace,
)
from backend.tests.test_data_collection_g3_reassessment import (
    DEVOPS,
    RECOVERY,
    cloud_payload,
    create_contract,
    write_cloud_inventory,
)
from backend.tests.test_engine import configuration

OWNER = ("admin@example.test", "Strong test passphrase 42")
COLLAB = ("collab@example.test", "Colleague passphrase 42")


def _as_owner(client):
    login_as(client, *OWNER)


def _as_collab(client):
    login_as(client, *COLLAB)


def _contract_body(snapshot_id, name="NF2 contract", rpo_minutes=60):
    return {"name": name, "snapshot_id": snapshot_id,
            "workload_id": "i-payments", "compromised_principal_arn": DEVOPS,
            "recovery_principal_arn": RECOVERY, "backup_ids": ["rp-a"],
            "required_key_ids": ["key-x"], "rpo_minutes": rpo_minutes,
            "incident_at": "2026-11-29T10:00:00Z",
            "destination": {"account_id": "123456789012", "region": "ap-south-1",
                            "restore_role_arn": RECOVERY},
            "validation": {"description": "Restore i-payments from rp-a and validate",
                           "evidence_status": "declared"}}


def _setup_contract(client, app, settings, tmp_path):
    """Owner imports a cloud inventory and creates a contract on it."""
    sign_in(client)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud inventory", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    contract = create_contract(client, run["inventory_id"])
    return contract, run["inventory_id"]


def _report_incident(client):
    result = client.post("/api/incidents", json={
        "kind": "manual", "severity": "high", "title": "NF2 probe",
        "message": "Incident owner-gate probe."})
    assert result.status_code == 201, result.text
    return result.json()["id"]


def _seed_selection(app, owner_id):
    # A lab-sourced selection: the table requires exactly one of
    # analysis_id / lab_run_id (ck_recovery_selection_single_source),
    # so seed a minimal lab run to point at. The recovery-decision
    # endpoint only looks the selection up by (alternative_id, source).
    from backend.app.database import LabRun
    with app.state.session_factory() as db:
        run = LabRun(status="succeeded", result={}, created_by=owner_id)
        db.add(run)
        db.flush()
        record = RecoverySelection(source="lab", analysis_id=None,
                                   lab_run_id=run.id, contract_id=None,
                                   alternative_id="alt-1", status="selected",
                                   rationale="seeded for NF2 probe",
                                   created_by=owner_id)
        db.add(record)
        db.commit()
        return record.id


# --- NF2 core: contracts -----------------------------------------------------

def test_nf2_collaborator_put_rewrite_contract_is_403_and_contract_unchanged(workspace):
    # Verdict §2 exact case: rename + rpo_minutes 60->0 returned 200
    # (version 1->2, rpo now 0) pre-fix. Now 403, contract unchanged.
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    weakened = _contract_body(snapshot_id, name="Renamed by collaborator",
                              rpo_minutes=0)
    result = client.put(f"/api/contracts/{contract['id']}", json=weakened)
    assert result.status_code == 403, result.text
    _as_owner(client)
    after = client.get(f"/api/contracts/{contract['id']}").json()
    assert after["name"] == "Gate reassessment contract"
    assert after["rpo_minutes"] == 60
    assert after["version"] == 1


def test_nf2_collaborator_create_contract_is_403(workspace):
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/contracts",
                         json=_contract_body(snapshot_id, name="Collab contract"))
    assert result.status_code == 403, result.text
    _as_owner(client)
    assert len(client.get("/api/contracts").json()["items"]) == 1


def test_nf2_collaborator_delete_contract_is_403(workspace):
    # Verdict §2 exact case: DELETE -> 204 pre-fix, owner GET -> 404
    # (really gone). Now 403 and the contract still exists.
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    assert client.delete(f"/api/contracts/{contract['id']}").status_code == 403
    _as_owner(client)
    assert client.get(f"/api/contracts/{contract['id']}").status_code == 200


def test_nf2_owner_contract_put_delete_still_work(workspace):
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    renamed = client.put(f"/api/contracts/{contract['id']}",
                         json=_contract_body(snapshot_id, name="Owner rename",
                                             rpo_minutes=200),
                         headers={"If-Match": str(contract["version"])})
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["name"] == "Owner rename"
    assert renamed.json()["rpo_minutes"] == 200
    assert renamed.json()["version"] == 2
    assert client.delete(f"/api/contracts/{contract['id']}").status_code == 204
    assert client.get(f"/api/contracts/{contract['id']}").status_code == 404


def test_nf2_contract_put_on_missing_contract_is_404_for_collaborator(workspace):
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    assert client.put("/api/contracts/no-such-contract",
                      json=_contract_body(snapshot_id)).status_code == 404
    assert client.delete("/api/contracts/no-such-contract").status_code == 404


def test_nf2_fresh_analysis_on_unweakened_contract_still_verifies(workspace):
    """No behaviour change to the verifier itself: the owner PUTs the
    contract unchanged, then a fresh analysis job runs the engine and
    still produces its verdict (violation for this fixture, as in L8)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    snapshot, contract_body = configuration(
        ["kms:PutKeyPolicy", "backup:DeleteRecoveryPoint"], locked=False)
    for resource in snapshot["resources"]:
        resource["name"] = resource["id"].rsplit("/", 1)[-1]
    for principal in snapshot["principals"]:
        principal["name"] = principal["arn"].rsplit("/", 1)[-1]
    imported = client.post("/api/inventories/import",
                           json={"name": "NF2 import", "payload": snapshot})
    assert imported.status_code == 201, imported.text
    contract_body["snapshot_id"] = imported.json()["id"]
    created = client.post("/api/contracts", json=contract_body)
    assert created.status_code == 201, created.text
    contract_id = created.json()["id"]
    # Owner re-saves the contract unchanged (version bump only).
    put = client.put(f"/api/contracts/{contract_id}", json=contract_body,
                     headers={"If-Match": str(created.json()["version"])})
    assert put.status_code == 200, put.text
    assert put.json()["version"] == 2
    queued = client.post("/api/jobs/analyze",
                         json={"contract_id": contract_id,
                               "bounds": {"timeout_seconds": 60}})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once() is True
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    analysis = client.get(f"/api/analyses/{job['result_id']}").json()
    assert analysis["status"] == "violation", analysis


# --- NF2 core: incidents -----------------------------------------------------

def test_nf2_collaborator_incident_status_and_resolve_are_403(workspace):
    # Verdict §2 exact case: open->investigating -> 200, POST /resolve
    # -> 200, status resolved, pre-fix. Now both 403, incident unchanged.
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.post(f"/api/incidents/{incident_id}/status",
                       json={"status": "investigating"}).status_code == 403
    assert client.post(f"/api/incidents/{incident_id}/resolve").status_code == 403
    _as_owner(client)
    assert client.get("/api/incidents").json()["items"][0]["status"] == "open"


def test_nf2_collaborator_incident_recovery_decision_is_403(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    with app.state.session_factory() as db:
        owner_id = db.scalars(select(User)).first().id
    _seed_selection(app, owner_id)
    add_collaborator(client)
    _as_collab(client)
    result = client.post(f"/api/incidents/{incident_id}/recovery-decision",
                         json={"alternative_id": "alt-1", "source": "lab",
                               "rationale": "collaborator decision"})
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post(f"/api/incidents/{incident_id}/recovery-decision",
                        json={"alternative_id": "alt-1", "source": "lab",
                              "rationale": "owner decision"})
    assert owned.status_code == 200, owned.text
    assert owned.json()["details"]["recovery_decision"]["alternative_id"] == "alt-1"


def test_nf2_owner_incident_lifecycle_still_works(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    incident_id = _report_incident(client)
    assert client.post(f"/api/incidents/{incident_id}/status",
                       json={"status": "investigating"}).status_code == 200
    resolved = client.post(f"/api/incidents/{incident_id}/resolve")
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "resolved"
    # Collaborator reporting a new incident is still allowed (reporting
    # is not mutation of the triage state).
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/incidents", json={
        "kind": "manual", "severity": "low", "title": "Collab report",
        "message": "Reported by collaborator."}).status_code == 201


def test_nf2_incident_status_on_missing_incident_is_404_for_collaborator(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    _report_incident(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/incidents/no-such-incident/status",
                       json={"status": "investigating"}).status_code == 404
    assert client.post("/api/incidents/no-such-incident/resolve").status_code == 404


# --- DELETE inventory: the 500 defect ----------------------------------------

def _sync_produced_inventory(client, app, settings, tmp_path):
    """A cloud_import sync: run -> promoted inventory + derived edges.

    The payload declares 3 CONTAINS relationships, so promotion writes
    exactly the verdict §2 edge shape: 3 CONTAINS + 1 DERIVED_FROM
    (4 active edges, all evidenced by the inventory).
    """
    sign_in(client)
    payload = cloud_payload()
    payload["relationships"] = [
        {"kind": "contains", "source": "vault-1", "target": "rp-a"},
        {"kind": "contains", "source": "i-payments", "target": "vol-1"},
        {"kind": "contains", "source": "vault-1", "target": "key-x"},
    ]
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(payload))
    source = make_source(client, "cloud_import", "Cloud inventory", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["inventory_id"], run
    return run["inventory_id"], run["id"]


def test_delete_sync_produced_inventory_is_204_and_no_orphan_active_edges(workspace):
    client, app, settings, tmp_path = workspace
    inventory_id, run_id = _sync_produced_inventory(client, app, settings, tmp_path)
    with app.state.session_factory() as db:
        active_before = db.scalars(select(DomainRelationship).where(
            DomainRelationship.status == "active",
            DomainRelationship.evidence_id == inventory_id,
            DomainRelationship.evidence_kind == "inventory")).all()
        # Verdict §2 corrected count: 3 CONTAINS + 1 DERIVED_FROM = 4.
        assert len(active_before) == 4, \
            [(e.rel_type, e.source_id, e.target_id) for e in active_before]
        assert sorted(e.rel_type for e in active_before) == [
            "CONTAINS", "CONTAINS", "CONTAINS", "DERIVED_FROM"]
        run_before = db.get(CollectionRun, run_id)
        assert run_before.inventory_id == inventory_id
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 204, result.text
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404
    with app.state.session_factory() as db:
        # The run survives (history) but no longer points at the deleted
        # snapshot — this is the FK fix (null, not cascade-delete).
        assert db.get(CollectionRun, run_id) is not None
        assert db.get(CollectionRun, run_id).inventory_id is None
        # No active edge may still name the deleted inventory: neither
        # as evidence nor as an endpoint.
        orphans = db.scalars(select(DomainRelationship).where(
            DomainRelationship.status == "active")).all()
        assert not [e for e in orphans
                    if e.evidence_id == inventory_id
                    or (e.source_type == "INVENTORY" and e.source_id == inventory_id)
                    or (e.target_type == "INVENTORY" and e.target_id == inventory_id)], \
            [(e.rel_type, e.source_type, e.source_id, e.target_type, e.target_id)
             for e in orphans
             if e.evidence_id == inventory_id
             or (e.source_type == "INVENTORY" and e.source_id == inventory_id)
             or (e.target_type == "INVENTORY" and e.target_id == inventory_id)]
        retired = db.scalars(select(DomainRelationship).where(
            DomainRelationship.evidence_id == inventory_id,
            DomainRelationship.evidence_kind == "inventory")).all()
        assert len(retired) == 4, \
            [(e.rel_type, e.status) for e in retired]
        assert all(e.status == "superseded" for e in retired)
        assert all(e.invalidation_reason == "inventory_deleted" for e in retired)


def test_delete_imported_unreferenced_inventory_still_204(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    imported = client.post("/api/inventories/import",
                           json={"name": "Plain import",
                                 "payload": cloud_payload()})
    assert imported.status_code == 201, imported.text
    inventory_id = imported.json()["id"]
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404


def test_delete_inventory_still_409_when_referenced_by_contract(workspace):
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    assert client.delete(f"/api/inventories/{snapshot_id}").status_code == 409
    _as_owner(client)
    assert client.get(f"/api/inventories/{snapshot_id}").status_code == 200


# --- Same-class dispositions ---------------------------------------------------

def test_sameclass_collaborator_delete_inventory_is_403(workspace):
    client, app, settings, tmp_path = workspace
    inventory_id, _run_id = _sync_produced_inventory(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 403
    _as_owner(client)
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200


def test_sameclass_containment_policy_owner_only(workspace):
    client, app, settings, tmp_path = workspace
    contract, snapshot_id = _setup_contract(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    body = {"contract_id": contract["id"], "name": "Collab policy",
            "operations": ["deny"]}
    assert client.post("/api/containment-policies", json=body).status_code == 403
    _as_owner(client)
    created = client.post("/api/containment-policies", json={
        "contract_id": contract["id"], "name": "Owner policy",
        "operations": ["deny"]})
    assert created.status_code == 201, created.text
    assert created.json()["name"] == "Owner policy"


def test_verdict_spotcheck_collaborator_cancel_owner_queued_job_is_403(workspace):
    """Verdict §2 spot-check, pinned: pre-fix, a collaborator POST
    /api/jobs/{id}/cancel on the owner's queued sbom_scan job returned
    200 and the job was cancelled. Owner-or-creator disposition: only
    the owner (or the job's creator) may cancel it now."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    with app.state.session_factory() as db:
        job_id = db.scalars(select(Job).where(
            Job.kind == "sbom_scan")).first().id
    add_collaborator(client)
    _as_collab(client)
    result = client.post(f"/api/jobs/{job_id}/cancel")
    assert result.status_code == 403, result.text
    _as_owner(client)
    assert client.get(f"/api/jobs/{job_id}").json()["status"] == "queued"


def test_sameclass_job_cancel_owner_or_creator_only(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    # Owner queues a job (a scan job stays queued: worker disabled).
    root = tmp_path / "project"
    root.mkdir()
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    created = client.post("/api/sbom-scans", json={"target": str(root)})
    assert created.status_code == 201, created.text
    with app.state.session_factory() as db:
        job_id = db.scalars(select(Job)).first().id
    add_collaborator(client)
    _as_collab(client)
    # Someone else's job: 403, job stays queued.
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 403
    _as_owner(client)
    assert client.get(f"/api/jobs/{job_id}").json()["status"] == "queued"
    # The collaborator's own job: cancellable.
    # (Seeded directly — Task 4C closed the API create path for
    # collaborators, so the job cannot be queued through it any more.
    # The cancel route's owner-or-creator rule is what is pinned here.)
    _as_collab(client)
    own_job_id = seed_own_scan_job(app, tmp_path, COLLAB[0])
    cancelled = client.post(f"/api/jobs/{own_job_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    # And the owner can still cancel a collaborator's job.
    _as_owner(client)
    second = client.post("/api/sbom-scans", json={"target": str(root)})
    assert second.status_code == 201, second.text
    _as_collab(client)
    with app.state.session_factory() as db:
        jobs = db.scalars(select(Job).where(Job.status == "queued")).all()
        target = [j for j in jobs if j.id != job_id][0].id
    _as_owner(client)
    assert client.post(f"/api/jobs/{target}/cancel").status_code == 200


def test_sameclass_live_environment_owner_only(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    assert client.post("/api/live-environment/start").status_code == 403
    assert client.post("/api/live-environment/stop").status_code == 403
    _as_owner(client)
    assert client.post("/api/live-environment/start").status_code == 200
    assert client.post("/api/live-environment/stop").status_code == 200


def test_sameclass_evidence_source_and_submission_owner_only(workspace):
    """Owner-only evidence intake (Addendum 401): a collaborator could
    otherwise create an evidence source or submit an inventory — a
    recorded declaration. The dangerous source kind (postgres data
    sources) was already owner-gated elsewhere; this closes the
    evidence-source path the same way. Submissions stay idempotent
    and bounded: they reference only existing inventories."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    imported = client.post("/api/inventories/import",
                           json={"name": "Evidence import",
                                 "payload": cloud_payload()})
    assert imported.status_code == 201, imported.text
    inventory_id = imported.json()["id"]
    add_collaborator(client)
    _as_collab(client)
    denied = client.post("/api/evidence-sources", json={
        "name": "Collab source", "account_id": "123456789012",
        "regions": ["ap-south-1"]})
    assert denied.status_code == 403, denied.text
    _as_owner(client)
    source = client.post("/api/evidence-sources", json={
        "name": "Owner source", "account_id": "123456789012",
        "regions": ["ap-south-1"]})
    assert source.status_code == 201, source.text
    submitted = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": inventory_id, "idempotency_key": "nf2-key-1"})
    assert submitted.status_code == 201, submitted.text
    assert submitted.json()["replayed"] is False
    replayed = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": inventory_id, "idempotency_key": "nf2-key-1"})
    assert replayed.status_code == 201, replayed.text
    assert replayed.json()["replayed"] is True
    # Bounded: a submission may only reference an existing inventory.
    missing = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": "no-such-inventory", "idempotency_key": "nf2-key-2"})
    assert missing.status_code in (404, 422), missing.text
    # A collaborator may not submit against an existing source either.
    _as_collab(client)
    blocked = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": inventory_id, "idempotency_key": "nf2-key-3"})
    assert blocked.status_code == 403, blocked.text


# --- NF5: create-scan gate ordering -------------------------------------------

def test_nf5_collaborator_missing_source_invalid_path_is_404_not_422(workspace):
    """Gate-first order: the source is resolved before path validation,
    so a missing source is 404 even when the path would fail validation
    (previously the path check ran first and returned 422)."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/sbom-scans", json={
        "source_id": "no-such-source", "target": "/outside-approved-roots/xyz"})
    assert result.status_code == 404, result.text


def test_nf5_collaborator_postgres_source_invalid_path_is_403_not_422(workspace):
    """Gate-first order: an existing postgres source is 403 for a
    collaborator even when the path would fail validation — the endpoint
    no longer leaks, via 422-vs-403, whether the source exists or what
    the path check says about it."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    from backend.tests.gate_helpers import approve_pg_destination
    approve_pg_destination(client, "8.8.8.8")
    pg = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "pg",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert pg.status_code == 201, pg.text
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/sbom-scans", json={
        "source_id": pg.json()["id"], "target": "/outside-approved-roots/xyz"})
    assert result.status_code == 403, result.text


def test_nf5_owner_postgres_source_invalid_path_still_422(workspace):
    """The path check still runs for callers who pass the gate."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    from backend.tests.gate_helpers import approve_pg_destination
    approve_pg_destination(client, "8.8.8.8")
    pg = client.post("/api/data-sources", json={
        "kind": "postgres_db", "name": "pg",
        "dsn": "postgresql://user:pass@8.8.8.8:5432/db?sslmode=require"})
    assert pg.status_code == 201, pg.text
    result = client.post("/api/sbom-scans", json={
        "source_id": pg.json()["id"], "target": "/outside-approved-roots/xyz"})
    assert result.status_code == 422, result.text


def test_nf5_collaborator_unlinked_invalid_path_is_403(workspace):
    # Task 4C behaviour change (user-ordered): this test previously pinned
    # collaborator creation of an unlinked scan with an invalid path as
    # 422 ("no source to gate on"). The owner gate now covers every scan
    # target and runs before path validation (NF5 order 404 -> 403 ->
    # 422), so the collaborator is denied at the gate and never learns
    # whether the path is valid. The owner still gets 422: validation
    # runs for the owner.
    # Old expectation: collab invalid path 422.
    # New expectation: collab 403; owner invalid path 422.
    client, app, settings, tmp_path = workspace
    sign_in(client)
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/sbom-scans",
                         json={"target": "/outside-approved-roots/xyz"})
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post("/api/sbom-scans",
                        json={"target": "/outside-approved-roots/xyz"})
    assert owned.status_code == 422, owned.text


def test_nf5_collaborator_local_source_invalid_path_is_403(workspace):
    # Task 4C behaviour change (user-ordered): this test previously pinned
    # collaborator creation of a local-linked scan with an invalid path as
    # 422 ("a non-postgres source is not gated"). The owner gate now covers
    # every scan target and runs before path validation (NF5 order
    # 404 -> 403 -> 422), so the collaborator is denied at the gate. The
    # owner still gets 422: validation runs for the owner.
    # Old expectation: collab invalid path 422.
    # New expectation: collab 403; owner invalid path 422.
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    root.mkdir()
    local = client.post("/api/data-sources", json={
        "kind": "local_directory", "name": "proj", "path": str(root)})
    assert local.status_code == 201, local.text
    add_collaborator(client)
    _as_collab(client)
    result = client.post("/api/sbom-scans", json={
        "source_id": local.json()["id"], "target": "/outside-approved-roots/xyz"})
    assert result.status_code == 403, result.text
    _as_owner(client)
    owned = client.post("/api/sbom-scans", json={
        "source_id": local.json()["id"], "target": "/outside-approved-roots/xyz"})
    assert owned.status_code == 422, owned.text
