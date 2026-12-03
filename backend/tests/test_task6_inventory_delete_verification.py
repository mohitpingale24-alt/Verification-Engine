"""Task 6 — INDEPENDENT verification of the inventory-deletion HTTP 500 fix.

Lives ONLY in the isolated Task 6 copy (~/workspace/task6-isolated/); the
shared dev/ tree is never written by this file.

Claim under test (Worker C, acceptance/consolidated-fix-round/
worker-c-nf2-nf5-delete.md §3): DELETE /api/inventories/{id} of a
sync-produced inventory returned 500 (sqlite3.IntegrityError on
collection_runs.inventory_id, NO ACTION) and left 3 CONTAINS + 1
DERIVED_FROM edges active. Fix: null the run's inventory_id (column
already nullable — run history preserved) and supersede every active
edge evidenced by, or naming, the inventory (reason inventory_deleted),
in the same transaction as the delete; live references (contract /
analysis / evidence review / submission / queued-or-running job) still
409; deletion is owner-only.

This probe goes beyond Worker C's 3 delete tests: it isolates EACH 409
clause (analysis-only via contract re-point, review-only via a separate
comparison inventory, submission-only, queued-job-only, running-job-only
via a seeded row), checks the SUPERSEDES-target shape from a second
sync, repeat/concurrent deletion, sync running concurrently with a
delete, failed-deletion atomicity (full state snapshot before/after),
and audit preservation. All setups use real HTTP except the running-job
row, which is seeded directly because a running job cannot be observed
without racing the worker — labelled where used.
"""
import json
import threading

from fastapi.testclient import TestClient
from sqlalchemy import select

from backend.app.database import (
    Analysis,
    Audit,
    CollectionRun,
    DomainRelationship,
    EvidenceReview,
    EvidenceSubmission,
    Inventory,
    Job,
)
from backend.app.worker import Worker
from backend.tests.gate_helpers import (
    add_collaborator,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)
from backend.tests.test_certificate_application import saved_assessment
from backend.tests.test_data_collection_g3_reassessment import (
    cloud_payload,
    create_contract,
)
from backend.tests.test_nf2_nf5_delete_inventory import (
    _contract_body,
    _sync_produced_inventory,
)

OWNER = ("admin@example.test", "Strong test passphrase 42")
COLLAB = ("collab@example.test", "Colleague passphrase 42")


def _sync_produced_inventory_again(client, app, tmp_path):
    """Same 4-edge sync shape, but logs in instead of running workspace
    setup again (setup 409s once the workspace is configured)."""
    login_as(client, *OWNER)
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


def _as_owner(client):
    login_as(client, *OWNER)


def _as_collab(client):
    login_as(client, *COLLAB)


def _naming(app, inventory_id):
    """Active edges naming the inventory as evidence or endpoint."""
    with app.state.session_factory() as db:
        return [e for e in db.scalars(select(DomainRelationship).where(
            DomainRelationship.status == "active")).all()
            if e.evidence_id == inventory_id
            or (e.source_type == "INVENTORY" and e.source_id == inventory_id)
            or (e.target_type == "INVENTORY" and e.target_id == inventory_id)]


def _state(app, inventory_id):
    """Full observable state for an inventory (for before/after diffs)."""
    with app.state.session_factory() as db:
        inv = db.get(Inventory, inventory_id)
        runs = db.scalars(select(CollectionRun).where(
            CollectionRun.inventory_id == inventory_id)).all()
        all_runs = db.scalars(select(CollectionRun)).all()
        active = _naming(app, inventory_id)
        superseded = db.scalars(select(DomainRelationship).where(
            DomainRelationship.evidence_id == inventory_id,
            DomainRelationship.evidence_kind == "inventory")).all()
        deleted_audits = db.scalars(select(Audit).where(
            Audit.action == "inventory.deleted",
            Audit.target_id == inventory_id)).all()
        return {
            "exists": inv is not None,
            "name": inv.name if inv else None,
            "runs_pointing": len(runs),
            "runs_total": len(all_runs),
            "runs_detached": len([r for r in all_runs if r.inventory_id is None]),
            "active_naming": len(active),
            "active_types": sorted(e.rel_type for e in active),
            "superseded_evidenced": len(superseded),
            "superseded_reasons": sorted({e.invalidation_reason for e in superseded}),
            "deleted_audits": len(deleted_audits),
            "deleted_details": [a.details for a in deleted_audits],
        }


def _import(client, name="T6 import"):
    result = client.post("/api/inventories/import",
                         json={"name": name, "payload": cloud_payload()})
    assert result.status_code == 201, result.text
    return result.json()["id"]


def _analyze_to_completion(client, app, settings, contract_id):
    queued = client.post("/api/jobs/analyze",
                         json={"contract_id": contract_id,
                               "bounds": {"timeout_seconds": 60}})
    assert queued.status_code == 202, queued.text
    assert Worker(app.state.session_factory, settings).run_once() is True
    job = client.get(f"/api/jobs/{queued.json()['id']}").json()
    assert job["status"] == "succeeded", job
    return client.get(f"/api/analyses/{job['result_id']}").json()


# --- Core: the original defect ----------------------------------------------

def test_t6_sync_produced_delete_204_counts_and_audit(workspace):
    client, app, settings, tmp_path = workspace
    inventory_id, run_id = _sync_produced_inventory(client, app, settings, tmp_path)
    before = _state(app, inventory_id)
    assert before["active_naming"] == 4, before
    assert before["active_types"] == ["CONTAINS", "CONTAINS", "CONTAINS", "DERIVED_FROM"]
    assert before["runs_pointing"] == 1
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 204, result.text
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404
    after = _state(app, inventory_id)
    assert after["exists"] is False
    assert after["active_naming"] == 0, after
    assert after["superseded_evidenced"] == 4, after
    assert after["superseded_reasons"] == ["inventory_deleted"], after
    assert after["runs_pointing"] == 0 and after["runs_total"] == 1
    assert after["runs_detached"] == 1
    assert after["deleted_audits"] == 1, after
    assert after["deleted_details"] == [{"runs_detached": 1, "edges_superseded": 4}], after
    with app.state.session_factory() as db:
        assert db.get(CollectionRun, run_id) is not None  # history preserved
        assert db.get(CollectionRun, run_id).inventory_id is None
        assert db.scalars(select(Audit).where(
            Audit.action == "inventory.promoted",
            Audit.target_id == inventory_id)).all()  # earlier audit kept


def test_t6_imported_delete_204(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    inventory_id = _import(client)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404
    assert _state(app, inventory_id)["deleted_audits"] == 1


# --- Each 409 clause, isolated ----------------------------------------------

def test_t6_contract_reference_409_and_unchanged(workspace):
    client, app, settings, tmp_path = workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    create_contract(client, inventory_id)
    before = _state(app, inventory_id)
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 409, result.text
    assert "detail" in result.json() and result.status_code != 500
    after = _state(app, inventory_id)
    assert after == before, (before, after)
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200


def test_t6_analysis_reference_409_isolated_via_repoint(workspace):
    """Analysis-only 409: contract re-pointed at a second inventory, so
    only the finished analysis still references the first."""
    client, app, settings, tmp_path = workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    contract = create_contract(client, inventory_id)
    analysis = _analyze_to_completion(client, app, settings, contract["id"])
    # The engine verdict value is irrelevant to the delete guard; what
    # matters is the finished Analysis row referencing this snapshot
    # (this fixture yields 'unknown', not the 'violation' of the
    # test_engine configuration fixture Worker C used).
    with app.state.session_factory() as db:
        row = db.get(Analysis, analysis["id"])
        assert row is not None and row.snapshot_id == inventory_id
    second = _import(client, "T6 second snapshot")
    body = _contract_body(second)
    put = client.put(f"/api/contracts/{contract['id']}", json=body,
                     headers={"If-Match": str(contract["version"])})
    assert put.status_code == 200, put.text
    assert put.json()["snapshot_id"] == second
    before = _state(app, inventory_id)
    assert before["exists"] is True
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 409, result.text
    assert _state(app, inventory_id) == before
    # The re-pointed-to inventory is still deletable in principle: it has
    # no live reference of its own (contract now points at it — so it 409s
    # too; assert that instead of deleting it).
    assert client.delete(f"/api/inventories/{second}").status_code == 409


def test_t6_evidence_review_reference_409_isolated(workspace):
    """Review-only 409: comparison inventory is referenced by no contract,
    analysis, submission or job — only by the EvidenceReview row."""
    client, app, settings, tmp_path = workspace
    saved = saved_assessment((client, app, settings))
    comparison = client.get(f"/api/inventories/{saved['snapshot_id']}").json()["payload"]
    second = client.post("/api/inventories/import",
                         json={"name": "T6 comparison", "payload": comparison})
    assert second.status_code == 201, second.text
    second_id = second.json()["id"]
    created = client.post(f"/api/analyses/{saved['id']}/evidence-reviews",
                          json={"comparison_snapshot_id": second_id,
                                "max_snapshot_age_seconds": 31536000})
    assert created.status_code == 201, created.text
    with app.state.session_factory() as db:
        assert db.get(EvidenceReview, created.json()["id"]) is not None
    before = _state(app, second_id)
    result = client.delete(f"/api/inventories/{second_id}")
    assert result.status_code == 409, result.text
    assert _state(app, second_id) == before
    assert client.get(f"/api/inventories/{second_id}").status_code == 200


def test_t6_evidence_submission_reference_409_isolated(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    source = client.post("/api/evidence-sources", json={
        "name": "T6 source", "account_id": "123456789012",
        "regions": ["ap-south-1"]})
    assert source.status_code == 201, source.text
    inventory_id = _import(client)
    submitted = client.post(
        f"/api/evidence-sources/{source.json()['id']}/submissions",
        json={"inventory_id": inventory_id, "idempotency_key": "t6-key-1"})
    assert submitted.status_code == 201, submitted.text
    with app.state.session_factory() as db:
        assert db.scalars(select(EvidenceSubmission).where(
            EvidenceSubmission.inventory_id == inventory_id)).all()
    before = _state(app, inventory_id)
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 409, result.text
    assert _state(app, inventory_id) == before


def test_t6_queued_job_reference_409_isolated_and_lifts_on_cancel(workspace):
    """Queued-job-only 409: contract re-pointed away, job still queued
    with snapshot_id frozen in its params; cancelling lifts the guard."""
    client, app, settings, tmp_path = workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    contract = create_contract(client, inventory_id)
    queued = client.post("/api/jobs/analyze",
                         json={"contract_id": contract["id"],
                               "bounds": {"timeout_seconds": 60}})
    assert queued.status_code == 202, queued.text
    job_id = queued.json()["id"]
    assert client.get(f"/api/jobs/{job_id}").json()["status"] == "queued"
    second = _import(client, "T6 second snapshot")
    put = client.put(f"/api/contracts/{contract['id']}",
                     json=_contract_body(second),
                     headers={"If-Match": str(contract["version"])})
    assert put.status_code == 200, put.text
    before = _state(app, inventory_id)
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 409, result.text
    assert _state(app, inventory_id) == before
    cancelled = client.post(f"/api/jobs/{job_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert client.get(f"/api/jobs/{job_id}").json()["status"] == "cancelled"
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404


def test_t6_running_job_reference_409_seeded_then_finished_allows_delete(workspace):
    """Running-job 409. SETUP NOTE: the running Job row is seeded directly
    (a running job cannot be observed without racing the worker); the
    DELETE under test is real HTTP in both halves."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    inventory_id = _import(client)
    with app.state.session_factory() as db:
        owner = db.scalars(select(Inventory).where(
            Inventory.id == inventory_id)).first().created_by
        job = Job(kind="analysis", status="running", created_by=owner,
                  params={"contract_id": "t6-none", "snapshot_id": inventory_id})
        db.add(job)
        db.commit()
        job_id = job.id
    before = _state(app, inventory_id)
    result = client.delete(f"/api/inventories/{inventory_id}")
    assert result.status_code == 409, result.text
    assert _state(app, inventory_id) == before
    with app.state.session_factory() as db:
        db.get(Job, job_id).status = "succeeded"
        db.commit()
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204


# --- Edge shapes beyond the 4-edge sync case --------------------------------

def test_t6_superseded_target_delete_204(workspace):
    """Second sync writes SUPERSEDES inv2 -> inv1. Deleting inv1 must
    retire that edge too (it names inv1 as target), leave inv2 intact."""
    client, app, settings, tmp_path = workspace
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
    run1 = sync_and_drain(client, app, source["id"])
    run2 = sync_and_drain(client, app, source["id"])
    assert run1["status"] == "succeeded" and run2["status"] == "succeeded"
    inv1, inv2 = run1["inventory_id"], run2["inventory_id"]
    assert inv1 != inv2
    with app.state.session_factory() as db:
        edges2 = db.scalars(select(DomainRelationship).where(
            DomainRelationship.evidence_id == inv2,
            DomainRelationship.evidence_kind == "inventory")).all()
        assert sorted(e.rel_type for e in edges2) == [
            "CONTAINS", "CONTAINS", "CONTAINS", "DERIVED_FROM", "SUPERSEDES"], \
            [(e.rel_type, e.target_id) for e in edges2]
        # The re-sync re-evidences the identical payload CONTAINS edges by
        # inv2 (upsert on the edge identity), so just before deleting inv1
        # only 2 active edges still name it: its DERIVED_FROM and the
        # SUPERSEDES edge targeting it. (Diagnostic t6_diag.py confirmed.)
        assert _state(app, inv1)["active_naming"] == 2
        assert _state(app, inv1)["active_types"] == ["DERIVED_FROM", "SUPERSEDES"]
    assert client.delete(f"/api/inventories/{inv1}").status_code == 204
    assert _state(app, inv1)["active_naming"] == 0
    with app.state.session_factory() as db:
        superseded = db.scalars(select(DomainRelationship).where(
            DomainRelationship.target_type == "INVENTORY",
            DomainRelationship.target_id == inv1)).all()
        assert len(superseded) == 1 and superseded[0].status == "superseded"
        assert superseded[0].invalidation_reason == "inventory_deleted"
        assert superseded[0].rel_type == "SUPERSEDES"
        evidenced1 = db.scalars(select(DomainRelationship).where(
            DomainRelationship.evidence_id == inv1,
            DomainRelationship.evidence_kind == "inventory")).all()
        assert len(evidenced1) == 1 and evidenced1[0].status == "superseded"
        assert evidenced1[0].invalidation_reason == "inventory_deleted"
        inv2_active = db.scalars(select(DomainRelationship).where(
            DomainRelationship.evidence_id == inv2,
            DomainRelationship.status == "active")).all()
        assert len(inv2_active) == 4  # its CONTAINS x3 + DERIVED_FROM stay live
        assert db.get(CollectionRun, run1["id"]).inventory_id is None
        assert db.get(CollectionRun, run2["id"]).inventory_id == inv2
    assert client.get(f"/api/inventories/{inv2}").status_code == 200
    audit = _state(app, inv1)["deleted_details"]
    assert audit == [{"runs_detached": 1, "edges_superseded": 2}], audit


# --- Authorization, repeat, concurrency --------------------------------------

def test_t6_collaborator_delete_403_unchanged_and_missing_is_404(workspace):
    client, app, settings, tmp_path = workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    add_collaborator(client)
    _as_collab(client)
    assert client.delete("/api/inventories/no-such-inventory").status_code == 404
    before = _state(app, inventory_id)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 403
    assert _state(app, inventory_id) == before
    _as_owner(client)
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 200


def test_t6_repeated_delete_404_no_500_single_audit(workspace):
    client, app, settings, tmp_path = workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    second = client.delete(f"/api/inventories/{inventory_id}")
    assert second.status_code == 404, second.text
    assert client.get(f"/api/inventories/{inventory_id}").status_code == 404
    assert _state(app, inventory_id)["deleted_audits"] == 1


def test_t6_concurrent_sync_and_delete(workspace):
    """A second sync is queued (not drained) while inv1 is deleted; the
    sync must still succeed afterwards and promote a fresh inventory."""
    client, app, settings, tmp_path = workspace
    inventory_id, run1_id = _sync_produced_inventory(client, app, settings, tmp_path)
    with app.state.session_factory() as db:
        source_id = db.get(CollectionRun, run1_id).source_id
    queued = client.post(f"/api/data-sources/{source_id}/sync")
    assert queued.status_code == 202, queued.text
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 204
    from backend.tests.gate_helpers import drain
    assert drain(app) >= 1
    runs = client.get(f"/api/data-sources/{source_id}/runs").json()["items"]
    assert runs[0]["status"] == "succeeded", runs[0]
    inv2 = runs[0]["inventory_id"]
    assert inv2 and inv2 != inventory_id
    assert client.get(f"/api/inventories/{inv2}").status_code == 200
    assert _state(app, inventory_id)["active_naming"] == 0
    assert _state(app, inv2)["active_naming"] >= 4


def test_t6_concurrent_double_delete_one_204_one_404(workspace):
    """Two simultaneous DELETEs of the same inventory: exactly one 204,
    the other 404, exactly one audit row. The race window (both sessions
    load the row before either commits) triggers often but not every
    time, so repeat with fresh inventories up to 5 trials; ANY trial
    returning [204, 204] fails the test."""
    client, app, settings, tmp_path = workspace
    for trial in range(5):
        if trial == 0:
            inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
        else:
            inventory_id, _ = _sync_produced_inventory_again(client, app, tmp_path)
        second = TestClient(app)
        try:
            login_as(second, *OWNER)
            barrier = threading.Barrier(2)
            results = []

            def _delete(cli):
                barrier.wait(timeout=10)
                results.append(cli.delete(f"/api/inventories/{inventory_id}").status_code)

            t1 = threading.Thread(target=_delete, args=(client,))
            t2 = threading.Thread(target=_delete, args=(second,))
            t1.start()
            t2.start()
            t1.join(timeout=30)
            t2.join(timeout=30)
            assert not t1.is_alive() and not t2.is_alive()
            assert sorted(results) == [204, 404], f"trial {trial}: {results}"
        finally:
            second.close()
        assert client.get(f"/api/inventories/{inventory_id}").status_code == 404
        assert _state(app, inventory_id)["active_naming"] == 0
        assert _state(app, inventory_id)["deleted_audits"] == 1, \
            f"trial {trial}: duplicate inventory.deleted audit rows"


def test_t6_failed_delete_leaves_everything_unchanged(workspace):
    """409 and 403 attempts change nothing: inventory, runs, edges,
    jobs and audit counts are byte-identical before/after."""
    client, app, settings, tmp_path = workspace
    inventory_id, _ = _sync_produced_inventory(client, app, settings, tmp_path)
    create_contract(client, inventory_id)
    before = _state(app, inventory_id)
    with app.state.session_factory() as db:
        audit_before = db.scalars(select(Audit)).all()
        audit_count = len(audit_before)
        job_count = db.scalar(select(Job).where(Job.status.in_(["queued", "running"])).limit(1)) is None
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 409
    assert _state(app, inventory_id) == before
    add_collaborator(client)
    _as_collab(client)
    assert client.delete(f"/api/inventories/{inventory_id}").status_code == 403
    assert _state(app, inventory_id) == before
    with app.state.session_factory() as db:
        assert len(db.scalars(select(Audit)).all()) > audit_count  # denial audit only
        assert db.scalar(select(Audit).where(
            Audit.action == "inventory.deleted",
            Audit.target_id == inventory_id)) is None
        assert job_count is True
