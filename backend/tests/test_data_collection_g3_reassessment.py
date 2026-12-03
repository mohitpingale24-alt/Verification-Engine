"""G3 — reassessment / identity-correlation regression tests.

Root cause under test: changed ids were built as local://{kind}/{external_id}
while _promote_inventory kept cloud payloads' native ids ("key-x",
"i-payments"), so the reassessment intersection was always empty for cloud
snapshots — precisely the snapshots backing real recovery contracts.

The fix is one canonical identity function (service.canonical_resource_id,
plus canonical_snapshot_resource_id for stored ids), used by both the
producer (the persistence loop) and the consumer (_reassessment_contracts).
Stored snapshot ids are deliberately not rewritten: contract bodies
reference them verbatim.
"""
import json

from sqlalchemy import select

from backend.app.data_collection.service import (
    canonical_resource_id,
    canonical_snapshot_resource_id,
)
from backend.app.database import Analysis, RecoveryContract
from backend.tests.gate_helpers import (
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)

DEVOPS = "arn:aws:iam::123456789012:role/DevOpsRole"
RECOVERY = "arn:aws:iam::123456789012:role/RecoveryRole"


def cloud_payload(key_tags=None, include_key=True, suffix=""):
    resources = [
        {"id": f"i-payments{suffix}", "type": "ec2_instance", "account_id": "123456789012",
         "region": "ap-south-1", "name": f"i-payments{suffix}", "properties": {}, "tags": {}, "evidence": {}},
        {"id": f"vol-1{suffix}", "type": "ebs_volume", "account_id": "123456789012",
         "region": "ap-south-1", "name": f"vol-1{suffix}", "properties": {}, "tags": {}, "evidence": {}},
        {"id": f"rp-a{suffix}", "type": "recovery_point", "account_id": "123456789012",
         "region": "ap-south-1", "name": f"rp-a{suffix}", "properties": {}, "tags": {}, "evidence": {}},
        {"id": f"vault-1{suffix}", "type": "backup_vault", "account_id": "123456789012",
         "region": "ap-south-1", "name": f"vault-1{suffix}", "properties": {}, "tags": {}, "evidence": {}},
    ]
    if include_key:
        resources.append(
            {"id": f"key-x{suffix}", "type": "kms_key", "account_id": "123456789012",
             "region": "ap-south-1", "name": f"key-x{suffix}", "properties": {},
             "tags": key_tags or {}, "evidence": {}})
    return {"account_id": "123456789012", "regions": ["ap-south-1"],
            "collected_at": "2026-11-29T00:00:00Z", "source": "import",
            "resources": resources,
            "principals": [{"arn": DEVOPS, "account_id": "123456789012", "name": "DevOpsRole"},
                           {"arn": RECOVERY, "account_id": "123456789012", "name": "RecoveryRole"}],
            "relationships": [], "gaps": []}


def write_cloud_inventory(tmp_path, name, **kwargs):
    path = tmp_path / name
    path.write_text(json.dumps(cloud_payload(**kwargs)))
    return path


def create_contract(client, snapshot_id):
    body = {"name": "Gate reassessment contract", "snapshot_id": snapshot_id,
            "workload_id": "i-payments", "compromised_principal_arn": DEVOPS,
            "recovery_principal_arn": RECOVERY, "backup_ids": ["rp-a"],
            "required_key_ids": ["key-x"], "rpo_minutes": 60,
            "incident_at": "2026-11-29T10:00:00Z",
            "destination": {"account_id": "123456789012", "region": "ap-south-1",
                            "restore_role_arn": RECOVERY},
            "validation": {"description": "Restore i-payments from rp-a and validate",
                           "evidence_status": "declared"}}
    result = client.post("/api/contracts", json=body)
    assert result.status_code == 201, result.text
    return result.json()


def test_canonical_identity_is_one_function_for_both_id_spaces():
    # A cloud resource stored under its native id and the same resource as
    # seen by the collector canonicalise to the same key.
    assert canonical_snapshot_resource_id({"id": "key-x", "type": "kms_key"}) == \
        canonical_resource_id("kms_key", "key-x") == "local://kms_key/key-x"
    # A local resource already stored in canonical form is unchanged
    # (canonicalisation is idempotent — no double prefix).
    assert canonical_snapshot_resource_id(
        {"id": "local://local_file/README.md", "type": "local_file"}) == \
        "local://local_file/README.md"
    # Native AWS ids (ARNs) canonicalise deterministically too.
    assert canonical_snapshot_resource_id(
        {"id": "arn:aws:ec2:ap-south-1:123456789012:instance/i-1", "type": "ec2_instance"}) == \
        canonical_resource_id("ec2_instance",
                              "arn:aws:ec2:ap-south-1:123456789012:instance/i-1")


def test_cloud_reassessment_flagged_when_resource_changes(workspace):
    """Gate §9 reproduction: change key-x tags, re-sync, flag must fire."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud inventory", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    contract = create_contract(client, run["inventory_id"])
    path.write_text(json.dumps(cloud_payload(key_tags={"gate": "changed"})))
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["changed_count"] == 1, run2
    assert run2["summary"]["reassessment_needed"] is True
    assert contract["id"] in run2["summary"]["contract_ids"]


def test_cloud_reassessment_flagged_when_resource_removed(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud inventory", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    contract = create_contract(client, run["inventory_id"])
    path.write_text(json.dumps(cloud_payload(include_key=False)))
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["removed_count"] == 1, run2
    assert run2["summary"]["reassessment_needed"] is True
    assert contract["id"] in run2["summary"]["contract_ids"]


def test_local_source_reassessment_still_works(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = tmp_path / "project"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.py").write_text("print('hello')\n")
    (root / "requirements.txt").write_text("requests==2.31.0\n")
    (root / "README.md").write_text("# demo project\n")
    source = make_source(client, "local_directory", "Contract project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    from backend.app.database import User
    with app.state.session_factory() as db:
        contract = RecoveryContract(name="Local contract", snapshot_id=run["inventory_id"],
                                    body={}, created_by=db.scalar(select(User.id)))
        db.add(contract)
        db.commit()
        contract_id = contract.id
    (root / "README.md").write_text("# demo project changed\n")
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["summary"]["reassessment_needed"] is True
    assert contract_id in run2["summary"]["contract_ids"]


def test_unrelated_resource_change_does_not_flag(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    path_a = write_cloud_inventory(tmp_path, "inventory-a.json")
    source_a = make_source(client, "cloud_import", "Cloud A", path=str(path_a))
    run_a = sync_and_drain(client, app, source_a["id"])
    assert run_a["status"] == "succeeded", run_a
    contract = create_contract(client, run_a["inventory_id"])
    # A second, unrelated cloud source (different resource ids) changes;
    # the contract on A must not flag.
    path_b = write_cloud_inventory(tmp_path, "inventory-b.json", suffix="-b")
    source_b = make_source(client, "cloud_import", "Cloud B", path=str(path_b))
    run_b = sync_and_drain(client, app, source_b["id"])
    assert run_b["status"] == "succeeded", run_b
    path_b.write_text(json.dumps(cloud_payload(key_tags={"other": "changed"}, suffix="-b")))
    run_b2 = sync_and_drain(client, app, source_b["id"])
    assert run_b2["status"] == "succeeded", run_b2
    assert run_b2["changed_count"] == 1, run_b2
    assert run_b2["summary"]["reassessment_needed"] is False
    assert contract["id"] not in run_b2["summary"]["contract_ids"]


def test_full_workflow_marks_assessment_stale_and_preserves_history(workspace):
    """Collect → Promote → Contract → Assess → Change → Detect drift →
    Mark assessment stale → Reassess. The stale assessment keeps its
    result and status; only its summary says it is outdated, and the
    fresh reassessment is a new, current row."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    path = write_cloud_inventory(tmp_path, "inventory.json")
    source = make_source(client, "cloud_import", "Cloud inventory", path=str(path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert run["inventory_id"]
    contract = create_contract(client, run["inventory_id"])
    original_result = {"status": "unknown", "findings": [{"id": "gap-1"}],
                       "feasible_recovery_plans": 0}
    with app.state.session_factory() as db:
        from backend.app.database import User
        analysis = Analysis(contract_id=contract["id"], snapshot_id=run["inventory_id"],
                            contract_version=1, contract_snapshot=contract,
                            bounds={}, status="unknown", result=original_result,
                            summary={}, coverage=[], finding_count=1,
                            created_by=db.scalar(select(User.id)))
        db.add(analysis)
        db.commit()
        analysis_id = analysis.id
    # Change the source and detect drift.
    path.write_text(json.dumps(cloud_payload(key_tags={"gate": "changed"})))
    run2 = sync_and_drain(client, app, source["id"])
    assert run2["status"] == "succeeded", run2
    assert run2["summary"]["reassessment_needed"] is True
    assert contract["id"] in run2["summary"]["contract_ids"]
    # The assessment is marked stale, not deleted or rewritten.
    stale = client.get(f"/api/analyses/{analysis_id}").json()
    assert stale["summary"]["reassessment_needed"] is True
    assert stale["summary"]["stale_as_of_run_id"] == run2["id"]
    assert stale["summary"]["stale_reason"]
    assert stale["status"] == "unknown"
    assert stale["result"] == original_result
    assert stale["snapshot_id"] == run["inventory_id"]
    # Reassess against the new snapshot: a new analysis row is current.
    with app.state.session_factory() as db:
        from backend.app.database import User
        reassessment = Analysis(contract_id=contract["id"], snapshot_id=run2["inventory_id"],
                                contract_version=1, contract_snapshot=contract,
                                bounds={}, status="unknown", result={"status": "unknown"},
                                summary={}, coverage=[], finding_count=0,
                                created_by=db.scalar(select(User.id)))
        db.add(reassessment)
        db.commit()
        reassessment_id = reassessment.id
    fresh = client.get(f"/api/analyses/{reassessment_id}").json()
    assert fresh["summary"].get("reassessment_needed") is not True
    assert fresh["snapshot_id"] == run2["inventory_id"]
    # The old assessment is still there, still stale, still preserved.
    still_stale = client.get(f"/api/analyses/{analysis_id}").json()
    assert still_stale["summary"]["reassessment_needed"] is True
    assert still_stale["result"] == original_result
    analyses = client.get("/api/analyses?limit=200").json()["items"]
    assert {a["id"] for a in analyses} >= {analysis_id, reassessment_id}


def test_canonical_resource_id_is_idempotent_for_already_canonical_ids():
    """N8: a cloud payload that already stores a canonical id must not
    be double-prefixed — the producer side must agree with the snapshot
    side, or the reassessment flag never fires for that resource."""
    stored = "local://aws_s3_bucket/key-x"
    assert canonical_resource_id("aws_s3_bucket", stored) == stored
    assert canonical_resource_id("aws_s3_bucket", stored) == \
        canonical_snapshot_resource_id({"id": stored, "type": "aws_s3_bucket"})
    assert canonical_resource_id("aws_s3_bucket", canonical_resource_id(
        "aws_s3_bucket", stored)) == stored
    # Non-canonical ids keep the existing behaviour.
    assert canonical_resource_id("kms_key", "key-x") == "local://kms_key/key-x"
