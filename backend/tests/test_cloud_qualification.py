"""Integrity checks never turn generated records into provider qualification."""
from copy import deepcopy
from hashlib import sha256
import json

import pytest

from backend.validation.cloud_qualification import FILES, OPERATIONS, inspect_bundle, plan
from backend.validation.joint_recovery import _joint_fixture


def bundle(root):
    inventory, contract, _ = _joint_fixture()
    for record in inventory["resources"] + inventory["principals"]:
        record["name"] = "Generated qualification fixture"
    contract.update(snapshot_id="generated-local-only", rto_minutes=5)
    contents = {"inventory": inventory, "contract": contract}
    def digest(value):
        return sha256(json.dumps(value).encode()).hexdigest()
    contents["review"] = {"contract_sha256": digest(contract), "inventory_sha256": digest(inventory),
        "owner": "Generated test owner", "approved": True, "reviewed_at": "2026-10-10T23:00:00Z",
        **{field: "Generated test declaration; no real workload" for field in
           ("consistency_point", "network_secrets_authentication", "external_dependencies", "cleanup_plan", "application_success_test")}}
    contents["events"] = [{"operation": op, "case": case, "request_id": f"simulated-{i}-{case}",
        "evidence_kind": "local_simulation", "account_id": inventory["account_id"],
        "expected_assigned_at": "2026-10-11T00:00:00Z", "requested_at": "2026-10-11T00:00:01Z",
        "observed_at": "2026-10-11T00:00:02Z", "expected": {"allowed": case == "positive"},
        "observed": {"allowed": case == "positive"}} for i, op in enumerate(OPERATIONS) for case in ("positive", "negative")]
    contents["application_output"] = {"generated": True, "result": "passed"}
    common = {"request_id": "simulated-0-positive", "observed_at": "2026-10-11T00:00:02Z", "evidence_artifact": "application_output"}
    contents["restore"] = {"contract_sha256": digest(contract), "application_output_sha256": digest(contents["application_output"]),
        "evidence_kind": "local_simulation", "status": "COMPLETED", "application_result": "passed",
        "isolated_destination": "simulated", "job_id": "simulated-job", "incident_at": contract["incident_at"],
        "submitted_at": "2026-10-11T00:00:03Z", "completed_at": "2026-10-11T00:00:30Z", "validated_at": "2026-10-11T00:01:00Z",
        "recovery_point_created_at": "2026-10-10T23:30:00Z", "backup_id": contract["backup_ids"][0], "workload_id": contract["workload_id"],
        "timing_observations": {"retained_session_probes": [{**common, "parent_role": "parent", "retained_role": "child", "action_succeeded": True}],
            "stale_observation_probes": [{**common, "read_state_at": "2026-10-11T00:00:01Z", "read_value": "old", "current_value": "new"}],
            "propagation_probes": [{**common, "effective_at": "2026-10-11T00:00:02Z"}]}}
    manifest = {"schema_version": 1, "evidence_kind": "local_simulation", "operator": "Generated test operator", "isolated_environment": True,
                "artifacts": {name: {"path": name + ".json", "sha256": digest(contents[name])} for name in FILES}}
    for name, value in contents.items():
        (root / (name + ".json")).write_text(json.dumps(value))
    (root / "manifest.json").write_text(json.dumps(manifest))
    return contents, manifest


def update(root, name, contents, manifest):
    payload = json.dumps(contents[name])
    (root / (name + ".json")).write_text(payload)
    manifest["artifacts"][name]["sha256"] = sha256(payload.encode()).hexdigest()
    (root / "manifest.json").write_text(json.dumps(manifest))


def test_plan_has_no_provider_actions_or_gate_closure():
    result = plan()
    assert result["network_actions"] == [] and not result["resource_creation"]
    assert not result["automatic_gate_closure"] and len(result["operations"]) == 14


def test_simulated_complete_bundle_only_passes_integrity(tmp_path):
    bundle(tmp_path)
    result = inspect_bundle(tmp_path)
    assert result["integrity_passed"], result
    assert result["operation_cases"] == 28
    assert result["observed_rpo_seconds"] == 1800 and result["observed_rto_seconds"] == 60
    for field in ("provider_verified", "restore_verified", "gate_completion", "origin_authenticated", "guaranteed_delay_bound"):
        assert result[field] is False
    assert any("Simulated" in item for item in result["blockers"])


@pytest.mark.parametrize("mutation", ("hash", "missing_case", "disagreement", "late_expectation", "account", "duplicate_request",
    "unreviewed", "review_binding", "rto", "rpo", "reset_anchor", "failed_application", "unbound_output", "missing_probes", "invented_probe"))
def test_invalid_evidence_cannot_qualify(tmp_path, mutation):
    contents, manifest = bundle(tmp_path)
    name = "events"
    if mutation == "hash":
        (tmp_path / "events.json").write_text("[]")
    elif mutation == "missing_case": contents[name].pop()
    elif mutation == "disagreement": contents[name][0]["observed"] = {"allowed": False}
    elif mutation == "late_expectation": contents[name][0]["expected_assigned_at"] = "2026-10-12T00:00:00Z"
    elif mutation == "account": contents[name][0]["account_id"] = "000000000000"
    elif mutation == "duplicate_request": contents[name][1]["request_id"] = contents[name][0]["request_id"]
    elif mutation == "unreviewed": name = "review"; contents[name]["approved"] = False
    elif mutation == "review_binding": name = "review"; contents[name]["contract_sha256"] = "wrong"
    else:
        name = "restore"
        if mutation == "rto": contents[name]["validated_at"] = "2026-10-11T00:06:00Z"
        elif mutation == "rpo": contents[name]["recovery_point_created_at"] = "2026-10-09T00:00:00Z"
        elif mutation == "reset_anchor": contents[name]["incident_at"] = "2026-10-11T00:00:02Z"
        elif mutation == "failed_application": contents[name]["application_result"] = "failed"
        elif mutation == "unbound_output": contents[name]["application_output_sha256"] = "wrong"
        elif mutation == "missing_probes": contents[name]["timing_observations"] = {}
        else: contents[name]["timing_observations"]["propagation_probes"][0]["request_id"] = "invented"
    if mutation != "hash": update(tmp_path, name, contents, manifest)
    result = inspect_bundle(tmp_path)
    assert not result["integrity_passed"] and not result["gate_completion"], result


@pytest.mark.parametrize("path", ("../outside.json", "/etc/passwd"))
def test_paths_cannot_escape_bundle(tmp_path, path):
    _, manifest = bundle(tmp_path)
    manifest["artifacts"]["events"]["path"] = path
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    assert not inspect_bundle(tmp_path)["integrity_passed"]


def test_symlink_is_refused(tmp_path):
    bundle(tmp_path)
    (tmp_path / "events.json").rename(tmp_path / "original.json")
    (tmp_path / "events.json").symlink_to("original.json")
    assert not inspect_bundle(tmp_path)["integrity_passed"]


def test_self_declared_provider_origin_is_not_authenticated(tmp_path):
    contents, manifest = bundle(tmp_path)
    manifest["evidence_kind"] = "provider_observation"
    for event in contents["events"]: event["evidence_kind"] = "provider_observation"
    contents["restore"]["evidence_kind"] = "provider_observation"
    for name in ("events", "restore"): update(tmp_path, name, contents, manifest)
    result = inspect_bundle(tmp_path)
    assert result["integrity_passed"]
    assert not result["provider_verified"] and not result["origin_authenticated"] and not result["gate_completion"]
