"""Offline integrity and completeness checks for future provider experiments.

Never contacts AWS, executes commands, or authenticates the origin of evidence.
Passing this checker is not provider qualification or automatic gate closure.
"""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path

from backend.app.schemas import ContractBody, InventoryPayload


OPERATIONS = ("sts:AssumeRole", "iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy",
              "iam:DeleteRolePermissionsBoundary", "kms:DisableKey", "kms:ScheduleKeyDeletion",
              "kms:CancelKeyDeletion", "kms:EnableKey", "kms:PutKeyPolicy",
              "backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration",
              "ec2:DeleteSnapshot", "backup:StartRestoreJob", "application:Validate")
FILES = ("inventory", "contract", "review", "events", "restore", "application_output")


def plan():
    return {"schema_version": 1, "status": "awaiting_external_environment",
            "network_actions": [], "resource_creation": False, "automatic_gate_closure": False,
            "gates": [10, 11, 12], "required_artifacts": list(FILES),
            "operations": [{"operation": op, "required_cases": ["positive", "negative"],
                "execution": "Owner-reviewed isolated experiment; separately authorize any provider mutation or cost"} for op in OPERATIONS],
            "timing_requirements": ["request and effect observations with UTC timestamps and request IDs",
                "retain pre-existing child sessions while testing parent denial",
                "record stale observation timestamp separately from current physical state",
                "record polling failures and unresolved effects; samples are not guaranteed propagation maxima"],
            "restore_requirements": ["owner-reviewed workload dependencies and application success test",
                "isolated destination and cleanup plan", "original incident anchor, RPO and RTO",
                "provider restore completion and separate application validation output"],
            "manifest_template": {"schema_version": 1, "evidence_kind": "provider_observation",
                "operator": "", "isolated_environment": False,
                "artifacts": {name: {"path": name + ".json", "sha256": ""} for name in FILES}}}


def require(value, message):
    if not value:
        raise ValueError(message)


def timestamp(value):
    moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(moment.tzinfo is not None and moment.utcoffset() is not None, "Timezone required")
    return moment


def inspect_bundle(directory):
    root = Path(directory).resolve()
    blockers = []
    result = {"schema_version": 1, "status": "invalid", "integrity_passed": False,
              "provider_verified": False, "restore_verified": False, "gate_completion": False,
              "origin_authenticated": False, "blockers": blockers,
              "scope": "Offline artifact integrity and declared observation consistency; independent operator/provider review still required"}
    try:
        manifest_path = root / "manifest.json"
        require(not manifest_path.is_symlink() and manifest_path.stat().st_size <= 1048576, "Unsafe manifest")
        manifest = json.loads(manifest_path.read_text())
        require(set(manifest) == {"schema_version", "evidence_kind", "operator", "isolated_environment", "artifacts"}, "Manifest fields")
        require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1, "Manifest version")
        require(manifest["evidence_kind"] in ("provider_observation", "local_simulation"), "Evidence kind")
        require(isinstance(manifest["operator"], str) and manifest["operator"].strip(), "Named operator required")
        require(manifest["isolated_environment"] is True, "Isolated destination declaration required")
        require(set(manifest["artifacts"]) == set(FILES), "Complete artifact set required")
        data, digests, paths = {}, {}, set()
        for name in FILES:
            record = manifest["artifacts"][name]
            require(set(record) == {"path", "sha256"}, "Artifact fields")
            relative = Path(record["path"])
            require(not relative.is_absolute() and relative.parts and ".." not in relative.parts, "Artifact path must stay inside bundle")
            path = root / relative
            require(all(not (root / Path(*relative.parts[:i])).is_symlink() for i in range(1, len(relative.parts)+1)), "Symlink artifacts refused")
            require(path.resolve().is_relative_to(root) and path.is_file() and path.stat().st_size <= 16_777_216, "Unsafe artifact")
            require(path.resolve() not in paths, "Distinct artifacts required")
            paths.add(path.resolve())
            payload = path.read_bytes()
            digest = sha256(payload).hexdigest()
            require(record["sha256"] == digest, f"Digest mismatch: {name}")
            digests[name] = digest
            data[name] = json.loads(payload) if name != "application_output" else None
        inventory = InventoryPayload.model_validate(data["inventory"])
        contract = ContractBody.model_validate(data["contract"])
        require(contract.rto_minutes is not None, "Real-workload RTO required")
        resources = {r.id for r in inventory.resources}
        require({contract.workload_id, *contract.backup_ids, *contract.required_key_ids} <= resources, "Contract references missing inventory resources")
        review = data["review"]
        require(review["contract_sha256"] == digests["contract"] and review["inventory_sha256"] == digests["inventory"], "Review must bind exact contract and inventory")
        require(review["approved"] is True and isinstance(review["owner"], str) and review["owner"].strip(), "Owner review required")
        for field in ("consistency_point", "network_secrets_authentication", "external_dependencies", "cleanup_plan", "application_success_test"):
            require(isinstance(review[field], str) and review[field].strip(), f"Reviewed dependency missing: {field}")
        reviewed = timestamp(review["reviewed_at"])
        events = data["events"]
        require(isinstance(events, list) and len(events) <= 10000, "Bounded event list required")
        coverage, delays, disagreements, by_request = set(), [], [], {}
        for event in events:
            operation, case = event["operation"], event["case"]
            require(operation in OPERATIONS and case in ("positive", "negative"), "Unknown operation/case")
            requested, observed = timestamp(event["requested_at"]), timestamp(event["observed_at"])
            require(reviewed <= timestamp(event["expected_assigned_at"]) <= requested <= observed, "Expected outcome must precede ordered experiment observations")
            require(isinstance(event["request_id"], str) and event["request_id"].strip(), "Provider request ID declaration missing")
            require(event["request_id"] not in by_request, "Duplicate request identity")
            by_request[event["request_id"]] = event
            require(event["account_id"] == inventory.account_id, "Event/account mismatch")
            require(event["evidence_kind"] == manifest["evidence_kind"], "Mixed simulated/provider declarations")
            require(type(event["expected"]) is dict and type(event["observed"]) is dict and event["expected"], "Explicit expected/observed outcomes required")
            if event["expected"] != event["observed"]:
                disagreements.append({"operation": operation, "case": case})
            coverage.add((operation, case))
            delays.append((observed - requested).total_seconds())
        require(coverage == {(op, case) for op in OPERATIONS for case in ("positive", "negative")}, "Positive and negative observations required for every scoped operation")
        require(not disagreements, "Unexplained provider/model disagreement")
        restore = data["restore"]
        require(restore["contract_sha256"] == digests["contract"] and restore["application_output_sha256"] == digests["application_output"], "Restore evidence binding mismatch")
        require(restore["evidence_kind"] == manifest["evidence_kind"], "Restore origin declaration mismatch")
        require(restore["status"] == "COMPLETED" and restore["application_result"] == "passed", "Separate restore and application success required")
        require(restore["isolated_destination"] and restore["job_id"], "Restore identity required")
        incident, submitted, completed, validated = (timestamp(restore[field]) for field in
            ("incident_at", "submitted_at", "completed_at", "validated_at"))
        require(incident == contract.incident_at and reviewed <= submitted and incident <= submitted <= completed <= validated, "Original incident anchor and ordered restore times required")
        age = (incident - timestamp(restore["recovery_point_created_at"])).total_seconds()
        duration = (validated - incident).total_seconds()
        require(0 <= age <= contract.rpo_minutes * 60, "Observed RPO exceeded")
        require(duration <= contract.rto_minutes * 60, "Observed application RTO exceeded")
        require(restore["backup_id"] in contract.backup_ids and restore["workload_id"] == contract.workload_id, "Restored workload/backup mismatch")
        timing = restore["timing_observations"]
        require(all(isinstance(timing.get(name), list) and timing[name] for name in
            ("retained_session_probes", "stale_observation_probes", "propagation_probes")), "Session, stale-read and propagation probe evidence required")
        for category, probes in timing.items():
            require(category in ("retained_session_probes", "stale_observation_probes", "propagation_probes"), "Unknown probe category")
            for probe in probes:
                event = by_request[probe["request_id"]]
                require(timestamp(probe["observed_at"]) >= timestamp(event["requested_at"]), "Probe predates its request")
                require(probe["evidence_artifact"] in FILES and probe["evidence_artifact"] != "events", "Probe must reference separately retained raw evidence")
                if category == "retained_session_probes":
                    require(probe["parent_role"] != probe["retained_role"] and probe["parent_role"] and probe["retained_role"], "Distinct retained session required")
                    require(type(probe["action_succeeded"]) is bool, "Observed retained-session outcome required")
                elif category == "stale_observation_probes":
                    require(timestamp(probe["read_state_at"]) < timestamp(probe["observed_at"]), "Stale-read timestamp required")
                    require(probe["read_value"] != probe["current_value"], "Demonstrated stale/current distinction required")
                else:
                    require(timestamp(event["requested_at"]) <= timestamp(probe["effective_at"]) <= timestamp(probe["observed_at"]), "Propagation interval ordering")
        result.update(status="integrity_passed_review_required", integrity_passed=True, evidence_kind=manifest["evidence_kind"],
            operation_cases=len(coverage), artifact_sha256=digests, observed_rpo_seconds=age, observed_rto_seconds=duration,
            maximum_observed_delay_seconds=max(delays), guaranteed_delay_bound=False)
        if manifest["evidence_kind"] == "local_simulation":
            blockers.append("Simulated evidence cannot qualify real AWS, actual restoration or provider timing")
        blockers.append("Artifact hashes and self-declared request IDs do not authenticate provider origin, owner identity or observation completeness; independent review required")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        # Do not echo documents or Pydantic errors that may contain private inputs.
        blockers.append(f"Bundle rejected ({type(error).__name__}); inspect schema, bindings and experiment requirements")
    return result
