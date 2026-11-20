"""Semantic unit fixtures use AWS-shaped facts; no application demo data is seeded."""
from copy import deepcopy
import pytest

from backend.app.engine import analyze_inventory, synthesize_hardening
from backend.app.engine.hardening import candidate_controls, apply_controls
from backend.app.engine.policy import Authorizer, evaluate_document

ACCOUNT = "123456789012"
REGION = "us-east-1"
ATTACKER = f"arn:aws:iam::{ACCOUNT}:role/Production"
RECOVERY = f"arn:aws:iam::{ACCOUNT}:role/Recovery"
RESTORE = f"arn:aws:iam::{ACCOUNT}:role/BackupRestore"
OTHER = f"arn:aws:iam::{ACCOUNT}:role/DerivedAdmin"
KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/11111111-2222-3333-4444-555555555555"
VAULT = f"arn:aws:backup:{REGION}:{ACCOUNT}:backup-vault:Recovery"
RP = f"recovery-point::arn:aws:ec2:{REGION}::{ACCOUNT}:snapshot/snap-001"
RP_ARN = f"arn:aws:ec2:{REGION}:{ACCOUNT}:snapshot/snap-001"
WORKLOAD = f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/vol-001"
BOUNDS = {"attack_depth": 2, "recovery_depth": 8, "max_states": 20000, "timeout_seconds": 10}


def policy(actions, resource="*", effect="Allow", **extra):
    return {"Version": "2012-10-17", "Statement": [{"Effect": effect, "Action": actions, "Resource": resource, **extra}]}


def principal(arn, actions):
    return {"arn": arn, "account_id": ACCOUNT, "identity_policies": [policy(actions)],
            "trust_policy": {"Version": "2012-10-17", "Statement": []},
            "session_policies": [], "coverage": {"identity_policies_complete": True, "boundary_complete": True,
                "trust_complete": True, "session_policies": "absent", "scp": "absent", "rcp": "absent"}}


def configuration(attacks=None, locked=True, lock_date="2026-10-01T00:00:00Z", state="Enabled"):
    restore = principal(RESTORE, ["ec2:CreateVolume", "kms:Decrypt"])
    restore["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "backup.amazonaws.com"}}]}
    snapshot = {"account_id": ACCOUNT, "regions": [REGION], "collected_at": "2026-10-11T00:00:00Z", "source": "import",
                "resources": [
                    {"id": WORKLOAD, "type": "ebs_volume", "account_id": ACCOUNT, "region": REGION, "properties": {"state": "available"}},
                    {"id": KEY, "type": "kms_key", "account_id": ACCOUNT, "region": REGION, "properties": {
                        "state": state, "key_id": "11111111-2222-3333-4444-555555555555", "key_spec": "SYMMETRIC_DEFAULT", "multi_region": False, "Origin": "AWS_KMS", "key_policy_complete": True, "grants_complete": True, "grants": [],
                        "key_policy": policy("kms:*", Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})}},
                    {"id": VAULT, "type": "backup_vault", "account_id": ACCOUNT, "region": REGION, "properties": {
                        "locked": locked, "lock_date": lock_date, "lock_mode": "compliance" if locked else "none", "access_policy_complete": True}},
                    {"id": RP, "type": "recovery_point", "account_id": ACCOUNT, "region": REGION, "properties": {
                        "arn": RP_ARN, "resource_type": "EBS", "status": "COMPLETED", "created_at": "2026-10-10T23:30:00Z", "encrypted": True,
                        "restore_metadata": {"availabilityZone": "us-east-1a", "volumeType": "gp3"}}}],
                "principals": [principal(ATTACKER, attacks or ["ec2:DescribeVolumes"]), principal(RECOVERY, ["backup:StartRestoreJob", "iam:PassRole", "kms:EnableKey", "kms:CancelKeyDeletion"]), restore],
                "relationships": [{"source": RP, "target": KEY, "kind": "encrypted_by"}, {"source": RP, "target": VAULT, "kind": "stored_in"}, {"source": WORKLOAD, "target": RP, "kind": "backed_up_by"}], "gaps": []}
    contract = {"name": "Volume recovery", "workload_id": WORKLOAD, "compromised_principal_arn": ATTACKER, "recovery_principal_arn": RECOVERY,
                "backup_ids": [RP], "required_key_ids": [], "rpo_minutes": 60, "incident_at": "2026-10-11T00:00:00Z",
                "destination": {"account_id": ACCOUNT, "region": REGION, "network_available": True, "provisioning_available": True,
                                "compatible": True, "restore_role_arn": RESTORE},
                "validation": {"description": "Mount volume and verify application checksum", "evidence_status": "declared",
                    "required_actions": [{"principal_arn": RESTORE, "action": "ec2:CreateVolume", "resource_arn": "*"}]},
                "required_operations": [{"principal_arn": RECOVERY, "action": "kms:EnableKey", "resource_arn": KEY}]}
    return snapshot, contract


def test_explicit_deny_overrides_wildcard_allow():
    p = policy("kms:*")
    p["Statement"].append({"Effect": "Deny", "Action": "kms:DisableKey", "Resource": KEY})
    d = evaluate_document(p, "kms:DisableKey", KEY, ATTACKER)
    assert d.value == "deny" and d.reasons[0].startswith("Explicit deny")


def test_action_matching_is_case_insensitive_resource_matching_is_case_sensitive():
    assert evaluate_document(policy("KMS:DECRYPT", KEY), "kms:Decrypt", KEY, RECOVERY).allowed
    assert evaluate_document(policy("kms:Decrypt", KEY.upper()), "kms:Decrypt", KEY, RECOVERY).value == "deny"


@pytest.mark.parametrize("operator,expected,actual,allowed", [
    ("StringEquals", "backup.amazonaws.com", "backup.amazonaws.com", True),
    ("StringEquals", "backup.amazonaws.com", "ec2.amazonaws.com", False),
    ("ArnLike", "arn:aws:iam::*:role/*", RECOVERY, True),
    ("Bool", "true", True, True),
    ("NumericLessThanEquals", "7", "8", False),
])
def test_supported_conditions(operator, expected, actual, allowed):
    p = policy("iam:PassRole", Condition={operator: {"test": expected}})
    assert evaluate_document(p, "iam:PassRole", RESTORE, RECOVERY, {"test": actual}).allowed is allowed


def test_missing_context_and_unmodeled_condition_are_unknown():
    p = policy("*", Condition={"StringEquals": {"aws:PrincipalTag/team": "ops"}})
    assert evaluate_document(p, "kms:Decrypt", KEY, RECOVERY).value == "unknown"
    p = policy("*", Condition={"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}})
    assert evaluate_document(p, "kms:Decrypt", KEY, RECOVERY, {"aws:SourceIp": "10.0.0.1"}).value == "unknown"


def test_kms_identity_allow_alone_cannot_bypass_key_policy():
    snapshot, _ = configuration()
    snapshot["resources"][1]["properties"]["key_policy"] = policy("kms:*", Principal={"AWS": ATTACKER})
    auth = Authorizer({p["arn"]: p for p in snapshot["principals"]}, {r["id"]: r for r in snapshot["resources"]})
    assert auth.authorize(RECOVERY, "kms:EnableKey", KEY, resource_id=KEY).value == "deny"


def test_missing_organizations_coverage_does_not_become_allow():
    snapshot, contract = configuration()
    snapshot["principals"][0]["coverage"]["scp"] = "unknown"
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_missing_identity_collection_does_not_become_safe_deny():
    p = principal(ATTACKER, [])
    p["identity_policies"] = []
    p["coverage"]["identity_policies_complete"] = False
    assert Authorizer({ATTACKER: p}, {}).authorize(ATTACKER, "kms:DisableKey", KEY).value == "unknown"


def test_immutable_vault_blocks_deletion_even_for_backup_administrator():
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration"])
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "holds_within_bounds"
    assert result["attack_sequences"] == []
    assert result["strategy"]["winning"] is False


def test_grace_period_requires_lock_removal_before_deletion():
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration"], lock_date="2026-10-20T00:00:00Z")
    snapshot["resources"][2]["properties"]["lock_mode"] = "compliance_grace"
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "violation"
    trace = result["attack_sequences"][0]["steps"]
    assert [s["action"] for s in trace] == ["backup:DeleteBackupVaultLockConfiguration", "backup:DeleteRecoveryPoint"]
    assert analyze_inventory(snapshot, contract, {**BOUNDS, "attack_depth": 1})["status"] == "holds_within_bounds"


def test_disabled_key_is_repaired_before_restore():
    snapshot, contract = configuration(state="Disabled")
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "holds_within_bounds"
    assert result["recovery_plans"][0]["steps"][0]["action"] == "kms:EnableKey"


def test_cancel_key_deletion_requires_separate_enable():
    snapshot, contract = configuration(state="PendingDeletion")
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "holds_within_bounds"
    assert [s["action"] for s in result["recovery_plans"][0]["steps"][:2]] == ["kms:CancelKeyDeletion", "kms:EnableKey"]
    snapshot["principals"][1]["identity_policies"] = [policy(["backup:StartRestoreJob", "iam:PassRole", "kms:CancelKeyDeletion"])]
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "violation"


@pytest.mark.parametrize("action", ["kms:EnableKey", "kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion", "kms:PutKeyPolicy"])
@pytest.mark.parametrize("uppercase", [False, True])
def test_cross_account_key_administration_is_denied(action, uppercase):
    snapshot, _ = configuration(state="PendingDeletion")
    other = f"arn:aws:iam::999999999999:role/Recovery"
    external = principal(other, ["kms:*"])
    external["account_id"] = "999999999999"
    snapshot["principals"].append(external)
    snapshot["resources"][1]["properties"]["key_policy"]["Statement"].append(
        {"Effect": "Allow", "Action": "kms:*", "Resource": "*", "Principal": {"AWS": other}})
    auth = Authorizer({p["arn"]: p for p in snapshot["principals"]}, {r["id"]: r for r in snapshot["resources"]})
    assert auth.authorize(other, action.upper() if uppercase else action, KEY, resource_id=KEY).value == "deny"


def test_missing_restore_role_or_metadata_returns_unknown():
    snapshot, contract = configuration()
    contract["destination"].pop("restore_role_arn")
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"
    snapshot, contract = configuration()
    snapshot["resources"][3]["properties"].pop("restore_metadata")
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_backup_contents_after_incident_are_not_assumed_clean():
    snapshot, contract = configuration()
    snapshot["resources"][3]["properties"]["created_at"] = "2026-10-11T00:30:00Z"
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_present_but_stale_backup_violates_rpo():
    snapshot, contract = configuration()
    contract["rpo_minutes"] = 10
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "violation"
    assert result["attack_sequences"][0]["steps"] == []


def test_rto_without_actual_observation_returns_unknown():
    snapshot, contract = configuration()
    contract["rto_minutes"] = 60
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"
    contract["validation"].update(evidence_status="measured", measured_restore_minutes=20, artifact_reference="s3://validated-artifact")
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "holds_within_bounds"
    assert result["recovery_plans"][0]["rto"]["guaranteed"] is False


def test_key_policy_tampering_defeats_decrypt_even_when_backup_locked():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "violation"
    assert result["attack_sequences"][0]["steps"][0]["action"] == "kms:PutKeyPolicy"


def test_role_policy_change_recomputes_recovery_authority():
    snapshot, contract = configuration(["iam:PutRolePolicy"])
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "violation"
    assert any(s["action"] == "iam:PutRolePolicy" for a in result["attack_sequences"] for s in a["steps"])


def test_attacker_can_acquire_derived_role_with_compatible_trust():
    snapshot, contract = configuration(["sts:AssumeRole"])
    other = principal(OTHER, ["kms:PutKeyPolicy"])
    other["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": ATTACKER}}]}
    snapshot["principals"].append(other)
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "violation"
    assert [s["action"] for s in result["attack_sequences"][0]["steps"]] == ["sts:AssumeRole", "kms:PutKeyPolicy"]


def test_positive_result_requires_exploration_completion():
    snapshot, contract = configuration(["kms:DisableKey"])
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "max_states": 1})
    assert result["status"] == "unknown"
    assert result["summary"]["analysis_complete"] is False


def test_hardening_rechecks_multiple_independent_attacks():
    snapshot, contract = configuration(["kms:PutKeyPolicy", "backup:DeleteRecoveryPoint"], locked=False)
    result = synthesize_hardening(snapshot, contract, BOUNDS)
    assert result["status"] == "holds_within_bounds"
    assert result["hardening"]["optimal_within_candidates"] is True
    selected = result["hardening"]["selected_controls"]
    assert {c["id"] for c in selected} == {f"protect-key:{KEY}", f"protect-backup:{RP}"}
    assert result["hardening"]["total_cost"] == 7
    assert len(result["hardening"]["iterations"]) > 1
    assert result["hardening"]["applied_to_aws"] is False


def test_hardening_preserves_declared_legitimate_operations():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    contract["required_operations"].append({"principal_arn": ATTACKER, "action": "kms:PutKeyPolicy", "resource_arn": KEY})
    result = synthesize_hardening(snapshot, contract, BOUNDS)
    assert result["status"] == "unknown"
    assert result["hardening"]["optimal_within_candidates"] is False


def test_weighted_optimizer_finds_minimum_in_small_candidate_set():
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration"], lock_date="2026-10-20T00:00:00Z")
    snapshot["resources"][2]["properties"]["lock_mode"] = "compliance_grace"
    result = synthesize_hardening(snapshot, contract, BOUNDS, weights={f"preserve-vault-lock:{VAULT}": 8, f"protect-backup:{RP}": 2})
    assert result["hardening"]["total_cost"] == 2
    assert result["hardening"]["selected_controls"][0]["id"] == f"protect-backup:{RP}"


def test_hardening_does_not_mutate_input_snapshot():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    original = deepcopy(snapshot)
    synthesize_hardening(snapshot, contract, BOUNDS)
    assert snapshot == original


def test_hardening_boundary_cannot_be_removed_by_its_target():
    snapshot, contract = configuration(["kms:PutKeyPolicy", "iam:DeleteRolePermissionsBoundary"])
    control = next(c for c in candidate_controls(snapshot, contract) if c["id"] == f"protect-key:{KEY}")
    proposed = apply_controls(snapshot, [control])
    auth = Authorizer({p["arn"]: p for p in proposed["principals"]}, {r["id"]: r for r in proposed["resources"]})
    assert auth.authorize(ATTACKER, "iam:DeleteRolePermissionsBoundary", ATTACKER).value == "deny"


def test_unknown_control_id_and_bad_weight_are_reported():
    snapshot, contract = configuration()
    assert synthesize_hardening(snapshot, contract, BOUNDS, controls=["imaginary"])["hardening"]["status"] == "unknown"
    assert synthesize_hardening(snapshot, contract, BOUNDS, weights={f"protect-key:{KEY}": -1})["hardening"]["status"] == "unknown"


def test_uncollected_key_dependency_blocks_positive_claim():
    snapshot, contract = configuration()
    snapshot["resources"] = [r for r in snapshot["resources"] if r["id"] != KEY]
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_kms_grants_and_ec2_ami_scope_report_unknown():
    snapshot, contract = configuration()
    snapshot["resources"][1]["properties"]["grants"] = [{"GranteePrincipal": RESTORE, "Operations": ["Decrypt"]}]
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_collector_lowercase_key_states_are_normalized():
    snapshot, contract = configuration(state="pending_deletion")
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "holds_within_bounds"
    assert result["recovery_plans"][0]["steps"][0]["action"] == "kms:CancelKeyDeletion"


def test_incomplete_key_policy_or_key_type_cannot_return_holds():
    snapshot, contract = configuration()
    snapshot["resources"][1]["properties"]["key_policy_complete"] = False
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"
    snapshot, contract = configuration()
    snapshot["resources"][1]["properties"].pop("key_spec")
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_generic_vault_encryption_metadata_cannot_replace_underlying_key():
    from backend.app.engine.inventory import Inventory
    snapshot, contract = configuration()
    snapshot["resources"][3]["properties"]["EncryptionKeyArn"] = "arn:aws:kms:us-east-1:123456789012:key/vault-key"
    assert Inventory(snapshot).backup_keys(RP, []) == [KEY]


def test_multivalued_context_requires_supported_set_operator():
    assert evaluate_document(policy("*", Condition={"StringEquals": {"aws:TagKeys": "team"}}), "iam:PassRole", RESTORE, RECOVERY,
                             {"aws:TagKeys": ["team", "production"]}).value == "unknown"


def test_existing_boundary_restrictions_are_preserved_by_hardening():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    snapshot["principals"][0]["permissions_boundary"] = policy("ec2:DescribeVolumes")
    original = deepcopy(snapshot["principals"][0]["permissions_boundary"])
    control = next(c for c in candidate_controls(snapshot, contract) if c["id"] == f"protect-key:{KEY}")
    proposed = apply_controls(snapshot, [control])
    assert proposed["principals"][0]["permissions_boundary"]["Statement"][0] == original["Statement"][0]


def test_normal_key_policy_change_remains_modeled_when_bypass_is_denied():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    snapshot["principals"][0]["identity_policies"][0]["Statement"].append({
        "Effect": "Deny", "Action": "kms:PutKeyPolicy", "Resource": "*",
        "Condition": {"Bool": {"kms:BypassPolicyLockoutSafetyCheck": "true"}}})
    result = analyze_inventory(snapshot, contract, BOUNDS)
    assert result["status"] == "violation"
    assert result["attack_sequences"][0]["steps"][0]["request_context"]["kms:BypassPolicyLockoutSafetyCheck"] == "false"


def test_json_string_policy_documents_are_mutated_consistently():
    import json
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    snapshot["resources"][1]["properties"]["key_policy"] = json.dumps(snapshot["resources"][1]["properties"]["key_policy"])
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "violation"


def test_missing_key_state_never_becomes_bounded_impossibility():
    snapshot, contract = configuration(state="unknown")
    assert analyze_inventory(snapshot, contract, {**BOUNDS, "recovery_depth": 1})["status"] == "unknown"


def test_account_principal_vault_deny_applies_to_roles_in_account():
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint"], locked=False)
    snapshot["resources"][2]["properties"]["access_policy"] = policy("backup:DeleteRecoveryPoint", effect="Deny", Principal={"AWS": f"arn:aws:iam::{ACCOUNT}:root"})
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "holds_within_bounds"


def test_mixed_service_and_aws_trust_principals_use_both_types():
    snapshot, contract = configuration(["sts:AssumeRole"])
    other = principal(OTHER, ["kms:PutKeyPolicy"])
    other["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": ATTACKER, "Service": "backup.amazonaws.com"}}]}
    snapshot["principals"].append(other)
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "violation"


def test_policy_without_statement_is_unknown():
    assert evaluate_document({"Version": "2012-10-17"}, "kms:Decrypt", KEY, RECOVERY).value == "unknown"


def test_vault_resource_explicit_deny_blocks_restore_submission():
    snapshot, contract = configuration()
    snapshot["resources"][2]["properties"]["access_policy"] = policy("backup:StartRestoreJob", effect="Deny", Principal={"AWS": RECOVERY})
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "violation"


def test_unrelated_backup_cannot_establish_workload_recovery():
    snapshot, contract = configuration()
    snapshot["relationships"] = [r for r in snapshot["relationships"] if r["kind"] != "backed_up_by"]
    snapshot["resources"][3]["properties"]["resource_arn"] = f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/unrelated"
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"


def test_authorizer_mutation_states_never_change_input_inventory():
    from dataclasses import replace
    from backend.app.engine.analysis import Model
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    original = deepcopy(snapshot)
    model = Model(snapshot, contract, BOUNDS)
    changed = replace(model.initial, denied_keys=frozenset({KEY}), denied_roles=frozenset({RECOVERY}), changed_trust=frozenset({RESTORE}))
    model.authorizer(changed)
    assert snapshot == original
    assert model.authorize(model.initial, RESTORE, "kms:Decrypt", KEY).allowed


def test_atomic_containment_is_synthesized_from_responder_authority():
    snapshot, contract = configuration(["kms:DisableKey"])
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": ATTACKER})
    result = analyze_inventory(snapshot, contract, BOUNDS)
    strategy = result["strategy"]
    assert strategy["atomic_model_status"] == "winning_within_model"
    assert strategy["winning"] is False and strategy["actual_aws_mode_b_verified"] is False
    root = next(n for n in strategy["policy"]["nodes"] if n["id"] == strategy["root_node_id"])
    assert root["defender_action"]["actor"] == RECOVERY
    assert root["defender_action"]["resource_id"] == ATTACKER
    assert root["defender_action"]["action"] == "iam:PutRolePolicy"
    assert strategy["graph_complete"] is True


def test_no_authorized_responder_cannot_get_an_invented_containment_step():
    snapshot, contract = configuration(["kms:DisableKey"])
    strategy = analyze_inventory(snapshot, contract, BOUNDS)["strategy"]
    assert strategy["atomic_model_status"] == "no_winning_strategy"
    assert not any("defender_action" in n for n in strategy["policy"]["nodes"])


def test_atomic_strategy_covers_attacker_wait_and_acquired_role_branch():
    snapshot, contract = configuration(["sts:AssumeRole", "kms:DisableKey"])
    other = principal(OTHER, ["kms:DisableKey"])
    other["trust_policy"] = {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": ATTACKER}}]}
    snapshot["principals"].append(other)
    # Give the attacker an already acquired role; these two sessions require
    # distinct effective denies, and it may still disable the key between them.
    from dataclasses import replace
    from backend.app.engine.analysis import Model
    from backend.app.engine.containment import synthesize_containment
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [ATTACKER, OTHER]})
    model = Model(snapshot, contract, BOUNDS)
    model.initial = replace(model.initial, attacker_roles=frozenset({ATTACKER, OTHER}))
    strategy = synthesize_containment(model)
    assert strategy["atomic_model_status"] == "winning_within_model"
    assert {e["attacker_action"]["action"] for e in strategy["policy"]["edges"]} >= {"wait", "kms:DisableKey"}
    assert all(n["outcome"] == "winning" for n in strategy["policy"]["nodes"])


def test_ordering_sensitive_atomic_strategy_contains_destructive_role_first():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    other = principal(OTHER, ["ec2:DescribeVolumes"])
    snapshot["principals"].append(other)
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [ATTACKER, OTHER]})
    from dataclasses import replace
    from backend.app.engine.analysis import Model
    from backend.app.engine.containment import synthesize_containment
    model = Model(snapshot, contract, BOUNDS)
    model.initial = replace(model.initial, attacker_roles=frozenset({ATTACKER, OTHER}))
    strategy = synthesize_containment(model)
    assert strategy["atomic_model_status"] == "winning_within_model"
    root = next(n for n in strategy["policy"]["nodes"] if n["id"] == strategy["root_node_id"])
    assert root["defender_action"]["resource_id"] == ATTACKER


def test_insufficient_response_ordering_cannot_claim_winning():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    other = principal(OTHER, ["backup:DeleteRecoveryPoint"])
    snapshot["resources"][2]["properties"].update(locked=False, lock_mode="none")
    snapshot["principals"].append(other)
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [ATTACKER, OTHER]})
    from dataclasses import replace
    from backend.app.engine.analysis import Model
    from backend.app.engine.containment import synthesize_containment
    model = Model(snapshot, contract, BOUNDS)
    model.initial = replace(model.initial, attacker_roles=frozenset({ATTACKER, OTHER}))
    strategy = synthesize_containment(model)
    assert strategy["atomic_model_status"] == "no_winning_strategy"


def test_atomic_game_keeps_unknown_policy_coverage_unknown():
    snapshot, contract = configuration(["kms:DisableKey"])
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": ATTACKER})
    snapshot["principals"][1]["coverage"]["scp"] = "unknown"
    assert analyze_inventory(snapshot, contract, BOUNDS)["strategy"]["atomic_model_status"] == "unknown"


def test_atomic_game_budget_is_shared_with_mode_a():
    snapshot, contract = configuration(["kms:DisableKey"])
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": ATTACKER})
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "max_states": 2})
    assert result["strategy"]["atomic_model_status"] == "unknown"
    assert result["strategy"]["synthesis_complete"] is False


def test_containment_candidates_exclude_actor_self_lockout():
    snapshot, contract = configuration(["kms:DisableKey"])
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": [ATTACKER, RECOVERY]})
    from dataclasses import replace
    from backend.app.engine.analysis import Model
    from backend.app.engine.containment import defender_candidates
    model = Model(snapshot, contract, BOUNDS)
    current = replace(model.initial, attacker_roles=frozenset({ATTACKER, RECOVERY}))
    candidates, _ = defender_candidates(model, current)
    assert candidates
    assert all(step["actor"] != step["resource_id"] for step, _ in candidates if step["action"] == "iam:PutRolePolicy")


def test_containment_rejects_deny_that_breaks_restore_execution_role():
    snapshot, contract = configuration()
    snapshot["principals"][2]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "kms:PutKeyPolicy", "Resource": KEY})
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "iam:PutRolePolicy", "Resource": RESTORE})
    contract["compromised_principal_arn"] = RESTORE
    strategy = analyze_inventory(snapshot, contract, BOUNDS)["strategy"]
    assert strategy["atomic_model_status"] == "no_winning_strategy"
    assert strategy["policy"]["nodes"][0]["rejected_choices"][0]["reason"] == "Defender operation destroys declared recovery capability"


def test_unknown_attacker_authority_with_no_defender_is_not_no_winning():
    snapshot, contract = configuration(["ec2:DescribeVolumes"])
    snapshot["principals"][0]["coverage"]["identity_policies_complete"] = False
    strategy = analyze_inventory(snapshot, contract, BOUNDS)["strategy"]
    assert strategy["atomic_model_status"] == "unknown"
    assert strategy["unknown_reasons"]


def test_unknown_existing_containment_at_response_exhaustion_is_unknown():
    from backend.app.engine.analysis import Model
    from backend.app.engine.containment import synthesize_containment
    snapshot, contract = configuration(["ec2:DescribeVolumes"])
    snapshot["principals"][0]["coverage"]["scp"] = "unknown"
    model = Model(snapshot, contract, BOUNDS)
    model.bounds["recovery_depth"] = 0
    # The recovery oracle itself is known to hold in this state; test the
    # independent response-budget classification rather than restore depth.
    model._recovery_cache[model.initial] = ("holds", [])
    strategy = synthesize_containment(model)
    assert strategy["atomic_model_status"] == "unknown"
    assert "unverified existing containment" in strategy["policy"]["nodes"][0]["reason"]


@pytest.mark.parametrize("missing", ["compromised", "recovery", "collected_at", "workload"])
def test_missing_structural_facts_block_atomic_positive(missing):
    snapshot, contract = configuration(["ec2:DescribeVolumes"])
    if missing == "compromised":
        contract["compromised_principal_arn"] = ""
    elif missing == "recovery":
        contract["recovery_principal_arn"] = ""
    elif missing == "collected_at":
        snapshot.pop("collected_at")
    else:
        contract["workload_id"] = "not-collected"
    strategy = analyze_inventory(snapshot, contract, BOUNDS)["strategy"]
    assert strategy["atomic_model_status"] == "unknown"
    assert strategy["atomic_model_winning"] is False
    assert strategy["unknown_reasons"]


def test_known_destructive_capability_still_establishes_failed_containment():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    snapshot["principals"][0]["identity_policies"][0]["Statement"].append({
        "Effect": "Allow", "Action": "backup:DeleteRecoveryPoint", "Resource": "*",
        "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}})
    snapshot["resources"][2]["properties"].update(locked=False, lock_mode="none")
    strategy = analyze_inventory(snapshot, contract, BOUNDS)["strategy"]
    assert strategy["atomic_model_status"] == "no_winning_strategy"
    snapshot, contract = configuration()
    snapshot["resources"][3]["properties"]["resource_type"] = "EC2"
    assert analyze_inventory(snapshot, contract, BOUNDS)["status"] == "unknown"
