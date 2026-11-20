"""Generated local optimizer validation cases, never application inventory."""
import pytest

from backend.tests.test_engine import configuration, BOUNDS, ATTACKER, KEY, RP, VAULT
from backend.validation.hardening import compare_hardening
from backend.app.engine.hardening import operational_checks
from backend.tests.test_engine import policy
from backend.app.engine.analysis import Model


def validation_cases():
    backup_control = f"protect-backup:{RP}"
    lock_control = f"preserve-vault-lock:{VAULT}"
    key_control = f"protect-key:{KEY}"
    for backup_cost, lock_cost in ((2, 8), (8, 2), (3, 3), (0.5, 1.25)):
        snapshot, contract = configuration(
            ["backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration"],
            lock_date="2026-10-20T00:00:00Z")
        snapshot["resources"][2]["properties"]["lock_mode"] = "compliance_grace"
        yield {"name": f"removable-lock-costs-{backup_cost}-{lock_cost}",
               "snapshot": snapshot, "contract": contract, "bounds": BOUNDS,
               "controls": [backup_control, lock_control],
               "weights": {backup_control: backup_cost, lock_control: lock_cost}}
    for key_cost, backup_cost in ((1, 2), (8, 0.5)):
        snapshot, contract = configuration(["kms:PutKeyPolicy", "backup:DeleteRecoveryPoint"], locked=False)
        yield {"name": f"two-independent-attacks-costs-{key_cost}-{backup_cost}",
               "snapshot": snapshot, "contract": contract, "bounds": BOUNDS,
               "controls": [key_control, backup_control, lock_control],
               "weights": {key_control: key_cost, backup_control: backup_cost, lock_control: 0.25}}
    for preserve_lock_removal in (False, True):
        snapshot, contract = configuration(
            ["backup:DeleteRecoveryPoint", "backup:DeleteBackupVaultLockConfiguration"],
            lock_date="2026-10-20T00:00:00Z")
        snapshot["resources"][2]["properties"]["lock_mode"] = "compliance_grace"
        contract["required_operations"].append({"principal_arn": ATTACKER,
            "action": "backup:DeleteRecoveryPoint", "resource_arn": snapshot["resources"][3]["properties"]["arn"]})
        if preserve_lock_removal:
            contract["required_operations"].append({"principal_arn": ATTACKER,
                "action": "backup:DeleteBackupVaultLockConfiguration", "resource_arn": VAULT})
        yield {"name": "required-operations-infeasible" if preserve_lock_removal else "required-delete-preserve-lock",
               "snapshot": snapshot, "contract": contract, "bounds": BOUNDS,
               "controls": [backup_control, lock_control], "weights": {backup_control: 1, lock_control: 5}}


@pytest.mark.parametrize("case", list(validation_cases()), ids=lambda case: case["name"])
def test_optimizer_matches_exhaustive_subsets(case):
    comparison = compare_hardening(**{key: value for key, value in case.items() if key != "name"})
    assert comparison["enumeration_complete"], comparison
    assert comparison["optimality_complete"], comparison
    assert comparison["agreement"] is True, comparison


def test_required_backup_permission_includes_vault_policy():
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint"], locked=False)
    target = snapshot["resources"][3]["properties"]["arn"]
    snapshot["resources"][2]["properties"]["access_policy"] = policy(
        "backup:DeleteRecoveryPoint", target, effect="Deny", Principal={"AWS": ATTACKER})
    contract["required_operations"] = [{"principal_arn": ATTACKER,
        "action": "backup:DeleteRecoveryPoint", "resource_arn": target}]
    status, checks = operational_checks(snapshot, contract)
    assert status == "violation"
    assert checks[0]["status"] == "deny"


def test_uncollected_vault_policy_cannot_preserve_required_operation():
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint"], locked=False)
    snapshot["resources"][2]["properties"]["access_policy_complete"] = False
    contract["required_operations"] = [{"principal_arn": ATTACKER,
        "action": "backup:DeleteRecoveryPoint",
        "resource_arn": snapshot["resources"][3]["properties"]["arn"]}]
    assert operational_checks(snapshot, contract)[0] == "unknown"


def test_cheaper_unknown_subset_blocks_minimum_cost_claim():
    snapshot, contract = configuration(["kms:PutKeyPolicy"])
    snapshot["principals"][0]["identity_policies"][0]["Statement"][0]["Condition"] = {
        "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}
    comparison = compare_hardening(snapshot, contract, BOUNDS, [f"protect-key:{KEY}"], {})
    assert comparison["enumeration_complete"] is True
    assert comparison["optimality_complete"] is False
    assert comparison["reference_minimum_cost"] is None
    assert comparison["best_known_feasible_cost"] == 4
    assert comparison["agreement"] is None
    assert comparison["optimizer_status"] == "unknown"


@pytest.mark.parametrize("snapshot_first", [False, True])
@pytest.mark.parametrize("action", ["backup:DeleteRecoveryPoint", "BACKUP:DeleteRecoveryPoint"])
def test_shared_snapshot_arn_cannot_bypass_backup_vault(snapshot_first, action):
    snapshot, contract = configuration(["backup:DeleteRecoveryPoint"], locked=False)
    point = snapshot["resources"][3]
    target = point["properties"]["arn"]
    volume_snapshot = {"id": target, "type": "ebs_snapshot",
                       "account_id": snapshot["account_id"], "region": point["region"],
                       "properties": {"arn": target}}
    snapshot["resources"].insert(0, volume_snapshot) if snapshot_first else snapshot["resources"].append(volume_snapshot)
    vault = next(item for item in snapshot["resources"] if item["type"] == "backup_vault")
    vault["properties"]["access_policy"] = policy(
        "backup:DeleteRecoveryPoint", target, effect="Deny", Principal={"AWS": ATTACKER})
    model = Model(snapshot, contract, BOUNDS)
    assert model.authorize(model.initial, ATTACKER, action, target).value == "deny"
    contract["required_operations"] = [{"principal_arn": ATTACKER,
        "action": action, "resource_arn": target}]
    assert operational_checks(snapshot, contract)[0] == "violation"
