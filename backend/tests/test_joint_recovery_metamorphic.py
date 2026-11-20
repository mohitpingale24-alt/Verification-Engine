"""Input-derived joint results must survive harmless relabeling and ordering.

These generated inputs are software checks only, never normal workspace data.
This suite is a metamorphic regression, not an independent semantic oracle.
"""
from copy import deepcopy

import pytest

from backend.app.engine import analyze_inventory
from backend.tests.test_common_recovery import recovery_profile
from backend.tests.test_engine import BOUNDS, configuration, policy
from backend.tests.test_timed_containment import timing


def inputs(kind):
    snapshot, contract = configuration(
        state="Enabled" if kind == "unobservable" else "Disabled",
        attacks=["kms:DisableKey"] if kind == "reopened-authority" else None,
    )
    snapshot["principals"][1]["identity_policies"].append(policy("backup:DescribeRestoreJob"))
    recovery = recovery_profile(deadline_ticks=6)
    if kind == "unobservable":
        recovery["observation_fields"] = ["keys", "restore_jobs"]
    return snapshot, contract, {**BOUNDS, "containment_timing": timing(recovery=recovery)}


def rewrite(value):
    if isinstance(value, str):
        # Rewrite account, region, key alias and role/resource names everywhere
        # they occur, including policies, links, contract and timing inputs.
        replacements = (
            ("123456789012", "987654321098"), ("us-east-1", "ap-south-1"),
            ("11111111-2222-3333-4444-555555555555", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
            ("/Production", "/OpaqueActor"), ("/Recovery", "/OpaqueResponder"),
            ("/BackupRestore", "/OpaqueExecution"), ("snap-001", "snap-relabeled"),
            ("vol-001", "vol-relabeled"), ("backup-vault:Recovery", "backup-vault:Relabeled"),
        )
        for before, after in replacements:
            value = value.replace(before, after)
        return value
    if isinstance(value, list):
        return [rewrite(item) for item in value]
    if isinstance(value, dict):
        return {rewrite(key): rewrite(item) for key, item in value.items()}
    return value


def perturb(original, kind):
    snapshot, contract, bounds = deepcopy(original)
    if kind == "identities":
        return tuple(rewrite(item) for item in (snapshot, contract, bounds))
    if kind == "ordering":
        for field in ("resources", "principals", "relationships"):
            snapshot[field].reverse()
        for principal in snapshot["principals"]:
            principal["identity_policies"].reverse()
        bounds["containment_timing"]["observation_fields"].reverse()
        bounds["containment_timing"]["recovery"]["observation_fields"].reverse()
    else:
        for index, resource in enumerate(snapshot["resources"]):
            resource["name"] = f"Unrelated display text {index}"
        for index, principal in enumerate(snapshot["principals"]):
            principal["name"] = f"Unrelated role label {index}"
        contract["name"] = "Different contract display label"
    return snapshot, contract, bounds


@pytest.mark.parametrize("kind,expected", [
    ("repair", "winning_within_model"),
    ("reopened-authority", "no_winning_strategy"),
    ("unobservable", "unknown"),
])
@pytest.mark.parametrize("change", ["identities", "ordering", "display"])
def test_joint_labels_and_evidence_use_supplied_facts(kind, expected, change):
    original = inputs(kind)
    changed = perturb(original, change)
    before = deepcopy(changed)
    reference = analyze_inventory(*original)["strategy"]["timed_model"]
    actual = analyze_inventory(*changed)["strategy"]["timed_model"]
    assert reference["model_status"] == actual["model_status"] == expected
    assert actual["model_recovery_strategy_verified"] is (expected == "winning_within_model")
    assert actual["actual_aws_mode_b_verified"] is False
    assert actual["recovery_strategy_verified"] is False
    assert actual["automatically_executable"] is False
    assert changed == before
    if expected == "winning_within_model":
        principal_ids = {principal["arn"] for principal in changed[0]["principals"]}
        targets = {resource["id"] for resource in changed[0]["resources"]} | principal_ids
        for node in actual["recovery_workflow"]["policy"]["nodes"]:
            action = node.get("defender_action", {})
            if action.get("action") not in {None, "wait"}:
                assert action["actor"] in principal_ids
                assert action["resource_id"] in targets
