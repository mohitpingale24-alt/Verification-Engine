"""Authority and dependency obligations over generated, account-free inputs."""
from copy import deepcopy
from dataclasses import replace

import pytest

from backend.app.engine import analyze_inventory
from backend.app.engine.analysis import Model
from backend.app.engine.common_recovery import Frame, RecoveryGame, RecoveryWorld, projection
from backend.tests.test_common_recovery import recovery_profile
from backend.tests.test_engine import (
    ATTACKER, BOUNDS, KEY, OTHER, RECOVERY, RESTORE, RP, VAULT, WORKLOAD,
    configuration, policy, principal,
)
from backend.tests.test_timed_containment import timing


def protected_assumption(target):
    snapshot, contract = configuration(["sts:AssumeRole"])
    snapshot["principals"][1]["identity_policies"].append(
        policy(["iam:PutRolePolicy", "backup:DescribeRestoreJob"]))
    if target == OTHER:
        snapshot["principals"].append(principal(
            OTHER, ["backup:StartRestoreJob", "iam:PassRole", "backup:DescribeRestoreJob"]))
        contract["independent_recovery_principal_arn"] = OTHER
    acquired = next(role for role in snapshot["principals"] if role["arn"] == target)
    acquired["trust_policy"]["Statement"].append({
        "Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": ATTACKER}})
    return snapshot, contract


@pytest.mark.parametrize("target", [RECOVERY, OTHER, RESTORE])
@pytest.mark.parametrize("deny_delay", [0, 1, 2])
@pytest.mark.parametrize("lag", [0, 1])
def test_acquisition_of_protected_authority_blocks_a_joint_trusted_handoff(target, deny_delay, lag):
    snapshot, contract = protected_assumption(target)
    profile = timing(deny_delay, deny_delay, observation_lag_ticks=lag,
                     observation_fields=["keys"], recovery=recovery_profile())
    result = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": profile})
    joint = result["strategy"]["timed_model"]
    if deny_delay == 0:
        # The original session is denied before it can obtain another role.
        assert joint["model_status"] == "winning_within_model"
        assert joint["model_recovery_strategy_verified"]
    else:
        # Even when authority cannot be observed, the possible acquisition
        # conflicts with the declaration that these identities are trusted.
        assert joint["model_status"] == "unknown"
        assert any("overlaps" in reason for reason in joint["unknown_reasons"])
        assert not joint["model_recovery_strategy_verified"]
        assert not joint["model_overall_restore_deadline_verified"]


@pytest.mark.parametrize("target", [RECOVERY, OTHER, RESTORE])
@pytest.mark.parametrize("lag", [0, 1])
def test_initial_protected_attacker_session_is_not_reclassified_at_phase_entry(target, lag):
    snapshot, contract = protected_assumption(target)
    profile = timing(initial_attacker_role_arns=[ATTACKER, target],
                     observation_lag_ticks=lag, observation_fields=["keys"],
                     recovery=recovery_profile())
    joint = analyze_inventory(snapshot, contract, {**BOUNDS, "containment_timing": profile})["strategy"]["timed_model"]
    assert joint["model_status"] == "unknown"
    assert any("Initial attacker authority overlaps" in reason for reason in joint["unknown_reasons"])
    assert not joint["model_recovery_strategy_verified"]
    assert not joint["recovery_workflow"]["root_node_ids"]


@pytest.mark.parametrize("operation", ["kms:DisableKey", "kms:PutKeyPolicy", "backup:DeleteRecoveryPoint"])
def test_denying_original_role_preserves_an_already_acquired_helpers_authority(operation):
    snapshot, contract = configuration(["sts:AssumeRole"], locked=False)
    helper = principal(OTHER, [operation])
    helper["trust_policy"] = policy("sts:AssumeRole", Principal={"AWS": ATTACKER})
    snapshot["principals"].append(helper)
    model = Model(snapshot, contract, BOUNDS)
    acquired = next(state for action, state in model.attacks(model.initial)
                    if action["action"] == "sts:AssumeRole" and action["resource_id"] == OTHER)
    original_denied = replace(acquired, denied_roles=frozenset({ATTACKER}))
    assert OTHER in original_denied.attacker_roles
    assert any(action["actor"] == OTHER and action["action"] == operation
               for action, _ in model.attacks(original_denied))
    # Effective denial of the helper changes every session of that role;
    # denying only the session's source role does not revoke the derived one.
    both_denied = replace(original_denied, denied_roles=frozenset({ATTACKER, OTHER}))
    assert not model.attacks(both_denied)
    assert not model.last_attack_unknown


def test_reassuming_a_denied_helper_does_not_restore_its_execution_authority():
    snapshot, contract = configuration()
    snapshot["principals"][1]["identity_policies"] = [policy(["sts:AssumeRole", "backup:DescribeRestoreJob"])]
    helper = principal(OTHER, ["backup:StartRestoreJob", "iam:PassRole", "backup:DescribeRestoreJob"])
    helper["trust_policy"] = policy("sts:AssumeRole", Principal={"AWS": RECOVERY})
    snapshot["principals"].append(helper)
    model = Model(snapshot, contract, BOUNDS)
    denied = replace(model.initial, denied_roles=frozenset({OTHER}))
    # Trust may still permit issuing the session; its role-wide explicit
    # deny remains in effect when those credentials submit a restore.
    assert model.assume(denied, RECOVERY, OTHER).allowed
    assert model.restore_checks(denied, model.inventory.get(RP), frozenset({OTHER}))[0] == "violation"
    game = RecoveryGame(model, timing(recovery=recovery_profile(deadline_ticks=4)))
    frame = Frame(denied)
    world = RecoveryWorld(frame, model.trusted, (), (frame,))
    token = 0, BOUNDS["recovery_depth"], frozenset({world}), (0, projection(frame, game.fields))
    assert game.solve(token) == "losing"
    assert all(choice["action"].get("action") != "backup:StartRestoreJob"
               for choice in game.choices.values())


@pytest.mark.parametrize("boundary", [policy("kms:Decrypt"), policy("kms:DisableKey", effect="Deny")])
def test_boundary_removal_exposes_authority_in_a_retained_acquired_session(boundary):
    snapshot, contract = configuration(["sts:AssumeRole"])
    helper = principal(OTHER, ["kms:DisableKey"])
    helper["trust_policy"] = policy("sts:AssumeRole", Principal={"AWS": ATTACKER})
    helper["permissions_boundary"] = deepcopy(boundary)
    snapshot["principals"].append(helper)
    model = Model(snapshot, contract, BOUNDS)
    acquired = next(state for action, state in model.attacks(model.initial)
                    if action["action"] == "sts:AssumeRole" and action["resource_id"] == OTHER)
    assert not model.authorize(acquired, OTHER, "kms:DisableKey", KEY).allowed
    assert not any(action["action"] == "kms:DisableKey" for action, _ in model.attacks(acquired))
    changed = replace(acquired, removed_boundaries=frozenset({OTHER}))
    assert model.authorize(changed, OTHER, "kms:DisableKey", KEY).allowed
    assert any(action["actor"] == OTHER and action["action"] == "kms:DisableKey"
               for action, _ in model.attacks(changed))
    # A cached answer for the mutated boundary cannot leak backward into the
    # retained session in a world where that boundary still exists.
    assert not model.authorize(acquired, OTHER, "kms:DisableKey", KEY).allowed


def test_added_trust_cannot_remove_an_existing_explicit_deny_on_acquisition():
    snapshot, contract = configuration(["sts:AssumeRole"])
    helper = principal(OTHER, ["kms:DisableKey"])
    helper["trust_policy"] = policy("sts:AssumeRole", effect="Deny", Principal={"AWS": ATTACKER})
    snapshot["principals"].append(helper)
    model = Model(snapshot, contract, BOUNDS)
    changed = replace(model.initial, changed_trust=frozenset({OTHER}))
    assert not model.assume(changed, ATTACKER, OTHER).allowed
    assert not any(action["action"] == "sts:AssumeRole" and action["resource_id"] == OTHER
                   for action, _ in model.attacks(changed))


@pytest.mark.parametrize("use_short_key_alias", [False, True])
@pytest.mark.parametrize("damage", ["Disabled", "PendingDeletion", "Deleted"])
def test_key_dependency_changes_apply_to_every_backup_sharing_it(use_short_key_alias, damage):
    snapshot, contract = configuration()
    second = deepcopy(snapshot["resources"][3])
    second["id"] += "-shared-alternative"
    second["properties"]["arn"] += "-shared-alternative"
    if use_short_key_alias:
        second["properties"]["kms_key_id"] = snapshot["resources"][1]["properties"]["key_id"]
    snapshot["resources"].append(second)
    snapshot["relationships"].extend([
        {"source": second["id"], "target": VAULT, "kind": "stored_in"},
        {"source": WORKLOAD, "target": second["id"], "kind": "backed_up_by"},
    ])
    if not use_short_key_alias:
        snapshot["relationships"].append({"source": second["id"], "target": KEY, "kind": "encrypted_by"})
    contract["backup_ids"].append(second["id"])
    model = Model(snapshot, contract, BOUNDS)
    assert model.key_ids == {KEY}
    assert all(model.backup_key_ids(model.inventory.get(identity)) == (KEY,) for identity in contract["backup_ids"])
    damaged = model.initial.key_update(KEY, damage)
    for identity in contract["backup_ids"]:
        status, _, _ = model.restore_checks(damaged, model.inventory.get(identity), model.trusted)
        assert status == "violation"
    recovery, plans = model.plan_recovery(damaged)
    assert recovery == ("violation" if damage == "Deleted" else "holds")
    assert len(plans) == 2
    for plan in plans:
        if damage == "Deleted":
            assert plan["feasible"] is False
        else:
            repairs = [step for step in plan["steps"] if step["action"].startswith("kms:")]
            assert [step["resource_id"] for step in repairs] == [KEY] * (2 if damage == "PendingDeletion" else 1)
