"""Projection closure boundaries and independent finite key-effect mapping."""
from itertools import product

import pytest

from backend.app.engine.analysis import Model
from backend.app.engine.containment import recovery_containment_status
from backend.tests.test_engine import ATTACKER, policy
from backend.tests.test_recovery_closure_edges import closure_result, unused_dangerous_key
from backend.validation.projection_kernel import (
    CANCEL, ENABLE, key_attacks, projection, repair_effect, repair_region,
)
from scripts.validate_projection_refinement import check_case, configurations, inputs


@pytest.mark.parametrize("config", list(configurations()))
def test_projection_and_key_transitions_match_supported_generated_case(config):
    result = check_case(config)
    assert result["passed"], result["errors"]
    assert result["closure_pairs"] > 0 and result["repair_effects"] > 0


@pytest.mark.parametrize("can_deny", [False, True])
def test_unknown_unused_key_cannot_establish_conservative_quiescence(can_deny):
    snapshot, contract = unused_dangerous_key("Unknown")
    if can_deny:
        snapshot["principals"][1]["identity_policies"].append(policy("iam:PutRolePolicy"))
    result = closure_result(snapshot, contract, mode="conservative", attack_depth=0)
    assert result["model_status"] == ("winning_within_model" if can_deny else "unknown")
    assert not result["actual_aws_mode_b_verified"]
    if can_deny:
        assert result["policy"]["nodes"][0]["defender_action"]["action"] == "iam:PutRolePolicy"
        assert all(ATTACKER in world["state"]["effective_denied_roles"]
                   for node in result["recovery_workflow"]["policy"]["nodes"] for world in node["possible_worlds"])
    else:
        assert not result["model_recovery_strategy_verified"]
        assert any("unknown during conservative" in reason for reason in result["unknown_reasons"])


def test_unsupported_trust_is_refused_instead_of_treated_as_no_attack():
    config = dict(topology="shared", grants=[0, 3], held=1, denied=0, other_authority=False)
    snapshot, contract, bounds, actors, _ = inputs(config)
    snapshot["principals"][-1]["trust_policy"] = {
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": actors[0]}}]}
    model = Model(snapshot, contract, bounds)
    assert recovery_containment_status(model, model.initial)[0] == "unknown"


def test_current_state_only_projection_misses_cancellation_prefix_attack():
    baseline = (2,)  # PendingDeletion suppresses both physical attacks.
    grants = (2, 0)  # ScheduleKeyDeletion only, no DisableKey grant.
    assert not key_attacks(baseline, grants, 1, 0)
    canceled = repair_effect(baseline, 0, CANCEL)
    assert canceled == (1,) and key_attacks(canceled, grants, 1, 0)
    assert key_attacks(projection(baseline), grants, 1, 0)


def test_projection_preserves_attack_availability_not_restore_executability():
    baseline = (3, 1)  # Deleted stays deleted; Disabled is over-approximated.
    assert projection(baseline) == (3, 0)
    assert set(repair_region(baseline)) == {(3, 1), (3, 0)}
    assert baseline[1] != 0 and projection(baseline)[1] == 0
    # Treating the upper state as the actual restore state would omit repair.
    assert repair_effect(baseline, 0, ENABLE)[0] == 3


def test_shared_identity_cannot_split_into_independently_repaired_aliases():
    config = dict(topology="shared", grants=[0, 0], held=1, denied=0, other_authority=False)
    snapshot, contract, bounds, _, keys = inputs(config)
    model = Model(snapshot, contract, bounds)
    slots = [model.backup_key_ids(model.inventory.get(backup)) for backup in model.backups]
    assert slots == [keys, keys] and len(keys) == 1
    damaged = model.initial.key_update(keys[0], "Disabled")
    repaired = damaged.key_update(keys[0], "Enabled")
    assert all(repaired.key(slot[0]) == "Enabled" for slot in slots)


def test_repair_region_is_closed_under_both_effects_including_mismatched_guards():
    for baseline in product(range(4), repeat=2):
        region = set(repair_region(baseline))
        assert projection(baseline) in region
        for state, slot, operation in product(region, range(2), (CANCEL, ENABLE)):
            assert repair_effect(state, slot, operation) in region
