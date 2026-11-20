"""Independent differential model checks; no database, AWS or seeded app data."""
from copy import deepcopy

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.reference import generated_reference_cases, reference_analyze


CASES = list(generated_reference_cases())


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_production_engine_matches_independent_closed_fragment(case):
    before = deepcopy(case)
    expected = reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert expected["supported"] and expected["complete"], expected
    actual = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])
    assert actual["status"] == expected["status"], (case["id"], expected, actual)
    assert actual["strategy"]["atomic_model_status"] == expected["atomic_model_status"], (case["id"], expected, actual["strategy"])
    assert actual["summary"]["live_cloud_verified"] is False
    assert actual["strategy"]["actual_aws_mode_b_verified"] is False
    assert case == before


def test_reference_requires_cancel_then_enable_before_three_completion_steps():
    case = next(c for c in CASES if c["id"] == "initial-pendingdeletion")
    result = reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["initial_recovery_steps"] == ["kms:CancelKeyDeletion", "kms:EnableKey", "backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate"]


@pytest.mark.parametrize("mutation", [
    lambda s, c: s["gaps"].append({"service": "organizations", "message": "unknown"}),
    lambda s, c: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Action="*"),
    lambda s, c: s["principals"][1]["identity_policies"][0]["Statement"][0].update(Condition={"Bool": {"test": "true"}}),
    lambda s, c: s["principals"][0]["coverage"].update(scp="unknown"),
    lambda s, c: s["resources"][1]["properties"].update(grants=[{"GranteePrincipal": "uncollected"}]),
    lambda s, c: c.update(rto_minutes=60),
    lambda s, c: c["backup_ids"].append("other"),
    lambda s, c: s["principals"][0].update(permissions_boundary={"Statement": []}),
    lambda s, c: s["principals"][0].update(identity_policies=[{}]),
    lambda s, c: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Resource="${aws:PrincipalArn}"),
    lambda s, c: s["resources"][3]["properties"].update(storage_class="ARCHIVE"),
    lambda s, c: s["resources"][3]["properties"]["restore_metadata"].update(kmsKeyId="other-key"),
])
def test_reference_explicitly_rejects_unsupported_semantics(mutation):
    case = deepcopy(CASES[0])
    mutation(case["snapshot"], case["contract"])
    result = reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is False and result["complete"] is False
    assert result["status"] == result["atomic_model_status"] == "unknown"
    assert result["reason"]


def test_reference_honors_its_own_work_limit():
    case = CASES[0]
    result = reference_analyze(case["snapshot"], case["contract"], {**case["bounds"], "max_states": 1})
    assert result["complete"] is False and result["atomic_model_status"] == "unknown"


def test_generated_suite_contains_multiple_outcomes_and_at_least_twelve_families():
    assert len({c["family"] for c in CASES}) >= 12
    outcomes = {(r["status"], r["atomic_model_status"]) for c in CASES
                if (r := reference_analyze(c["snapshot"], c["contract"], c["bounds"]))["complete"]}
    assert ("holds_within_bounds", "winning_within_model") in outcomes
    assert ("violation", "no_winning_strategy") in outcomes
    assert ("violation", "winning_within_model") in outcomes


@pytest.mark.parametrize("identity,mode_a,mode_b", [
    ("baseline", "holds_within_bounds", "winning_within_model"),
    ("initial-pendingdeletion", "holds_within_bounds", "winning_within_model"),
    ("initial-deleted", "violation", "no_winning_strategy"),
    ("depth-pendingdeletion-4", "violation", "no_winning_strategy"),
    ("depth-pendingdeletion-5", "holds_within_bounds", "winning_within_model"),
    ("vault-compliance_grace-depth-1", "holds_within_bounds", "no_winning_strategy"),
    ("vault-compliance_grace-depth-2", "violation", "no_winning_strategy"),
    ("vault-compliance-depth-2", "holds_within_bounds", "winning_within_model"),
    ("attack-iam-putrolepolicy-contain-true", "violation", "winning_within_model"),
    ("attack-kms-disablekey-contain-false", "holds_within_bounds", "no_winning_strategy"),
    ("role-mutation-resource-outside", "holds_within_bounds", "winning_within_model"),
    ("rpo-stale", "violation", "no_winning_strategy"),
])
def test_reference_matches_hand_checked_model_obligations(identity, mode_a, mode_b):
    case = next(c for c in CASES if c["id"] == identity)
    result = reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["status"] == mode_a
    assert result["atomic_model_status"] == mode_b
