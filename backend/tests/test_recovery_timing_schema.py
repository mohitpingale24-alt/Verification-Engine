"""Recovery timing assumptions are explicit and strict; fixtures never seed app data."""
from copy import deepcopy

import pytest
from pydantic import ValidationError

from backend.app.schemas import Bounds, ContainmentTiming, RecoveryTiming


def recovery_profile():
    return {
        "deadline_ticks": 12,
        "sessions_valid_through_tick": 14,
        "operation_delays": {
            "sts:AssumeRole": {"min_ticks": 0, "max_ticks": 1},
            "kms:CancelKeyDeletion": {"min_ticks": 1, "max_ticks": 2},
            "kms:EnableKey": {"min_ticks": 0, "max_ticks": 2},
            "backup:StartRestoreJob": {"min_ticks": 0, "max_ticks": 1},
            "backup:WaitForRestoreCompletion": {"min_ticks": 1, "max_ticks": 3},
            "application:Validate": {"min_ticks": 1, "max_ticks": 2},
        },
        "observation_fields": ["keys", "restore_jobs", "application_validation"],
        "restore_outcomes": ["COMPLETED", "FAILED", "ABORTED"],
        "validation_outcomes": ["passed", "failed"],
        "assumptions_reference": "Generated schema regression assumptions; no cloud evidence",
    }


def containment_profile():
    return {
        "tick_seconds": 1.0,
        "horizon_ticks": 4,
        "operation_delays": {"iam:PutRolePolicy": {"min_ticks": 0, "max_ticks": 1}},
        "observation_lag_ticks": 1,
        "observation_fields": ["deleted"],
        "initial_attacker_role_arns": ["arn:aws:iam::123456789012:role/SchemaFixture"],
        "sessions_complete": True,
        "assumptions_reference": "Generated containment schema regression assumptions",
        "max_belief_states": 100,
    }


def test_recovery_profile_is_optional_without_implicit_success_or_timing():
    assert Bounds().containment_timing is None
    for explicit in ({}, {"recovery": None}):
        parsed = ContainmentTiming.model_validate({**containment_profile(), **explicit})
        assert parsed.recovery is None
        assert "recovery" not in parsed.model_dump(exclude_none=True)


def test_nested_recovery_keeps_all_six_delay_intervals_and_declared_failures():
    original = recovery_profile()
    parsed = Bounds.model_validate({"containment_timing": {**containment_profile(), "recovery": original}})
    stored = parsed.containment_timing.recovery.model_dump()
    assert stored == original
    assert len(stored["operation_delays"]) == 6
    assert stored["restore_outcomes"] == ["COMPLETED", "FAILED", "ABORTED"]
    assert stored["validation_outcomes"] == ["passed", "failed"]


def test_missing_operation_delay_is_preserved_for_engine_coverage_check():
    profile = recovery_profile()
    profile["operation_delays"] = {}
    assert RecoveryTiming.model_validate(profile).operation_delays == {}


@pytest.mark.parametrize("deadline,sessions", [(1, 0), (64, 64)])
def test_explicit_integer_boundary_values_are_accepted(deadline, sessions):
    profile = recovery_profile()
    profile.update(deadline_ticks=deadline, sessions_valid_through_tick=sessions)
    profile["operation_delays"]["application:Validate"] = {"min_ticks": 0, "max_ticks": 32}
    parsed = RecoveryTiming.model_validate(profile)
    assert parsed.deadline_ticks == deadline
    assert parsed.sessions_valid_through_tick == sessions
    assert parsed.operation_delays["application:Validate"].max_ticks == 32


@pytest.mark.parametrize("field,value", [
    ("deadline_ticks", 0), ("deadline_ticks", 65), ("deadline_ticks", -1),
    ("deadline_ticks", True), ("deadline_ticks", False), ("deadline_ticks", "12"),
    ("deadline_ticks", 12.0), ("deadline_ticks", 1.5), ("deadline_ticks", None),
    ("sessions_valid_through_tick", -1), ("sessions_valid_through_tick", 65),
    ("sessions_valid_through_tick", True), ("sessions_valid_through_tick", False),
    ("sessions_valid_through_tick", "14"), ("sessions_valid_through_tick", 14.0),
    ("sessions_valid_through_tick", 1.5), ("sessions_valid_through_tick", None),
])
def test_deadline_and_session_bound_refuse_coercion_or_out_of_range(field, value):
    profile = recovery_profile()
    profile[field] = value
    with pytest.raises(ValidationError):
        RecoveryTiming.model_validate(profile)


@pytest.mark.parametrize("field,value", [
    ("observation_fields", []), ("observation_fields", ["keys", "keys"]),
    ("observation_fields", ["restore_jobs", "restore_jobs"]),
    ("observation_fields", ["application_validation", "application_validation"]),
    ("observation_fields", ["unknown"]), ("observation_fields", "restore_jobs"),
    ("observation_fields", [True]),
    ("restore_outcomes", []), ("restore_outcomes", ["COMPLETED", "COMPLETED"]),
    ("restore_outcomes", ["FAILED", "FAILED"]), ("restore_outcomes", ["completed"]),
    ("restore_outcomes", ["RUNNING"]), ("restore_outcomes", [True]),
    ("validation_outcomes", []), ("validation_outcomes", ["passed", "passed"]),
    ("validation_outcomes", ["failed", "failed"]), ("validation_outcomes", ["PASSED"]),
    ("validation_outcomes", ["unknown"]), ("validation_outcomes", [True]),
    ("assumptions_reference", ""), ("assumptions_reference", " \n\t "),
    ("assumptions_reference", "x" * 2049), ("assumptions_reference", None),
])
def test_observations_outcomes_and_source_must_be_supported_explicit_unique(field, value):
    profile = recovery_profile()
    profile[field] = value
    with pytest.raises(ValidationError):
        RecoveryTiming.model_validate(profile)


def test_all_supported_recovery_observations_are_accepted():
    profile = recovery_profile()
    profile["observation_fields"] = [
        "keys", "deleted", "unlocked", "denied_roles", "denied_keys", "attacker_roles",
        "changed_trust", "removed_boundaries", "restore_jobs", "application_validation",
    ]
    assert RecoveryTiming.model_validate(profile).observation_fields == profile["observation_fields"]


@pytest.mark.parametrize("operation", ["iam:PutRolePolicy", "backup:DescribeRestoreJob", "application:Unknown", "sts:assumerole"])
def test_permission_checks_are_not_arbitrary_recovery_delay_operations(operation):
    profile = recovery_profile()
    profile["operation_delays"] = {operation: {"min_ticks": 0, "max_ticks": 1}}
    with pytest.raises(ValidationError):
        RecoveryTiming.model_validate(profile)


@pytest.mark.parametrize("interval", [
    {"min_ticks": 2, "max_ticks": 1}, {"min_ticks": -1, "max_ticks": 1},
    {"min_ticks": 0, "max_ticks": 33}, {"min_ticks": True, "max_ticks": 1},
    {"min_ticks": 0, "max_ticks": False}, {"min_ticks": "0", "max_ticks": 1},
    {"min_ticks": 0, "max_ticks": "1"}, {"min_ticks": 0.0, "max_ticks": 1},
    {"min_ticks": 0, "max_ticks": 1.0}, {"min_ticks": 0}, {"max_ticks": 1},
    {"min_ticks": 0, "max_ticks": 1, "extra": True},
])
def test_nested_delay_intervals_refuse_inversion_coercion_and_missing_bounds(interval):
    profile = recovery_profile()
    profile["operation_delays"]["application:Validate"] = interval
    with pytest.raises(ValidationError):
        RecoveryTiming.model_validate(profile)


@pytest.mark.parametrize("field", list(recovery_profile()))
def test_recovery_profile_has_no_defaults_for_required_evidence(field):
    profile = recovery_profile()
    profile.pop(field)
    with pytest.raises(ValidationError):
        RecoveryTiming.model_validate(profile)


def test_recovery_profile_forbids_unknown_fields_and_leaves_input_unmodified():
    profile = recovery_profile()
    original = deepcopy(profile)
    RecoveryTiming.model_validate(profile)
    assert profile == original
    profile["assume_success"] = True
    with pytest.raises(ValidationError):
        RecoveryTiming.model_validate(profile)
