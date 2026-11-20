"""Guard exact memoization while retaining every modeled recovery alternative.

Fixtures are generated model inputs; these checks make no AWS calls and never
write application data. Assertions concern witnesses and evidence semantics,
not timing thresholds that vary between computers.
"""
from dataclasses import replace
from copy import deepcopy
from types import SimpleNamespace

import pytest

from backend.app.engine.analysis import LimitReached, Model
from backend.app.engine import analyze_inventory
from scripts.benchmark_engine import make_fixture, policy


def model_fixture(size=3):
    case = {"id": "memoization-test", "family": "recovery_candidates", "size": size}
    snapshot, contract = make_fixture(case, "123456789012", "us-east-1")
    model = Model(snapshot, contract, {"attack_depth": 1, "recovery_depth": 8,
                                       "max_states": 20000, "timeout_seconds": 10})
    return SimpleNamespace(model=model, snapshot=snapshot, contract=contract,
                           backups=contract["backup_ids"], keys=sorted(model.key_ids))


def actions(plan):
    return [step["action"] for step in plan["steps"]]


def test_disjoint_dependencies_reuse_checks_but_keep_each_full_plan(monkeypatch):
    fixture = model_fixture(40)
    model = fixture.model
    calls = []
    original = model._restore_checks

    def count(state, backup, actors):
        calls.append(backup["id"])
        return original(state, backup, actors)

    monkeypatch.setattr(model, "_restore_checks", count)
    status, initial = model.plan_recovery(model.initial)
    assert status == "holds" and len(initial) == 40
    affected_backup = fixture.backups[0]
    key = model.backup_key_ids(model.inventory.get(affected_backup))[0]
    changed = model.initial.key_update(key, "Disabled")
    status, repaired = model.plan_recovery(changed)
    assert status == "holds" and [plan["backup_id"] for plan in repaired] == fixture.backups
    assert len(calls) == 41  # Only the one physical dependency changed.
    for plan in repaired:
        assert plan["feasible"] is True
        assert actions(plan) == (["kms:EnableKey"] if plan["backup_id"] == affected_backup else []) + [
            "backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate"]
    # A fact-cache hit does not omit budget accounting for a recovery node.
    assert model.visited == 81


def test_shared_key_updates_every_dependent_backup_without_changing_others():
    fixture = model_fixture()
    first_key = fixture.model.backup_key_ids(fixture.model.inventory.get(fixture.backups[0]))[0]
    for relationship in fixture.snapshot["relationships"]:
        if relationship["source"] == fixture.backups[1] and relationship["kind"] == "encrypted_by":
            relationship["target"] = first_key
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    assert model.plan_recovery(model.initial)[0] == "holds"
    status, plans = model.plan_recovery(model.initial.key_update(first_key, "PendingDeletion"))
    assert status == "holds"
    for index, plan in enumerate(plans):
        expected = ["kms:CancelKeyDeletion", "kms:EnableKey"] if index in {0, 1} else []
        assert actions(plan) == expected + ["backup:StartRestoreJob", "backup:WaitForRestoreCompletion", "application:Validate"]


def test_policy_mutations_and_deleted_alternatives_never_reuse_stale_holds():
    fixture = model_fixture()
    model = fixture.model
    assert model.plan_recovery(model.initial)[0] == "holds"
    deleted = replace(model.initial, deleted=frozenset({fixture.backups[0]}))
    status, plans = model.plan_recovery(deleted)
    assert status == "holds" and plans[0]["feasible"] is False
    assert all(plan["feasible"] is True for plan in plans[1:])
    denied = replace(model.initial, denied_roles=frozenset({model.restore_role}))
    status, plans = model.plan_recovery(denied)
    assert status == "violation" and all(plan["feasible"] is False for plan in plans)
    key = model.backup_key_ids(model.inventory.get(fixture.backups[0]))[0]
    status, plans = model.plan_recovery(replace(model.initial, denied_keys=frozenset({key})))
    assert status == "holds" and plans[0]["feasible"] is False
    assert all(plan["feasible"] is True for plan in plans[1:])


def test_authorizer_projection_reuses_physical_states_but_not_policy_changes():
    fixture = model_fixture()
    model = fixture.model
    initial_auth = model.authorizer(model.initial)
    physical = replace(model.initial.key_update(fixture.keys[0], "Disabled"),
                       deleted=frozenset({fixture.backups[0]}), unlocked=frozenset({"vault"}))
    assert model.authorizer(physical) is initial_auth
    for field, target in (("denied_roles", model.recovery), ("denied_keys", fixture.keys[0]),
                          ("changed_trust", model.recovery), ("removed_boundaries", model.recovery)):
        assert model.authorizer(replace(model.initial, **{field: frozenset({target})})) is not initial_auth


def test_hot_policy_view_survives_many_cold_probes_and_eviction_preserves_authority():
    fixture = model_fixture(40)
    model = fixture.model
    denied = replace(model.initial, denied_roles=frozenset({model.compromised}))
    hot = model.authorizer(denied)
    first_probe = replace(model.initial, denied_keys=frozenset({fixture.keys[0]}))
    first_auth = model.authorizer(first_probe)
    pristine = deepcopy((fixture.snapshot, fixture.contract))
    for key in fixture.keys:
        model.authorizer(replace(model.initial, denied_keys=frozenset({key})))
        assert model.authorizer(denied) is hot
        assert len(model._auth_cache) <= 32
    # Rebuild an evicted policy view, then verify fresh permission decisions
    # directly through that view so a decision-cache hit cannot mask errors.
    rebuilt = model.authorizer(first_probe)
    assert rebuilt is not first_auth
    key = fixture.keys[0]
    assert rebuilt.authorize(model.recovery, "kms:EnableKey", key, {}, key).value == "deny"
    assert hot.authorize(model.compromised, "kms:DisableKey", key, {}, key).value == "deny"
    assert model.authorizer(model.initial).authorize(
        model.recovery, "kms:EnableKey", key, {}, key).value == "allow"
    assert (fixture.snapshot, fixture.contract) == pristine


@pytest.mark.parametrize("values,expected", [
    ([0.0, -0.0, 0.0], ["deny", "allow", "deny"]),
    (["{'review'}", {"review"}, "{'review'}"], ["allow", "unknown", "allow"]),
    ([True, 1, True], ["allow", "deny", "allow"]),
    ([None, "None", None], ["deny", "allow", "deny"]),
])
def test_context_cache_preserves_types_signed_zero_and_absence(values, expected):
    fixture = model_fixture(1)
    actor = fixture.contract["recovery_principal_arn"]
    required = "-0.0" if type(values[0]) is float else str(values[0] if values[0] is not None else "None")
    fixture.snapshot["principals"][1]["identity_policies"] = [
        policy("iam:PassRole", Condition={"StringEquals": {"review": required}})]
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    target = model.restore_role
    assert [model.authorize(model.initial, actor, "iam:PassRole", target, {"review": value}).value
            for value in values] == expected
    assert model.authorize(model.initial, actor, "iam:PassRole", target, {}).value == "unknown"


def test_assumption_cache_observes_evolving_trust_boundary_and_role_deny():
    fixture = model_fixture(1)
    caller = fixture.contract["compromised_principal_arn"]
    target = fixture.contract["recovery_principal_arn"]
    fixture.snapshot["principals"][0]["identity_policies"] = [policy("sts:AssumeRole")]
    fixture.snapshot["principals"][0]["permissions_boundary"] = policy("ec2:DescribeVolumes")
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    trusted = replace(model.initial, changed_trust=frozenset({target}))
    # Direct same-account trust with an unmet boundary remains outside the
    # engine's supported trust grant fragment; cache it as unknown, not allow.
    assert model.assume(trusted, caller, target).value == "unknown"
    removed = replace(trusted, removed_boundaries=frozenset({caller}))
    assert model.assume(removed, caller, target).value == "allow"
    denied = replace(removed, denied_roles=frozenset({caller}))
    assert model.assume(denied, caller, target).value == "deny"
    assert model.assume(model.initial, caller, target).value == "deny"


def test_unknown_evidence_and_mutable_return_reasons_remain_independent():
    fixture = model_fixture(1)
    fixture.contract["destination"]["compatible"] = None
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    backup = model.inventory.get(fixture.backups[0])
    status, reasons, actor = model.restore_checks(model.initial, backup, model.trusted)
    assert status == "unknown" and "Destination compatible evidence was not declared" in reasons
    reasons.append("caller-only mutation")
    cached = model.restore_checks(model.initial, backup, model.trusted)
    assert cached[0] == "unknown" and "caller-only mutation" not in cached[1]
    assert model.plan_recovery(model.initial)[0] == "unknown"


def test_recovery_bounds_and_rto_witness_survive_memoization():
    fixture = model_fixture(1)
    fixture.contract.update(rto_minutes=9)
    fixture.contract["validation"].update(evidence_status="measured", measured_restore_minutes=8,
                                         artifact_reference="test-fixture://measurement",
                                         repair_step_minutes={"kms:CancelKeyDeletion": 1, "kms:EnableKey": 1})
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    key = model.backup_key_ids(model.inventory.get(fixture.backups[0]))[0]
    status, plans = model.plan_recovery(model.initial)
    assert status == "holds" and plans[0]["rto"]["status"] == "observed_meets"
    status, plans = model.plan_recovery(model.initial.key_update(key, "PendingDeletion"))
    assert status == "unknown" and plans[0]["rto"]["status"] == "observed_exceeds"
    assert actions(plans[0])[:2] == ["kms:CancelKeyDeletion", "kms:EnableKey"]
    shallow = Model(fixture.snapshot, fixture.contract, {**fixture.model.bounds, "recovery_depth": 4})
    assert shallow.plan_recovery(shallow.initial.key_update(key, "PendingDeletion"))[0] == "violation"


def test_warm_check_cache_does_not_bypass_search_state_or_deadline_limits(monkeypatch):
    fixture = model_fixture(1)
    model = fixture.model
    assert model.plan_recovery(model.initial)[0] == "holds"
    different_state = replace(model.initial, deleted=frozenset({"unselected-point"}))
    model.visited = model.bounds["max_states"]
    with pytest.raises(LimitReached, match="max_states"):
        model.plan_recovery(different_state)
    model.visited = 0
    monkeypatch.setattr("backend.app.engine.analysis.monotonic", lambda: model.deadline + 1)
    with pytest.raises(LimitReached, match="timeout_seconds"):
        model.plan_recovery(different_state)


@pytest.mark.parametrize("order", [(0, 1, 2), (2, 1, 0)])
def test_existential_checks_bad_and_unknown_alternatives_until_complete_witness(order):
    fixture = model_fixture()
    for resource in fixture.snapshot["resources"]:
        if resource["id"] == fixture.backups[0]:
            resource["properties"]["status"] = "FAILED"
        elif resource["id"] == fixture.backups[1]:
            resource["properties"]["status"] = "UNKNOWN"
    fixture.contract["backup_ids"] = [fixture.backups[index] for index in order]
    pristine = deepcopy((fixture.snapshot, fixture.contract))
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    status, witness = model.plan_recovery(model.initial, complete=False)
    assert status == "holds" and len(witness) == 1
    assert witness[0]["backup_id"] == fixture.backups[2] and witness[0]["feasible"] is True
    assert model.recovery_alternatives_checked == order.index(2) + 1
    assert model.initial not in model._recovery_cache
    _, public = model.plan_recovery(model.initial)
    assert [plan["backup_id"] for plan in public] == fixture.contract["backup_ids"]
    expected = {fixture.backups[0]: False, fixture.backups[1]: None, fixture.backups[2]: True}
    assert all(plan["feasible"] is expected[plan["backup_id"]] for plan in public)
    assert model.recovery_full_queries == 1 and model.recovery_existential_queries == 1
    assert (fixture.snapshot, fixture.contract) == pristine


@pytest.mark.parametrize("unknown_kind", ["freshness", "rto"])
def test_existential_witness_requires_freshness_and_complete_rto_evidence(unknown_kind):
    fixture = model_fixture(2)
    if unknown_kind == "freshness":
        for resource in fixture.snapshot["resources"]:
            if resource["id"] == fixture.backups[0]:
                resource["properties"].pop("created_at")
    else:
        fixture.contract["rto_minutes"] = 10
        fixture.contract["validation"].update(evidence_status="measured", measured_restore_minutes=8,
                                             artifact_reference="test-fixture://observation")
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    state = model.initial
    if unknown_kind == "rto":
        first_key = model.backup_key_ids(model.inventory.get(fixture.backups[0]))[0]
        state = state.key_update(first_key, "Disabled")  # No repair-duration evidence.
    status, witness = model.plan_recovery(state, complete=False)
    assert status == "holds" and witness[0]["backup_id"] == fixture.backups[1]
    assert model.recovery_alternatives_checked == 2
    _, all_plans = model.plan_recovery(state)
    assert len(all_plans) == 2 and all_plans[0]["feasible"] is None
    assert all_plans[0]["steps"]  # Bare restore success did not satisfy the OR guard.


@pytest.mark.parametrize("expected", ["violation", "unknown"])
def test_nonpositive_existential_result_keeps_full_negative_evidence(expected):
    fixture = model_fixture()
    if expected == "unknown":
        fixture.contract["destination"]["compatible"] = None
    model = Model(fixture.snapshot, fixture.contract, fixture.model.bounds)
    state = replace(model.initial, denied_roles=frozenset({model.restore_role})) if expected == "violation" else model.initial
    status, plans = model.plan_recovery(state, complete=False)
    assert status == expected and len(plans) == len(fixture.backups)
    assert all(plan["unmet"] for plan in plans)
    previous = (model.visited, model.recovery_queries, model.recovery_alternatives_checked)
    assert model.plan_recovery(state) == (status, plans)
    assert (model.visited, model.recovery_queries, model.recovery_alternatives_checked) == previous
    assert model.recovery_full_cache_hits == 1


def test_analysis_exports_all_initial_plans_while_internal_holds_queries_are_existential():
    fixture = model_fixture(20)
    result = analyze_inventory(fixture.snapshot, fixture.contract, fixture.model.bounds)
    assert result["status"] == "holds_within_bounds"
    assert [plan["backup_id"] for plan in result["recovery_plans"]] == fixture.backups
    assert len(result["recovery_plans"]) == 20 and result["summary"]["attack_states"] == 21
    exploration = next(entry["details"] for entry in result["coverage"] if entry["component"] == "bounded exploration")
    assert exploration["recovery_full_queries"] == 1 and exploration["recovery_existential_queries"] == 20
    assert exploration["recovery_alternatives_checked"] == 40
    assert exploration["total_states"] < 100  # All 21 attack prefixes still checked.


def test_warm_existential_witness_refuses_expired_time_and_exhausted_state_budget(monkeypatch):
    fixture = model_fixture()
    model = fixture.model
    assert model.plan_recovery(model.initial, complete=False)[0] == "holds"
    model.visited = model.bounds["max_states"]
    with pytest.raises(LimitReached, match="max_states"):
        model.plan_recovery(model.initial, complete=False)
    model.visited = 0
    monkeypatch.setattr("backend.app.engine.analysis.monotonic", lambda: model.deadline + 1)
    with pytest.raises(LimitReached, match="timeout_seconds"):
        model.plan_recovery(model.initial, complete=False)
