"""Generated independent shared-key recovery obligations and guarded scope."""
import ast
from copy import deepcopy
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.joint_recovery import Frame, Event, CANCEL, ENABLE, START
from backend.validation.shared_key_recovery import (
    _SharedKeyReference, _shared_key_fixture, generated_shared_key_recovery_cases,
    shared_key_recovery_reference_analyze)

CASES = list(generated_shared_key_recovery_cases())


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_shared_key_oracle_matches_hand_obligation(case):
    original = deepcopy(case)
    result = shared_key_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["model_status"] == case["hand_checked_model_status"], (case["id"], result)
    assert result["supported"] is case["hand_checked_supported"]
    assert result["complete"] is case["hand_checked_complete"]
    assert result.get("phase_entries_preserve_tick_budget_belief_observation", True)
    assert case == original


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_shared_key_application_agrees_on_supported_complete_reference(case):
    original = deepcopy(case)
    reference = shared_key_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    actual = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])
    timed = actual["strategy"]["timed_model"]
    if reference["supported"] and reference["complete"]:
        assert timed["model_status"] == reference["model_status"], (case["id"], reference, timed)
        assert timed["model_recovery_strategy_verified"] is reference["model_recovery_strategy_verified"]
        assert timed["model_overall_restore_deadline_verified"] is reference["model_overall_restore_deadline_verified"]
    else:
        assert reference["model_status"] == "unknown"
        assert reference["reason"]
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["overall_restore_deadline_verified"] is False
    assert actual["summary"]["live_cloud_verified"] is False
    assert case == original


def named(identity):
    return deepcopy(next(case for case in CASES if case["id"] == identity))


def model_for(case):
    return _SharedKeyReference(case["snapshot"], case["contract"], case["bounds"])


def test_shared_key_is_one_physical_state_and_enable_effect_repairs_both():
    model = model_for(named("serial-shared-helper0-disabled-d3"))
    world = next(iter(model.root[3]))
    assert model.initial_keys == (1,) and model.backup_key_slots == (0, 0)
    assert len(model.backups) == 2 and len(model.keys) == 1
    assert not any(model.runtime_ok(world.frame, alternative) for alternative in (0, 1))
    successors, unknown = model.effect(world, Event(ENABLE, 0, 0, 0, 1), 0, 1)
    assert unknown is False and len(successors) == 1
    repaired = next(iter(successors))
    assert repaired.frame.keys == (0,)
    assert all(model.runtime_ok(repaired.frame, alternative) for alternative in (0, 1))
    assert len(dict(model.projection(repaired.frame, ("keys",)))["keys"]) == 1


def test_shared_pending_deletion_requires_cancel_before_enable_for_both():
    model = model_for(named("serial-shared-helper0-pendingdeletion-d4"))
    world = next(iter(model.root[3]))
    assert world.frame.keys == (2,)
    assert not any(action and action[1] == ENABLE for action in model.actions(1, model.root[3]))
    canceled, uncertain = model.effect(world, Event(CANCEL, 0, 0, 0, 2), 0, 1)
    assert uncertain is False
    intermediate = next(iter(canceled))
    assert intermediate.frame.keys == (1,)
    assert not any(model.runtime_ok(intermediate.frame, alternative) for alternative in (0, 1))
    enabled, _ = model.effect(intermediate, Event(ENABLE, 0, 0, 0, 1), 0, 1)
    assert all(model.runtime_ok(next(iter(enabled)).frame, alternative) for alternative in (0, 1))


def test_shared_pending_effect_guard_prevents_a_second_alias_request():
    model = model_for(named("interval-shared-disabled-hi2-d4"))
    world = next(iter(model.root[3]))
    action = (1, ENABLE, 0)
    assert model.uniform(world, action, 0)
    pending = Event(ENABLE, 0, 0, 2, 1)
    from dataclasses import replace
    delayed_world = replace(world, pending=(pending,))
    assert model.uniform(delayed_world, action, 0) is False
    assert model.actions(1, frozenset({delayed_world})) == [None]
    assert len(model.keys) == 1  # no alternate physical alias to circumvent guard


def test_shared_key_attack_affects_both_but_backup_delete_remains_separate():
    snapshot, contract, bounds = _shared_key_fixture("shared")
    snapshot["principals"][0]["identity_policies"] = [{"Statement": [{"Effect": "Allow", "Action": ["kms:DisableKey", "backup:DeleteRecoveryPoint"], "Resource": "*"}]}]
    next(r for r in snapshot["resources"] if r["type"] == "backup_vault")["properties"].update(locked=False, lock_mode="none")
    model = _SharedKeyReference(snapshot, contract, bounds)
    states = model.attack_states(next(iter(model.root[3])).frame)
    assert len(states) == 3
    disabled = next(state for state in states if state.keys == (1,))
    assert not any(model.runtime_ok(disabled, alternative) for alternative in (0, 1))
    left_deleted = next(state for state in states if state.deleted == 1)
    right_deleted = next(state for state in states if state.deleted == 2)
    assert model.runtime_ok(left_deleted, 0) is False and model.runtime_ok(left_deleted, 1) is True
    assert model.runtime_ok(right_deleted, 0) is True and model.runtime_ok(right_deleted, 1) is False


def test_shared_key_deleted_is_not_two_independent_recovery_paths():
    assert model_for(named("permanent-common-failure-shared")).solve() == "no_winning_strategy"
    distinct = model_for(named("permanent-common-failure-distinct"))
    assert distinct.initial_keys == (3, 0)
    assert distinct.solve() == "winning_within_model"


def test_shared_backups_still_offer_legitimate_backup_deletion_redundancy():
    assert model_for(named("backup-survivor-one-visible1-d4")).solve() == "no_winning_strategy"
    assert model_for(named("backup-survivor-shared-visible1-d4")).solve() == "winning_within_model"
    assert model_for(named("backup-survivor-distinct-visible1-d4")).solve() == "winning_within_model"


def test_shared_hidden_survivors_need_one_common_observation_compatible_choice():
    hidden = model_for(named("backup-survivor-shared-visible0-d4"))
    visible = model_for(named("backup-survivor-shared-visible1-d4"))
    assert hidden.solve() == "no_winning_strategy"
    assert visible.solve() == "winning_within_model"
    entries = [token for _, token in hidden.phase_entries if len(token[3]) > 1]
    assert entries
    for token in entries:
        assert all(hidden.repairable(world.frame) for world in token[3])
        assert not any(action and action[1] == START for action in hidden.actions(1, token[3]))


def test_refusal_on_unused_incomplete_distinct_key_is_not_a_proven_application_loss():
    case = named("missing-distinct-key-policy")
    reference = shared_key_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    actual = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])["strategy"]["timed_model"]
    assert reference["supported"] is False and reference["complete"] is False and reference["model_status"] == "unknown"
    assert actual["model_status"] == "winning_within_model"
    assert actual["actual_aws_mode_b_verified"] is False


@pytest.mark.parametrize("mutate", [
    lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"][0].update(Condition={"StringEquals": {"x": "y"}}),
    lambda s, c, b: s["principals"][1]["identity_policies"][0]["Statement"][0].update(Action="kms:*"),
    lambda s, c, b: s["principals"][2]["identity_policies"][0]["Statement"][0].update(Action="ec2:DeleteSnapshot"),
    lambda s, c, b: s["principals"][1]["coverage"].update(identity_policies_complete=False),
    lambda s, c, b: s["principals"][1].update(request_context={"aws:PrincipalTag/Name": "x"}),
    lambda s, c, b: s["principals"][2]["trust_policy"]["Statement"][0].update(Condition={"StringEquals": {"x": "y"}}),
    lambda s, c, b: s["resources"][1]["properties"]["key_policy"]["Statement"][0].update(Principal={"AWS": c["recovery_principal_arn"]}),
    lambda s, c, b: s["resources"][1]["properties"].update(grants_complete=False),
    lambda s, c, b: s["resources"][2]["properties"].update(lock_mode="governance"),
    lambda s, c, b: s["resources"][-1]["properties"].update(status="EXPIRED"),
    lambda s, c, b: s["relationships"].append({"source": c["backup_ids"][1], "target": c["workload_id"], "kind": "depends_on"}),
    lambda s, c, b: s["relationships"].append(deepcopy(s["relationships"][0])),
    lambda s, c, b: s["resources"].append(deepcopy(s["resources"][1])),
    lambda s, c, b: s["principals"][0]["trust_policy"].update(Statement=[{"Effect": "Allow", "Principal": {"AWS": c["recovery_principal_arn"]}, "Action": "sts:AssumeRole"}]),
    lambda s, c, b: b["containment_timing"].update(initial_attacker_role_arns=[]),
    lambda s, c, b: b["containment_timing"].update(observation_lag_ticks=3),
    lambda s, c, b: b["containment_timing"]["recovery"].update(deadline_ticks=True),
    lambda s, c, b: b.update(timeout_seconds=float("inf")),
])
def test_shared_key_refuses_unsupported_original_facts_without_optimistic_projection(mutate):
    snapshot, contract, bounds = _shared_key_fixture("shared")
    mutate(snapshot, contract, bounds)
    original = deepcopy((snapshot, contract, bounds))
    result = shared_key_recovery_reference_analyze(snapshot, contract, bounds)
    assert result["supported"] is False and result["complete"] is False and result["model_status"] == "unknown"
    assert result["reason"]
    assert (snapshot, contract, bounds) == original


def test_global_source_authority_on_other_key_cannot_disappear_in_first_slice():
    snapshot, contract, bounds = _shared_key_fixture("distinct")
    second_key = [r["id"] for r in snapshot["resources"] if r["type"] == "kms_key"][1]
    snapshot["principals"][1]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "kms:PutKeyPolicy", "Resource": second_key})
    result = shared_key_recovery_reference_analyze(snapshot, contract, bounds)
    assert result["supported"] is False and result["model_status"] == "unknown"
    assert "original source" in result["reason"]


def test_extra_original_resource_cannot_be_dropped_from_structural_projection():
    snapshot, contract, bounds = _shared_key_fixture("shared")
    extra = deepcopy(snapshot["resources"][1]); extra["id"] += "-extra"
    snapshot["resources"].append(extra)
    result = shared_key_recovery_reference_analyze(snapshot, contract, bounds)
    assert result["supported"] is False and "Every original resource" in result["reason"]


def test_shared_key_budget_exhaustion_stays_unknown_without_positive_flags():
    snapshot, contract, bounds = _shared_key_fixture("shared")
    bounds["max_states"] = 1
    result = shared_key_recovery_reference_analyze(snapshot, contract, bounds)
    assert result["supported"] is True and result["complete"] is False and result["model_status"] == "unknown"
    assert result["model_recovery_strategy_verified"] is False
    assert result["model_overall_restore_deadline_verified"] is False


def test_shared_key_oracle_and_transitive_dependencies_import_no_production_code():
    root = Path(__file__).resolve().parents[2]
    allowed = {"__future__", "collections", "copy", "dataclasses", "datetime", "fnmatch", "itertools", "math", "time", "joint_recovery", "reference"}
    for relative in ("backend/validation/shared_key_recovery.py", "backend/validation/joint_recovery.py", "backend/validation/reference.py"):
        tree = ast.parse((root / relative).read_text())
        imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        imports += [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        assert set(imports) <= allowed
        assert not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                       and node.func.id in {"__import__", "eval", "exec", "compile"} for node in ast.walk(tree))
        assert not any(isinstance(node, ast.ImportFrom) and node.level and node.module not in {"joint_recovery", "reference"}
                       for node in ast.walk(tree))


def test_shared_key_report_fingerprints_inputs_and_keeps_refusals_separate():
    from scripts.validate_shared_key_recovery import build_report, fingerprint
    report = build_report()
    summary = report["summary"]
    assert summary["cases"] == len(CASES) >= 150
    assert summary["supported_disagreements"] == summary["supported_false_wins"] == 0
    assert summary["unsupported_refusals"] == 4
    assert summary["refusal_application_label_differences"] == 1
    assert summary["validation_passed_cases"] == summary["cases"]
    assert report["aws_calls"] == report["application_database_writes"] == 0
    assert report["sources_unchanged_during_run"]
    assert "backend/validation/joint_recovery.py" in report["sources"]["files"]
    assert "backend/validation/shared_key_recovery.py" in report["sources"]["files"]
    for row in report["cases"]:
        assert fingerprint(row["inputs"]) == row["input_sha256"]
        if not row["reference"]["supported"]:
            assert row["comparable"] is False and row["supported_agreement"] is None
            assert row["conditional_flags_agree"] is None
    assert any(group["group"] == "permanent-common-failure" and group["designs"]["shared"]["model_status"] != group["designs"]["distinct"]["model_status"]
               for group in report["topology_distinctions"])
