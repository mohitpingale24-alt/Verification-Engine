"""Independent asynchronous recovery checks; no application DB or cloud calls."""
import ast
from copy import deepcopy
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.recovery import (generated_recovery_cases, recovery_reference_analyze,
                                         _RecoveryReference, World, Pending, START, COMPLETE)

CASES = list(generated_recovery_cases())


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_recovery_reference_matches_hand_checked_obligation(case):
    before = deepcopy(case)
    expected = recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert expected["model_status"] == case["hand_checked_model_status"], (case["id"], expected)
    assert case == before


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_recovery_engine_matches_independent_oracle(case):
    before = deepcopy(case)
    expected = recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    actual = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])
    timed = actual["strategy"]["timed_model"]
    assert timed["model_status"] == expected["model_status"], (case["id"], expected, timed)
    assert timed["model_recovery_strategy_verified"] is expected["model_recovery_strategy_verified"]
    assert timed["model_overall_restore_deadline_verified"] is expected["model_overall_restore_deadline_verified"]
    assert actual["summary"]["live_cloud_verified"] is False
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["overall_restore_deadline_verified"] is False
    assert case == before


def test_recovery_reference_does_not_import_application_solver():
    source = Path(__file__).parents[1] / "validation/recovery.py"
    tree = ast.parse(source.read_text())
    imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    imports.extend(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
    assert not any("app.engine" in name or "containment" in name or "common_recovery" in name for name in imports)


def test_recovery_reference_has_no_fresh_recovery_observation_at_entry():
    case = CASES[0]
    model = _RecoveryReference(case["snapshot"], case["contract"], case["bounds"])
    assert model.root[-1] is None
    assert model.terminal(model.root[2], model.root[-1]) is False


def test_completion_is_an_automatic_environment_event_without_an_extra_response_action():
    case = next(case for case in CASES if case["id"] == "intervals-0-0-1-1-0-0-deadline-2")
    model = _RecoveryReference(case["snapshot"], case["contract"], case["bounds"])
    root = next(iter(model.root[2]))
    issued = model.issue(root, START, 0)
    assert len(issued) == 1
    started = next(iter(issued))
    assert started.job == 1 and started.pending.kind == COMPLETE
    assert model.arrivals(started, 1) == {World(2, 0, None, started.history)}
    bad, children = model.successors(*model.root[:3], START)
    assert bad is False
    assert all(child[1] == model.physical.recovery_depth - 1 for child in children)
    assert all(all(world.job == 2 for world in child[2]) for child in children)


def test_known_failure_defeats_missing_validation_timing_in_another_branch():
    case = next(case for case in CASES if case["id"] == "known-failure-defeats-unknown-validation-delay")
    model = _RecoveryReference(case["snapshot"], case["contract"], case["bounds"])
    bad, children = model.successors(*model.root[:3], START)
    assert bad is True and children
    assert model.solve() == "no_winning_strategy"


def test_reference_covers_explicit_timing_observation_and_session_boundaries():
    assert {case["hand_checked_model_status"] for case in CASES} == {"winning_within_model", "no_winning_strategy", "unknown"}
    assert len({case["family"] for case in CASES}) >= 10


@pytest.mark.parametrize("mutation", [
    lambda s, c, b: b["containment_timing"].pop("recovery"),
    lambda s, c, b: b["containment_timing"]["recovery"].update(deadline_ticks=True),
    lambda s, c, b: b["containment_timing"]["recovery"].update(sessions_valid_through_tick=65),
    lambda s, c, b: b["containment_timing"]["recovery"].update(restore_outcomes=["COMPLETED", "COMPLETED"]),
    lambda s, c, b: b["containment_timing"]["recovery"]["operation_delays"]["backup:StartRestoreJob"].update(min_ticks=2, max_ticks=1),
    lambda s, c, b: b["containment_timing"]["recovery"].update(observation_fields=["pending"]),
    lambda s, c, b: s["resources"][1]["properties"].update(state="Disabled"),
    lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "kms:DisableKey", "Resource": s["resources"][1]["id"]}),
])
def test_reference_refuses_facts_outside_closed_recovery_fragment(mutation):
    case = deepcopy(CASES[0])
    mutation(case["snapshot"], case["contract"], case["bounds"])
    result = recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["model_status"] == "unknown" and result["complete"] is False
    assert result["reason"]
