"""One-tick transition correspondence and deliberate scheduler omissions."""
import ast
from dataclasses import replace
from pathlib import Path

import pytest

from backend.app.engine.common_recovery import RecoveryGame
from backend.validation import delivery_kernel as kernel
from scripts.validate_delivery_refinement import production


CASES = list(kernel.cases())


def case_for(stage="issue_start", lag=1, variant="success", start=(0, 0)):
    return next(case for case in CASES if case["stage"] == stage and case["lag"] == lag
                and case["variant"] == variant and case["start"] == start and case["tick"] == 2)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["id"])
def test_complete_observation_groups_match_committed_schedule_reference(case):
    actual, _ = production(case)
    assert actual == kernel.step(case)


def test_pending_windows_are_covered_by_the_declared_profile():
    for case in CASES:
        _, _, pending, _ = kernel.initial(case)
        if pending:
            kind, earliest, latest = pending
            assert (earliest - case["tick"], latest - case["tick"]) == case[kind]
            assert latest > case["tick"]


def test_stale_observation_does_not_replace_current_physical_state():
    case = case_for()
    groups, unknown, bad = kernel.step(case)
    assert not unknown and not bad
    assert (2, "NOT_STARTED", "not_started") in groups
    assert (3, "COMPLETED", "not_started") in groups
    for _, (tick, remaining, worlds) in groups.items():
        assert tick == 3 and remaining == 2
        assert all(world.restore == "COMPLETED" for world in worlds)


def test_physical_failure_precedes_expired_observation_credentials():
    case = {**case_for(variant="restore_failure"), "session_until": 2}
    assert kernel.step(case) == ({}, False, True)
    assert production(case)[0] == kernel.step(case)


def test_reference_detects_dropping_stale_observation_branches(monkeypatch):
    original = RecoveryGame._transition

    def fresh_only(game, token, action):
        children, unknown, bad = original(game, token, action)
        return {obs: child for obs, child in children.items() if obs[0] == token[0] + 1}, unknown, bad

    monkeypatch.setattr(RecoveryGame, "_transition", fresh_only)
    case = case_for(lag=2)
    assert production(case)[0] != kernel.step(case)


def test_reference_detects_discarding_a_failure_outcome(monkeypatch):
    original = RecoveryGame._effect

    def optimistic(game, world, event, tick):
        children, unknown = original(game, world, event, tick)
        return [child for child in children if child.frame.job[1] != "FAILED"], unknown

    monkeypatch.setattr(RecoveryGame, "_effect", optimistic)
    case = case_for(variant="restore_failure")
    assert production(case)[0] != kernel.step(case)


def test_reference_detects_forcing_pending_events_to_arrive_early(monkeypatch):
    original = RecoveryGame.deliver

    def early(game, world, tick):
        world = replace(world, pending=tuple(replace(event, earliest=tick, latest=tick) for event in world.pending))
        return original(game, world, tick)

    monkeypatch.setattr(RecoveryGame, "deliver", early)
    case = case_for(start=(0, 2))
    assert production(case)[0] != kernel.step(case)


def test_kernel_imports_only_standard_library():
    tree = ast.parse(Path(kernel.__file__).read_text())
    modules = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    modules |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert modules <= {"dataclasses", "itertools"}
