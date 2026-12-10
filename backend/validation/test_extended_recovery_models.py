"""Tests for the extended finite recovery checker reference models.

Run from the checkout root, e.g.:

    python3 -m pytest backend/validation/test_extended_recovery_models.py -q

or from this directory with the checkout root on the path. The reference
modules under test live in this directory; it is added to ``sys.path``
below, derived from this file — no VM-only path is involved.

What is asserted, and what is deliberately not asserted:

- The explicit checker is deterministic: every case's full result dict
  must equal the hand-computed ``expected`` dict exactly.
- Every lasso counterexample the checker returns must replay through
  ``replay_liveness_counterexample``; every failure path must replay
  through ``replay_failure``.
- The symbolic checker is NOT deterministic in which witness it
  returns (the Z3 solver may return any satisfying model), so symbolic
  checks assert the verdict status plus replay-validity of any returned
  path, never the exact path. A symbolic ``counterexample`` whose path
  fails replay is a defect; a different valid path is not.
- Out-of-range symbolic bounds raise ``ValueError``; that is tested
  directly, not through the case table.
"""

import os
import sys
from time import monotonic

# The reference modules live in this directory; put it on the path so
# the top-level `extended_recovery_models` / `recovery_properties`
# imports resolve when the file is collected from the checkout root.
# The path is derived from this file, never a VM-only directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest

from extended_recovery_models import ALL_CASES
from recovery_properties import (
    bounded_failure_check, check_recovery_properties,
    replay_failure, replay_liveness_counterexample,
)


def _deadline(seconds=30):
    return monotonic() + seconds


def _explicit(case):
    deadline = monotonic() - 1 if case.explicit_deadline == "past" else _deadline()
    return check_recovery_properties(case.transitions, deadline=deadline)


@pytest.mark.parametrize("case", ALL_CASES, ids=[c.id for c in ALL_CASES])
def test_extended_case_explicit_verdict(case):
    if case.expected_error is not None:
        with pytest.raises(ValueError, match=case.expected_error):
            _explicit(case)
        return
    result = _explicit(case)
    assert result == case.expected, case.id


@pytest.mark.parametrize("case", ALL_CASES, ids=[c.id for c in ALL_CASES])
def test_extended_case_counterexamples_replay(case):
    if case.expected_error is not None or case.expected is None:
        return
    if case.expected.get("status") != "complete":
        return
    result = _explicit(case)
    lasso = result["inevitable_recovery"]["counterexample"]
    if lasso is not None:
        assert replay_liveness_counterexample(case.transitions, lasso), case.id
    failure_path = result["avoids_failure"]["counterexample"]
    if failure_path is not None:
        assert replay_failure(case.transitions, failure_path), case.id
    witness = result["possible_recovery"]["witness"]
    if witness is not None:
        # A possible-recovery witness is a goal path, not a failure path:
        # it must start at the initial state, follow transitions, and end
        # in a goal state.
        assert witness[0] == case.transitions.initial, case.id
        assert witness[-1] in case.transitions.goal, case.id
        assert all(after in case.transitions.successors[before]
                   for before, after in zip(witness, witness[1:])), case.id


@pytest.mark.parametrize("case", ALL_CASES, ids=[c.id for c in ALL_CASES])
def test_extended_case_symbolic_agrees(case):
    if case.expected_error is not None:
        return
    for check in case.symbolic_checks:
        deadline = monotonic() - 1 if check["deadline"] == "past" else _deadline()
        result = bounded_failure_check(case.transitions, steps=check["steps"], deadline=deadline)
        assert result["status"] == check["expected_status"], (case.id, check, result)
        if check["expected_status"] == "unknown":
            assert result["reason"] == check["expected_reason"], (case.id, check, result)
        if check["expected_status"] == "counterexample":
            assert result["max_steps"] == check["steps"], (case.id, check, result)
            assert replay_failure(case.transitions, result["states"]), (case.id, check, result)


def test_symbolic_bound_out_of_range_raises():
    from extended_recovery_models import system
    transitions = system([(1,), (2,), ()])
    for bad_steps in (-1, 33, 100):
        with pytest.raises(ValueError, match="Bound must be between zero and 32"):
            bounded_failure_check(transitions, steps=bad_steps, deadline=_deadline())
    assert bounded_failure_check(transitions, steps=32, deadline=_deadline())["status"] == "holds_within_bound"


def test_explicit_checker_is_deterministic():
    from extended_recovery_models import system
    transitions = system([(1,), (0, 2), (2,)], goal={2})
    first = check_recovery_properties(transitions, deadline=_deadline())
    second = check_recovery_properties(transitions, deadline=_deadline())
    assert first == second


def test_case_table_covers_every_required_category():
    categories = {case.category for case in ALL_CASES}
    assert categories == {
        "boundary", "cyclic", "deadlock", "alternative-plans",
        "conflicting-requirements", "incomplete-evidence", "limits",
    }
    assert len(ALL_CASES) == 33
