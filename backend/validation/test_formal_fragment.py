"""Tests for the full approved temporal fragment evaluator.

Run from the checkout root:

    python -m pytest backend/validation/test_formal_fragment.py -q

The 42 + 33 regression cases form the agreement set: the evaluator must agree with the existing checker on the five
formulas the checker already implements. The new formulas carry
hand-computed expectations on small hand-built systems.
"""

import re
import sys
from pathlib import Path
from time import monotonic

VALIDATION_DIR = Path(__file__).resolve().parent
sys.path[:0] = [str(VALIDATION_DIR), str(VALIDATION_DIR.parents[1])]

import pytest

from backend.validation.extended_recovery_models import ALL_CASES
from backend.validation.external_recovery_model import (
    build_transition_system, generated_scenarios,
)
from backend.validation.recovery_properties import (
    check_recovery_properties, replay_liveness_counterexample,
)
from formal_fragment import (
    FormulaError, evaluate_formula, parse_formula, replay_evaluation,
)


class _System:
    def __init__(self, successors, initial=0, goal=frozenset(), failure=frozenset()):
        self.successors = tuple(tuple(s) for s in successors)
        self.initial = initial
        self.goal = frozenset(goal)
        self.failure = frozenset(failure)


def _good_deadline():
    return monotonic() + 30


# ---------------------------------------------------------------------------
# Parser: the approved grammar, and only it
# ---------------------------------------------------------------------------

ACCEPTED = [
    "EF goal", "AF goal", "AG goal",
    "EF failure", "AF failure", "AG failure",
    "EF not failure", "AF not failure", "AG not failure",
    "EF deadlock", "AF deadlock", "AG deadlock",
    "EF<=0 failure", "EF<=3 failure", "EF<=32 failure",
]


@pytest.mark.parametrize("text", ACCEPTED)
def test_parser_accepts_the_approved_grammar(text):
    operator, atom, steps = parse_formula(text)
    assert operator in ("EF", "AF", "AG", "EF<=")
    assert atom in ("goal", "failure", "not failure", "deadlock")
    if operator == "EF<=":
        assert 0 <= steps <= 32


REJECTED = [
    "AF AG goal",            # nested
    "EF AF goal",            # nested
    "AG EF failure",         # nested
    "A[true U goal]",        # until
    "EU goal",               # until
    "AF<=5 goal",            # real-time bound
    "EF<=33 failure",        # bound out of range
    "EF<=-1 failure",        # bound out of range
    "EF foo",                # unknown atom
    "AG",                    # missing atom
    "EF goal extra",         # trailing words
    "",                      # empty
    "AF FAIR goal",          # fairness
    "P>=0.5 goal",           # probabilistic
]


@pytest.mark.parametrize("text", REJECTED)
def test_parser_rejects_everything_outside_the_fragment(text):
    with pytest.raises(FormulaError):
        parse_formula(text)


# ---------------------------------------------------------------------------
# Agreement with the existing checker on the five implemented formulas
# ---------------------------------------------------------------------------

def _all_systems():
    for scenario in generated_scenarios():
        yield scenario.id, build_transition_system(scenario)
    for case in ALL_CASES:
        yield case.id, case.transitions


@pytest.mark.parametrize("case_id,system", list(_all_systems()))
def test_ef_goal_agrees_with_possible_recovery(case_id, system):
    deadline = _good_deadline()
    try:
        expected = check_recovery_properties(system, deadline=deadline)
    except ValueError as exc:
        with pytest.raises(ValueError, match=re.escape(str(exc))):
            evaluate_formula("EF goal", system, deadline=deadline)
        return
    got = evaluate_formula("EF goal", system, deadline=deadline)
    assert got["status"] == expected["status"]
    if expected["status"] == "complete":
        assert got["holds"] == expected["possible_recovery"]["holds"]
        if got["holds"]:
            assert replay_evaluation(system, got) is True


@pytest.mark.parametrize("case_id,system", list(_all_systems()))
def test_af_goal_agrees_with_inevitable_recovery(case_id, system):
    deadline = _good_deadline()
    try:
        expected = check_recovery_properties(system, deadline=deadline)
    except ValueError as exc:
        with pytest.raises(ValueError, match=re.escape(str(exc))):
            evaluate_formula("AF goal", system, deadline=deadline)
        return
    got = evaluate_formula("AF goal", system, deadline=deadline)
    assert got["status"] == expected["status"]
    if expected["status"] == "complete":
        assert got["holds"] == expected["inevitable_recovery"]["holds"]
        if not got["holds"]:
            assert replay_evaluation(system, got) is True
            assert replay_liveness_counterexample(
                system, got["counterexample"]) is True


@pytest.mark.parametrize("case_id,system", list(_all_systems()))
def test_ag_not_failure_agrees_with_avoids_failure(case_id, system):
    deadline = _good_deadline()
    try:
        expected = check_recovery_properties(system, deadline=deadline)
    except ValueError as exc:
        with pytest.raises(ValueError, match=re.escape(str(exc))):
            evaluate_formula("AG not failure", system, deadline=deadline)
        return
    got = evaluate_formula("AG not failure", system, deadline=deadline)
    assert got["status"] == expected["status"]
    if expected["status"] == "complete":
        assert got["holds"] == expected["avoids_failure"]["holds"]
        if not got["holds"]:
            assert replay_evaluation(system, got) is True


@pytest.mark.parametrize("case_id,system", list(_all_systems()))
def test_ef_deadlock_agrees_with_deadlock_list(case_id, system):
    deadline = _good_deadline()
    try:
        expected = check_recovery_properties(system, deadline=deadline)
    except ValueError as exc:
        with pytest.raises(ValueError, match=re.escape(str(exc))):
            evaluate_formula("EF deadlock", system, deadline=deadline)
        return
    got = evaluate_formula("EF deadlock", system, deadline=deadline)
    assert got["status"] == expected["status"]
    if expected["status"] == "complete":
        assert got["holds"] == (len(expected["non_goal_deadlocks"]) > 0)
        if got["holds"]:
            assert replay_evaluation(system, got) is True


# ---------------------------------------------------------------------------
# New formulas: hand-computed expectations on small systems
# ---------------------------------------------------------------------------

def test_ag_goal():
    # 0 -> 1 (goal): 0 is not a goal, so AG goal fails at [0].
    system = _System([(1,), (1,)], goal={1})
    got = evaluate_formula("AG goal", system, deadline=_good_deadline())
    assert got == {"formula": "AG goal", "status": "complete", "holds": False,
                   "witness": None, "counterexample": [0]}
    assert replay_evaluation(system, got) is True
    # Single goal state: every reachable state is a goal.
    single = _System([()], goal={0})
    got = evaluate_formula("AG goal", single, deadline=_good_deadline())
    assert got["holds"] is True and got["counterexample"] is None


def test_ag_failure():
    single = _System([()], failure={0})
    got = evaluate_formula("AG failure", single, deadline=_good_deadline())
    assert got["holds"] is True
    chain = _System([(1,), (1,)], failure={1})
    got = evaluate_formula("AG failure", chain, deadline=_good_deadline())
    assert got["holds"] is False and got["counterexample"] == [0]
    assert replay_evaluation(chain, got) is True


def test_af_failure():
    # Every path reaches the failure state.
    system = _System([(1,), (1,)], failure={1})
    got = evaluate_formula("AF failure", system, deadline=_good_deadline())
    assert got["holds"] is True and got["counterexample"] is None
    # The self-loop at 0 avoids failure forever.
    looping = _System([(0, 1), (1,)], failure={1})
    got = evaluate_formula("AF failure", looping, deadline=_good_deadline())
    assert got["holds"] is False
    assert got["counterexample"] == {"states": [0], "cycle_start": 0}
    assert replay_evaluation(looping, got) is True


def test_af_deadlock():
    # Every path deadlocks at 1.
    system = _System([(1,), ()])
    got = evaluate_formula("AF deadlock", system, deadline=_good_deadline())
    assert got["holds"] is True and got["counterexample"] is None
    # The self-loop at 0 never deadlocks.
    looping = _System([(0, 1), ()])
    got = evaluate_formula("AF deadlock", looping, deadline=_good_deadline())
    assert got["holds"] is False
    assert got["counterexample"] == {"states": [0], "cycle_start": 0}
    assert replay_evaluation(looping, got) is True


def test_ef_failure_and_ef_not_failure():
    system = _System([(1,), (1,)], failure={1})
    got = evaluate_formula("EF failure", system, deadline=_good_deadline())
    assert got["holds"] is True and got["witness"] == [0, 1]
    assert replay_evaluation(system, got) is True
    clean = _System([(1,), (1,)])
    got = evaluate_formula("EF failure", clean, deadline=_good_deadline())
    assert got["holds"] is False and got["witness"] is None
    # EF not failure: the initial state 0 is itself not a failure, so
    # the shortest witness is [0].
    got = evaluate_formula("EF not failure", system, deadline=_good_deadline())
    assert got["holds"] is True and got["witness"] == [0]
    all_failure = _System([(1,), (1,)], failure={0, 1})
    got = evaluate_formula("EF not failure", all_failure, deadline=_good_deadline())
    assert got["holds"] is False


def test_af_not_failure():
    # Initial is a failure, but every path leaves failure at 1.
    system = _System([(1,), (1,)], failure={0})
    got = evaluate_formula("AF not failure", system, deadline=_good_deadline())
    assert got["holds"] is True
    # Failure self-loop: no path ever reaches a non-failure state.
    looping = _System([(0,)], failure={0})
    got = evaluate_formula("AF not failure", looping, deadline=_good_deadline())
    assert got["holds"] is False
    assert got["counterexample"] == {"states": [0], "cycle_start": 0}
    assert replay_evaluation(looping, got) is True


def test_ag_deadlock():
    single = _System([()])
    got = evaluate_formula("AG deadlock", single, deadline=_good_deadline())
    assert got["holds"] is True
    chain = _System([(1,), ()])
    got = evaluate_formula("AG deadlock", chain, deadline=_good_deadline())
    assert got["holds"] is False and got["counterexample"] == [0]
    assert replay_evaluation(chain, got) is True


def test_ef_bounded_failure_delegates():
    single = _System([()], failure={0})
    got = evaluate_formula("EF<=0 failure", single, deadline=_good_deadline())
    assert got["status"] == "counterexample" and got["states"] == [0]
    clean = _System([()])
    got = evaluate_formula("EF<=0 failure", clean, deadline=_good_deadline())
    assert got["status"] == "holds_within_bound"


# ---------------------------------------------------------------------------
# Replay: tampered evidence must not replay
# ---------------------------------------------------------------------------

def test_tampered_witness_does_not_replay():
    system = _System([(1,), (1,)], failure={1})
    got = evaluate_formula("EF failure", system, deadline=_good_deadline())
    assert replay_evaluation(system, got) is True
    tampered = dict(got, witness=[0, 0])
    assert replay_evaluation(system, tampered) is False
    tampered = dict(got, witness=[1])
    assert replay_evaluation(system, tampered) is False


def test_tampered_lasso_does_not_replay():
    looping = _System([(0, 1), (1,)], failure={1})
    got = evaluate_formula("AF failure", looping, deadline=_good_deadline())
    assert replay_evaluation(looping, got) is True
    tampered = dict(got, counterexample={"states": [0, 1], "cycle_start": 0})
    assert replay_evaluation(looping, tampered) is False


# ---------------------------------------------------------------------------
# UNKNOWN on bound exceed, and ValueError on invalid systems
# ---------------------------------------------------------------------------

def test_unknown_state_limit():
    big = _System([(i + 1,) if i < 4096 else () for i in range(4097)])
    got = evaluate_formula("EF goal", big, deadline=_good_deadline())
    assert got == {"formula": "EF goal", "status": "unknown", "reason": "state limit"}


def test_unknown_transition_limit():
    # 100 states x 400 successor entries each = 40,000 > 32,768.
    # (Duplicate edges: the count is over entries, as in the checker.)
    wide = _System([tuple(list(range(100)) * 4) for _ in range(100)])
    got = evaluate_formula("AF goal", wide, deadline=_good_deadline())
    assert got["status"] == "unknown" and got["reason"] == "transition limit"


def test_unknown_past_deadline():
    system = _System([(1,), (1,)], goal={1})
    got = evaluate_formula("EF goal", system, deadline=monotonic() - 1)
    assert got["status"] == "unknown" and got["reason"] == "deadline"


def test_unknown_empty_system():
    empty = _System([])
    got = evaluate_formula("EF goal", empty, deadline=_good_deadline())
    assert got["status"] == "unknown" and got["reason"] == "state limit"


def test_invalid_transition_raises():
    bad = _System([(99,), ()])
    with pytest.raises(ValueError, match="outside the state space"):
        evaluate_formula("EF goal", bad, deadline=_good_deadline())


def test_invalid_initial_raises():
    bad = _System([(1,), ()], initial=7)
    with pytest.raises(ValueError, match="must belong to the transition system"):
        evaluate_formula("EF goal", bad, deadline=_good_deadline())


def test_evaluator_is_deterministic():
    system = _System([(0, 1), (1,)], failure={1})
    first = evaluate_formula("AF failure", system, deadline=_good_deadline())
    second = evaluate_formula("AF failure", system, deadline=_good_deadline())
    assert first == second
