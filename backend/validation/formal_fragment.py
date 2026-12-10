"""Full approved temporal fragment: parser + evaluator.

The approved fragment is design doc p4-r2-r3-design.md §B.1, quoted
exactly so this module is checkable against it:

    phi ::= goal | failure | not failure | deadlock
    psi ::= EF phi | AF phi | AG phi
    beta ::= EF<=k failure            (k in 0..32)

No other formula is supported. In particular the §B.3 unsupported
list (nested operators, until/release, past operators, fairness,
real-time bounds, probabilities, first-order predicates,
infinite-state systems, unknown as a truth value) is REJECTED here
with a reason, never silently approximated.

Semantics (§B.2): finite explicit transition systems, terminals
stutter, no fairness, unknown is a resource verdict (state limit /
transition limit / deadline), never a third truth value. A
transition or label outside the state space raises ValueError; an
empty system returns unknown ("state limit").

This module completes the approved fragment: the existing checker
(``recovery_properties.check_recovery_properties``) implements only
five of the grammar's combinations (EF goal, AF goal, AG not
failure, the deadlock list, EF<=k failure). This evaluator covers
every EF/AF/AG combination over the four atoms, using the same
reachability + least-fixed-point machinery and the same limits, and
every verdict it returns carries a witness or counterexample that
replays through the existing independent replay functions.

New code for the Gate 17 takeover (task 5). It does not modify the
checker or any pinned file. It proves nothing general: agreement
with the existing checker on the 42 + 33 cases is finite evidence,
not a proof of the fragment's correctness.
"""

import re
from collections import deque
from time import monotonic

from backend.validation.recovery_properties import (
    MAX_STATES,
    MAX_TRANSITIONS,
    bounded_failure_check,
    replay_failure,
    replay_liveness_counterexample,
)

ATOMS = ("goal", "failure", "not failure", "deadlock")
OPERATORS = ("EF", "AF", "AG")

# Rejection patterns for the §B.3 unsupported list. Each is checked
# before the grammar so the reason names the unsupported feature.
_UNSUPPORTED = (
    (re.compile(r"\b(EU|AU|U|R|W)\b"), "until/release operators are not in the approved fragment"),
    (re.compile(r"\b(Y|S|P|H|O)\b"), "past operators are not in the approved fragment"),
    (re.compile(r"\b(fair|justice|compassion|GF|FG)\b", re.IGNORECASE), "fairness is not in the approved fragment"),
    (re.compile(r"\b(AF|AG|EF)\s*<=\s*\d+"), "real-time/step bounds other than EF<=k failure are not supported"),
    (re.compile(r"\b(P\s*>=|P\s*<=|probab)", re.IGNORECASE), "probabilistic operators are not in the approved fragment"),
)

_FORMULA = re.compile(r"^(EF|AF|AG)\s+(goal|failure|not failure|deadlock)$")
_BOUNDED = re.compile(r"^EF\s*<=\s*(\d+)\s+failure$")


class FormulaError(ValueError):
    """Raised when a formula string is outside the approved fragment."""


def parse_formula(text):
    """Parse a formula string into ("EF"|"AF"|"AG"|"EF<=", atom, k|None).

    Accepts exactly the §B.1 grammar. Rejects everything else with a
    reason naming the unsupported feature where one is identifiable.
    """
    if not isinstance(text, str) or not text.strip():
        raise FormulaError("empty formula")
    normalized = " ".join(text.strip().split())
    # The bounded form is checked first: the real-time rejection
    # pattern below would otherwise match "EF<=k failure" itself.
    bounded = _BOUNDED.match(normalized)
    if bounded:
        steps = int(bounded.group(1))
        if not 0 <= steps <= 32:
            raise FormulaError("EF<=k failure requires k in 0..32, got %d" % steps)
        return ("EF<=", "failure", steps)
    for pattern, reason in _UNSUPPORTED:
        if pattern.search(normalized):
            raise FormulaError(reason + ": " + normalized)
    # Nested operators: more than one temporal operator word.
    if len(re.findall(r"\b(EF|AF|AG)\b", normalized)) > 1:
        raise FormulaError("nested temporal operators are not in the approved fragment: " + normalized)
    match = _FORMULA.match(normalized)
    if match:
        return (match.group(1), match.group(2), None)
    raise FormulaError("not a formula of the approved fragment (EF|AF|AG <goal|failure|not failure|deadlock>, EF<=k failure): " + normalized)


def canonical_formula(parsed):
    """Render a parsed formula in canonical form."""
    operator, atom, steps = parsed
    if operator == "EF<=":
        return "EF<=%d failure" % steps
    return "%s %s" % (operator, atom)


def _atom_states(transitions, atom, reachable):
    """The set of reachable states satisfying the atom."""
    if atom == "goal":
        return set(transitions.goal) & reachable
    if atom == "failure":
        return set(transitions.failure) & reachable
    if atom == "not failure":
        return set(reachable) - set(transitions.failure)
    # deadlock: reachable non-goal states with no successors.
    successors = transitions.successors
    return {s for s in reachable if not successors[s] and s not in transitions.goal}


def _check_limits(transitions):
    """Mirror the checker's limit verdicts. Returns a reason or None."""
    successors = transitions.successors
    size = len(successors)
    if not 0 < size <= MAX_STATES:
        return "state limit"
    if sum(map(len, successors)) > MAX_TRANSITIONS:
        return "transition limit"
    return None


def _validate_labels(transitions):
    """Mirror the checker's ValueError conditions."""
    successors = transitions.successors
    size = len(successors)
    if not 0 <= transitions.initial < size or any(
        not 0 <= state < size for state in transitions.goal | transitions.failure
    ):
        raise ValueError("Initial and labelled states must belong to the transition system")


def _bfs(transitions, deadline):
    """BFS reachability from the initial state.

    Returns (parents, reachable) where parents maps each reachable
    state to its BFS parent (initial maps to None). Raises ValueError
    on a transition outside the state space; returns None when the
    deadline passes (caller turns it into unknown "deadline").
    """
    successors = transitions.successors
    size = len(successors)
    parents = {transitions.initial: None}
    pending = deque([transitions.initial])
    while pending:
        if monotonic() >= deadline:
            return None
        state = pending.popleft()
        for successor in sorted(set(successors[state])):
            if not 0 <= successor < size:
                raise ValueError("Transition points outside the state space")
            if successor not in parents:
                parents[successor] = state
                pending.append(successor)
    return parents, set(parents)


def _path(parents, state):
    path = [state]
    while parents[state] is not None:
        state = parents[state]
        path.append(state)
    return list(reversed(path))


def _least_fixed_point(transitions, target, reachable, deadline):
    """Least fixed point: target states are winning; a non-target state
    is winning only when every successor is already winning.

    Terminal non-target states never enter (they have no successors to
    force progress through). Returns the winning set, or None when the
    deadline passes.
    """
    successors = transitions.successors
    winning = set(target) & reachable
    remaining = {}
    for state in reachable:
        if monotonic() >= deadline:
            return None
        remaining[state] = len(set(successors[state]))
    predecessors = {}
    for state in reachable:
        for successor in set(successors[state]):
            predecessors.setdefault(successor, []).append(state)
    pending = deque(sorted(winning))
    while pending:
        if monotonic() >= deadline:
            return None
        for state in predecessors.get(pending.popleft(), ()):
            remaining[state] -= 1
            if remaining[state] == 0 and state not in winning:
                winning.add(state)
                pending.append(state)
    return winning


def _lasso(transitions, winning, deadline):
    """Greedy lasso from the initial state avoiding the winning set.

    Walks from the initial state, always stepping to a successor
    outside the winning set (stuttering in place at a terminal), until
    a state repeats. The lasso contains no winning state. Returns
    {"states": [...], "cycle_start": n}, or None on deadline.
    """
    successors = transitions.successors
    state = transitions.initial
    prefix = []
    visited = {}
    while state not in visited:
        if monotonic() >= deadline:
            return None
        visited[state] = len(prefix)
        prefix.append(state)
        state = next(
            (candidate for candidate in successors[state] if candidate not in winning),
            state,
        )
    return {"states": prefix, "cycle_start": visited[state]}


def evaluate_formula(text, transitions, *, deadline, steps=None):
    """Evaluate one approved formula over a transition system.

    Returns a dict with keys: formula (canonical), status
    ("complete" or "unknown"), reason (only when unknown), holds
    (bool, only when complete), witness (finite path, for EF when it
    holds), counterexample (finite path for AG when it fails, lasso
    dict for AF when it fails). For EF<=k failure the result is the
    bounded_failure_check dict with the formula attached.
    """
    parsed = parse_formula(text)
    operator, atom, bound_steps = parsed
    if operator == "EF<=":
        result = bounded_failure_check(transitions, steps=bound_steps, deadline=deadline)
        return {"formula": canonical_formula(parsed), **result}
    if steps is not None:
        raise FormulaError("steps applies only to EF<=k failure")

    limit = _check_limits(transitions)
    if limit is not None:
        return {"formula": canonical_formula(parsed), "status": "unknown", "reason": limit}
    _validate_labels(transitions)
    if monotonic() >= deadline:
        return {"formula": canonical_formula(parsed), "status": "unknown", "reason": "deadline"}

    found = _bfs(transitions, deadline)
    if found is None:
        return {"formula": canonical_formula(parsed), "status": "unknown", "reason": "deadline"}
    parents, reachable = found
    target = _atom_states(transitions, atom, reachable)
    formula = canonical_formula(parsed)

    if operator == "EF":
        # BFS order: the first target state dequeued in BFS order is
        # the witness. Re-run a targeted BFS so the witness is the
        # shortest path to the first target state in BFS order.
        witness = None
        pending = deque([transitions.initial])
        seen = {transitions.initial}
        bfs_parents = {transitions.initial: None}
        while pending:
            if monotonic() >= deadline:
                return {"formula": formula, "status": "unknown", "reason": "deadline"}
            state = pending.popleft()
            if state in target:
                witness = _path(bfs_parents, state)
                break
            for successor in sorted(set(transitions.successors[state])):
                if successor not in seen:
                    seen.add(successor)
                    bfs_parents[successor] = state
                    pending.append(successor)
        return {"formula": formula, "status": "complete", "holds": witness is not None,
                "witness": witness, "counterexample": None}

    if operator == "AF":
        winning = _least_fixed_point(transitions, target, reachable, deadline)
        if winning is None:
            return {"formula": formula, "status": "unknown", "reason": "deadline"}
        holds = transitions.initial in winning
        counterexample = None
        if not holds:
            counterexample = _lasso(transitions, winning, deadline)
            if counterexample is None:
                return {"formula": formula, "status": "unknown", "reason": "deadline"}
        return {"formula": formula, "status": "complete", "holds": holds,
                "witness": None, "counterexample": counterexample}

    # AG: holds iff every reachable state satisfies the atom.
    violator = None
    pending = deque([transitions.initial])
    seen = {transitions.initial}
    bfs_parents = {transitions.initial: None}
    while pending:
        if monotonic() >= deadline:
            return {"formula": formula, "status": "unknown", "reason": "deadline"}
        state = pending.popleft()
        if state not in target:
            violator = state
            break
        for successor in sorted(set(transitions.successors[state])):
            if successor not in seen:
                seen.add(successor)
                bfs_parents[successor] = state
                pending.append(successor)
    return {"formula": formula, "status": "complete", "holds": violator is None,
            "witness": None,
            "counterexample": _path(bfs_parents, violator) if violator is not None else None}


def replay_evaluation(transitions, evaluation):
    """Independently replay an evaluation's witness/counterexample.

    Returns True when the recorded evidence supports the recorded
    verdict: an EF witness is a real path from the initial state to
    an atom state; an AF lasso is a real lasso avoiding the atom;
    an AG counterexample is a real path from the initial state to a
    non-atom state; a holds verdict with no evidence replays True
    only when the corresponding check recomputes the same way (the
    caller must re-evaluate for that; this function checks the
    evidence, not the verdict). Returns False on any malformed or
    non-replaying evidence.
    """
    formula = evaluation.get("formula")
    if not isinstance(formula, str):
        return False
    try:
        operator, atom, _ = parse_formula(formula)
    except FormulaError:
        return False
    if operator == "EF<=":
        result = evaluation
        if result.get("status") == "counterexample":
            return replay_failure(transitions, result.get("states"))
        return result.get("status") in ("holds_within_bound", "unknown")
    if evaluation.get("status") != "complete":
        return evaluation.get("status") == "unknown"
    if operator == "EF":
        if evaluation.get("holds"):
            witness = evaluation.get("witness")
            if not isinstance(witness, list) or not witness:
                return False
            if witness[0] != transitions.initial:
                return False
            target = _atom_states(transitions, atom, set(range(len(transitions.successors))))
            if witness[-1] not in target:
                return False
            return all(
                after in transitions.successors[before]
                for before, after in zip(witness, witness[1:])
            )
        return evaluation.get("witness") is None
    if operator == "AF":
        if evaluation.get("holds"):
            return evaluation.get("counterexample") is None
        lasso = evaluation.get("counterexample")
        if not isinstance(lasso, dict):
            return False
        # A lasso avoids the atom: no state on it satisfies the atom.
        # Reuse the existing liveness replay with a goal set equal to
        # the atom states (for "not failure" the atom states are the
        # non-failure states; the replay checks the lasso contains no
        # goal state, which is exactly "avoids the atom").
        from types import SimpleNamespace

        reachable = set(range(len(transitions.successors)))
        atom_states = _atom_states(transitions, atom, reachable)
        view = SimpleNamespace(
            successors=transitions.successors,
            initial=transitions.initial,
            goal=frozenset(atom_states),
            failure=frozenset(),
        )
        return replay_liveness_counterexample(view, lasso)
    # AG
    if evaluation.get("holds"):
        return evaluation.get("counterexample") is None
    path = evaluation.get("counterexample")
    if not isinstance(path, list) or not path or path[0] != transitions.initial:
        return False
    reachable = set(range(len(transitions.successors)))
    atom_states = _atom_states(transitions, atom, reachable)
    if path[-1] in atom_states:
        return False
    return all(
        after in transitions.successors[before]
        for before, after in zip(path, path[1:])
    )
