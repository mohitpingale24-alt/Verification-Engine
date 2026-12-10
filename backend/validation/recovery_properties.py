"""Check temporal properties of an explicit, finite recovery transition system."""

from collections import deque
from time import monotonic

MAX_STATES = 4096
MAX_TRANSITIONS = 32768


def _path(parents, state):
    path = [state]
    while parents[state] is not None:
        state = parents[state]
        path.append(state)
    return list(reversed(path))


def check_recovery_properties(transitions, *, deadline):
    """Check EF validated, AF validated, AG not failure, and reachable deadlocks.

    Terminal states stutter for temporal semantics. No fairness assumption
    removes schedules. A finite refusal or infinite non-progress cycle can
    refute eventual validation, even when another path can validate.
    """
    successors = transitions.successors
    size = len(successors)
    if not 0 < size <= MAX_STATES:
        return {"status": "unknown", "reason": "state limit"}
    if sum(map(len, successors)) > MAX_TRANSITIONS:
        return {"status": "unknown", "reason": "transition limit"}
    if not 0 <= transitions.initial < size or any(
        not 0 <= state < size for state in transitions.goal | transitions.failure
    ):
        raise ValueError("Initial and labelled states must belong to the transition system")

    initial = transitions.initial
    parents = {initial: None}
    pending = deque([initial])
    predecessors = {}
    goal = None
    failure = None
    deadlocks = []
    while pending:
        if monotonic() >= deadline:
            return {"status": "unknown", "reason": "deadline"}
        state = pending.popleft()
        adjacent = successors[state]
        if goal is None and state in transitions.goal:
            goal = state
        if failure is None and state in transitions.failure:
            failure = state
        if not adjacent and state not in transitions.goal:
            deadlocks.append(state)
        for successor in sorted(set(adjacent)):
            if not 0 <= successor < size:
                raise ValueError("Transition points outside the state space")
            predecessors.setdefault(successor, []).append(state)
            if successor not in parents:
                pending.append(successor)
                parents[successor] = state

    # Least fixed point: a non-goal state enters only when every successor
    # already forces progress, and an unvalidated dead end never enters.
    winning = transitions.goal & parents.keys()
    remaining = {}
    for state in parents:
        if monotonic() >= deadline:
            return {"status": "unknown", "reason": "deadline"}
        remaining[state] = len(set(successors[state]))
    pending.extend(sorted(winning))
    while pending:
        if monotonic() >= deadline:
            return {"status": "unknown", "reason": "deadline"}
        for state in predecessors.get(pending.popleft(), ()):
            remaining[state] -= 1
            if remaining[state] == 0 and state not in winning:
                winning.add(state)
                pending.append(state)

    counterexample = None
    if initial not in winning:
        state = initial
        prefix = []
        visited = {}
        while state not in visited:
            if monotonic() >= deadline:
                return {"status": "unknown", "reason": "deadline"}
            visited[state] = len(prefix)
            prefix.append(state)
            state = next((candidate for candidate in successors[state] if candidate not in winning), state)
        counterexample = {"states": prefix, "cycle_start": visited[state]}
    return {
        "status": "complete",
        "reachable_states": len(parents),
        "possible_recovery": {"holds": goal is not None, "witness": _path(parents, goal) if goal is not None else None},
        "inevitable_recovery": {"holds": initial in winning, "counterexample": counterexample},
        "avoids_failure": {"holds": failure is None, "counterexample": _path(parents, failure) if failure is not None else None},
        "non_goal_deadlocks": sorted(deadlocks),
    }


def replay_liveness_counterexample(transitions, certificate):
    """Independently verify a lasso that never reaches observed validation."""
    if not isinstance(certificate, dict):
        return False
    path = certificate.get("states")
    if not isinstance(path, list) or not 0 < len(path) <= MAX_STATES:
        return False
    cycle = certificate.get("cycle_start")
    successors = transitions.successors
    if type(cycle) is not int or not 0 <= cycle < len(path) or path[0] != transitions.initial:
        return False
    if any(type(state) is not int or not 0 <= state < len(successors) or state in transitions.goal for state in path):
        return False
    for previous, next_state in zip(path, path[1:]):
        if next_state not in successors[previous]:
            return False
    last = path[-1]
    closing = path[cycle]
    return closing in successors[last] or (not successors[last] and closing == last)


def bounded_failure_check(transitions, *, steps, deadline):
    """Check whether a declared failure is reachable in at most the given steps."""
    import z3

    if type(steps) is not int or not 0 <= steps <= 32:
        raise ValueError("Bound must be between zero and 32 transitions")
    size = len(transitions.successors)
    if not 0 < size <= MAX_STATES:
        return {"status": "unknown", "reason": "state limit"}
    if sum(max(1, len(options)) for options in transitions.successors) > MAX_TRANSITIONS:
        return {"status": "unknown", "reason": "symbolic transition limit"}
    pairs = [(source, target) for source, options in enumerate(transitions.successors)
             for target in (options or (source,))]
    if steps * len(pairs) > 65536:
        return {"status": "unknown", "reason": "symbolic transition limit"}
    if (not 0 <= transitions.initial < size
            or any(not 0 <= state < size for state in transitions.failure)
            or any(not 0 <= target < size for _, target in pairs)):
        raise ValueError("Transition system contains an invalid state identifier")
    solver = z3.Solver()
    visit = [z3.Int(f"recovery_step_{step}") for step in range(steps + 1)]
    solver.add(visit[0] == transitions.initial)
    for previous, successor in zip(visit, visit[1:]):
        if monotonic() >= deadline:
            return {"status": "unknown", "reason": "deadline"}
        solver.add(z3.Or(*(z3.And(previous == a, successor == b) for a, b in pairs)))
    solver.add(z3.Or(*(state == failed for state in visit for failed in sorted(transitions.failure))))
    budget = int((deadline - monotonic()) * 1000)
    if budget < 1:
        return {"status": "unknown", "reason": "deadline"}
    solver.set(timeout=budget)
    verdict = solver.check()
    if verdict == z3.unknown or monotonic() >= deadline:
        return {"status": "unknown", "reason": "solver inconclusive"}
    if verdict == z3.unsat:
        return {"status": "holds_within_bound", "max_steps": steps}
    interpretation = solver.model()
    path = [interpretation.eval(state).as_long() for state in visit]
    first_failure = next(index for index, state in enumerate(path) if state in transitions.failure)
    path = path[:first_failure + 1]
    if not replay_failure(transitions, path):
        return {"status": "unknown", "reason": "counterexample replay failed"}
    return {"status": "counterexample", "max_steps": steps, "states": path}


def replay_failure(transitions, path):
    """Check a finite failure prefix against the supplied transition relation."""
    successors = transitions.successors
    if not isinstance(path, list) or not 0 < len(path) <= MAX_STATES:
        return False
    if any(type(state) is not int or not 0 <= state < len(successors) for state in path):
        return False
    if path[0] != transitions.initial or path[-1] not in transitions.failure:
        return False
    return all(after in successors[before] for before, after in zip(path, path[1:]))
