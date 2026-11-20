"""Independent finite transition model for the matched recovery experiment.

The model starts with a harmless attacker, an enabled key, one eligible backup,
and a responder authorized to restore and validate. The same observer policy
starts one restore, waits for completion, starts validation, and waits for a
pass. Observations are fresh and report completion rather than pending effects.

An adversary commits to an absolute delivery tick when an effect is scheduled.
The observer never sees that tick. The model groups schedules by each new
observation and keeps distinct histories distinct. This avoids deriving any
transition, observation, or action from a CloudSentinel certificate or verifier.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace


RESPONSE_BUDGET = 3
START = "backup:StartRestoreJob"
VALIDATE = "application:Validate"
ENTER = "enter_recovery"
WAIT = "wait"
SUCCESS = "validated_terminal"
_RESTORE_FAILURES = frozenset({"FAILED", "ABORTED"})


@dataclass(frozen=True)
class RecoveryScenario:
    id: str
    start_delay: tuple[int, int]
    completion_delay: tuple[int, int]
    validation_delay: tuple[int, int]
    restore_outcomes: tuple[str, ...]
    validation_outcomes: tuple[str, ...]
    deadline: int

    def __post_init__(self):
        for interval in (self.start_delay, self.completion_delay, self.validation_delay):
            if (type(interval) is not tuple or len(interval) != 2
                    or any(type(tick) is not int for tick in interval)
                    or not 0 <= interval[0] <= interval[1] <= 4):
                raise ValueError("Effect delays require two inclusive integer bounds from zero to four")
        for outcomes, allowed in (
            (self.restore_outcomes, {"COMPLETED", *_RESTORE_FAILURES}),
            (self.validation_outcomes, {"passed", "failed"}),
        ):
            if (type(outcomes) is not tuple or not outcomes
                    or any(type(value) is not str or value not in allowed for value in outcomes)
                    or len(set(outcomes)) != len(outcomes)):
                raise ValueError("Outcome choices must be explicit, supported and unique")
        if type(self.deadline) is not int or not 1 <= self.deadline <= 16:
            raise ValueError("The absolute deadline must be an integer from one to sixteen")

    @property
    def latest_success_tick(self) -> int:
        """Latest visible pass along the all-success schedule, if available."""
        # Even a synchronous completion is first observed after the action
        # consumes a tick. Validation itself also consumes at least a tick.
        return max(1, self.start_delay[1] + self.completion_delay[1]) + max(1, self.validation_delay[1])

    @property
    def expected(self) -> bool:
        """Analytical verdict, independent of graph construction and solver."""
        return (self.restore_outcomes == ("COMPLETED",) and self.validation_outcomes == ("passed",)
                and self.latest_success_tick <= self.deadline)


@dataclass(frozen=True)
class _Delivery:
    kind: str
    tick: int


@dataclass(frozen=True)
class _World:
    restore: str = "NOT_STARTED"
    validation: str = "not_started"
    pending: _Delivery | None = None


@dataclass(frozen=True)
class RecoveryNode:
    phase: str
    tick: int
    remaining_actions: int
    restore: str | None
    validation: str | None
    action: str
    failure_reason: str | None = None


@dataclass(frozen=True)
class TransitionSystem:
    states: tuple[RecoveryNode, ...]
    successors: tuple[tuple[int, ...], ...]
    initial: int
    goal: frozenset[int]
    failure: frozenset[int]


def _deliver(case: RecoveryScenario, world: _World, now: int) -> tuple[_World, ...]:
    pending = world.pending
    if pending is None or pending.tick > now:
        return (world,)
    if pending.kind == "start":
        running = replace(world, restore="RUNNING", pending=None)
        return _schedule(case, running, "complete", pending.tick, case.completion_delay)
    if pending.kind == "complete":
        return tuple(replace(world, restore=outcome, pending=None) for outcome in case.restore_outcomes)
    return tuple(replace(world, validation=outcome, pending=None) for outcome in case.validation_outcomes)


def _schedule(case: RecoveryScenario, world: _World, kind: str, now: int,
              delay: tuple[int, int]) -> tuple[_World, ...]:
    first, last = delay
    return tuple(advanced
                 for tick in range(now + first, now + last + 1)
                 for advanced in _deliver(case, replace(world, pending=_Delivery(kind, tick)), now))


def _observed_node(case: RecoveryScenario, tick: int, actions: int,
                   restore: str, validation: str) -> RecoveryNode:
    failure = None
    if restore in _RESTORE_FAILURES:
        failure = "restore_" + restore.lower()
    elif validation == "failed":
        failure = "validation_failed"
    elif validation == "passed":
        return RecoveryNode("recovery", tick, actions, restore, validation, SUCCESS)
    elif tick >= case.deadline:
        failure = "deadline_without_validated_recovery"
    # The controller remembers that START has been issued even when its
    # effect is still pending and the visible job is NOT_STARTED.
    action = VALIDATE if failure is None and actions == RESPONSE_BUDGET - 1 and restore == "COMPLETED" else WAIT
    return RecoveryNode("recovery", tick, actions, restore, validation, action, failure)


def _advance(case: RecoveryScenario, node: RecoveryNode, belief: frozenset[_World]):
    groups: dict[tuple[str, str], set[_World]] = defaultdict(set)
    for world in belief:
        if node.action == START:
            issued = _schedule(case, world, "start", node.tick, case.start_delay)
        elif node.action == VALIDATE:
            issued = _schedule(case, world, "validate", node.tick, case.validation_delay)
        else:
            issued = (world,)
        for outcome in issued:
            for successor in _deliver(case, outcome, node.tick + 1):
                groups[successor.restore, successor.validation].add(successor)
    actions = node.remaining_actions - int(node.action in {START, VALIDATE})
    for (restore, validation), worlds in sorted(groups.items()):
        yield _observed_node(case, node.tick + 1, actions, restore, validation), frozenset(worlds)


def build_transition_system(case: RecoveryScenario) -> TransitionSystem:
    """Build a finite branching graph from input facts and the fixed controller.

    Each terminal has no successors. Adapters for model checkers that require
    total transition relations can add stuttering self-loops at those nodes.
    """
    initial_belief = frozenset({_World()})
    agenda = [
        (RecoveryNode("containment", 0, RESPONSE_BUDGET, None, None, ENTER), initial_belief),
        (RecoveryNode("recovery", 0, RESPONSE_BUDGET, None, None, START), initial_belief),
    ]
    successors = [(1,)]
    goal, failure = set(), set()
    index = 1
    while index < len(agenda):
        node, belief = agenda[index]
        first_child = len(agenda)
        if node.action == SUCCESS:
            goal.add(index)
        elif node.failure_reason is not None:
            failure.add(index)
        else:
            agenda.extend(_advance(case, node, belief))
        successors.append(tuple(range(first_child, len(agenda))))
        index += 1
    return TransitionSystem(tuple(node for node, _ in agenda), tuple(successors), 0,
                            frozenset(goal), frozenset(failure))


def generated_scenarios():
    """Generate predeclared boundary and adverse-outcome cases."""
    profiles = (
        ("synchronous", (0, 0), (0, 0), (0, 0)),
        ("narrow", (0, 1), (0, 1), (0, 1)),
        ("delayed_start", (1, 3), (0, 2), (1, 2)),
        ("delayed_completion", (0, 0), (1, 4), (0, 1)),
        ("delayed_validation", (0, 1), (0, 1), (2, 4)),
        ("widest", (0, 4), (0, 4), (0, 4)),
    )
    for name, start, complete, validation in profiles:
        baseline = RecoveryScenario(name, start, complete, validation, ("COMPLETED",), ("passed",), 16)
        latest = baseline.latest_success_tick
        for suffix, deadline in (("before", latest - 1), ("at", latest), ("after", latest + 1)):
            yield replace(baseline, id=f"{name}_{suffix}", deadline=deadline)
        for suffix, restores, checks in (
            ("restore_failure", ("COMPLETED", "FAILED"), ("passed",)),
            ("restore_abort", ("COMPLETED", "ABORTED"), ("passed",)),
            ("validation_failure", ("COMPLETED",), ("passed", "failed")),
            ("failure_only", ("FAILED",), ("passed",)),
        ):
            yield replace(baseline, id=f"{name}_{suffix}", deadline=latest + 1,
                          restore_outcomes=restores, validation_outcomes=checks)
