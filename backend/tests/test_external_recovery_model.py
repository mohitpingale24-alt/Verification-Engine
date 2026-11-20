import pytest

from backend.validation.external_recovery_model import (
    START,
    VALIDATE,
    WAIT,
    RecoveryScenario,
    build_transition_system,
    generated_scenarios,
)


@pytest.mark.parametrize("case", list(generated_scenarios()), ids=lambda case: case.id)
def test_independent_graph_matches_analytical_outcome(case):
    graph = build_transition_system(case)
    # Explore from the actual start so an unreachable losing node cannot
    # change the outcome of the model checker comparison.
    frontier = [graph.initial]
    reachable = set()
    while frontier:
        current = frontier.pop()
        if current not in reachable:
            reachable.add(current)
            frontier.extend(graph.successors[current])
    terminals = {index for index in reachable if not graph.successors[index]}
    assert terminals
    assert terminals == graph.goal | graph.failure
    assert (terminals <= graph.goal) == case.expected
    assert all(graph.states[index].tick <= case.deadline for index in reachable)


def test_zero_delay_still_requires_a_tick_for_each_control_action():
    case = RecoveryScenario("synchronous", (0, 0), (0, 0), (0, 0), ("COMPLETED",), ("passed",), 2)
    graph = build_transition_system(case)
    assert [(state.action, state.tick) for state in graph.states[1:3]] == [(START, 0), (VALIDATE, 1)]
    assert len(graph.goal) == 1
    goal = graph.states[next(iter(graph.goal))]
    assert goal.tick == 2 and goal.validation == "passed"


def test_invisible_delayed_start_does_not_submit_again():
    case = RecoveryScenario("hidden_start", (0, 2), (0, 0), (0, 0), ("COMPLETED",), ("passed",), 3)
    graph = build_transition_system(case)
    pending, = (state for state in graph.states if state.tick == 1 and state.restore == "NOT_STARTED")
    assert pending.action == WAIT
    assert pending.remaining_actions == 2
    assert sum(state.action == START for state in graph.states) == 1
    assert {graph.states[index].tick for index in graph.goal} == {2, 3}
