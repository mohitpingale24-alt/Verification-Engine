import os
import sys
from time import monotonic
from types import SimpleNamespace

# The checker modules live in this directory; put it on the path so the
# top-level `recovery_properties` import resolves when the file is
# collected from the checkout root (the repo pytest config only covers
# backend/tests). The path is derived from this file, never a VM-only
# directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.validation.external_recovery_model import build_transition_system, generated_scenarios
from recovery_properties import check_recovery_properties, replay_liveness_counterexample


def test_fixed_point_distinguishes_possible_from_inevitable_recovery():
    model = SimpleNamespace(initial=0, successors=((1, 2), (), (2, 3), ()),
                            goal=frozenset({1}), failure=frozenset({3}))
    verdict = check_recovery_properties(model, deadline=monotonic() + 1)
    assert verdict["possible_recovery"] == {"holds": True, "witness": [0, 1]}
    assert verdict["inevitable_recovery"]["holds"] is False
    trace = verdict["inevitable_recovery"]["counterexample"]
    assert replay_liveness_counterexample(model, trace)
    assert not replay_liveness_counterexample(model, None)
    assert not replay_liveness_counterexample(model, {"states": [0]})
    assert not replay_liveness_counterexample(model, {"states": [0, 1], "cycle_start": 1})
    assert verdict["avoids_failure"] == {"holds": False, "counterexample": [0, 2, 3]}
    assert verdict["non_goal_deadlocks"] == [3]
    assert check_recovery_properties(model, deadline=monotonic() - 1)["status"] == "unknown"


def test_generated_recovery_models_agree_with_independent_analytical_verdict():
    cases = list(generated_scenarios())
    assert cases
    for scenario in cases:
        model = build_transition_system(scenario)
        result = check_recovery_properties(model, deadline=monotonic() + 1)
        assert result["status"] == "complete", scenario.id
        assert result["inevitable_recovery"]["holds"] == scenario.expected, scenario.id
        counterexample = result["inevitable_recovery"]["counterexample"]
        if counterexample is not None:
            assert replay_liveness_counterexample(model, counterexample), scenario.id


def test_symbolic_bounded_safety_agrees_with_explicit_state_prefix():
    from recovery_properties import bounded_failure_check, replay_failure

    transitions = SimpleNamespace(initial=0, successors=((1,), (2,), ()),
                                  goal=frozenset(), failure=frozenset({2}))
    assert bounded_failure_check(transitions, steps=1, deadline=monotonic() + 1) == {
        "status": "holds_within_bound", "max_steps": 1,
    }
    result = bounded_failure_check(transitions, steps=2, deadline=monotonic() + 1)
    assert result == {"status": "counterexample", "max_steps": 2, "states": [0, 1, 2]}
    assert replay_failure(transitions, result["states"])
    assert not replay_failure(transitions, [0, 2])
    assert bounded_failure_check(transitions, steps=2, deadline=monotonic() - 1)["status"] == "unknown"
