"""Independent finite delay/observation obligations; no DB or cloud access."""
import ast
from copy import deepcopy
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.timing import (generated_timing_cases, timing_reference_analyze,
                                       _TimingReference, World, Pending)


CASES = list(generated_timing_cases())


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_timed_engine_matches_independent_oracle_and_hand_checked_obligation(case):
    before = deepcopy(case)
    expected = timing_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert expected["model_status"] == case["hand_checked_model_status"], (case["id"], expected)
    actual = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])
    timed = actual["strategy"]["timed_model"]
    assert timed["model_status"] == expected["model_status"], (case["id"], expected, timed)
    assert actual["summary"]["live_cloud_verified"] is False
    assert actual["strategy"]["actual_aws_mode_b_verified"] is False
    assert timed["actual_aws_mode_b_verified"] is False
    assert timed["recovery_strategy_verified"] is False
    assert timed["overall_restore_deadline_verified"] is False
    assert case == before


def test_reference_does_not_import_application_solver():
    for name in ("timing", "reference"):
        source = Path(__file__).parents[1] / "validation" / f"{name}.py"
        tree = ast.parse(source.read_text())
        imports = [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        imports.extend(alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names)
        assert not any("app.engine" in name or "containment" in name for name in imports)


def test_reference_covers_delay_reversal_and_expected_unknown_results():
    labels = {case["hand_checked_model_status"] for case in CASES}
    assert labels == {"winning_within_model", "no_winning_strategy", "unknown"}
    assert len({case["family"] for case in CASES}) >= 8
    zero = next(case for case in CASES if case["id"] == "delete-delay-0-0-horizon-1")
    delayed = next(case for case in CASES if case["id"] == "delete-delay-0-1-horizon-1")
    assert timing_reference_analyze(zero["snapshot"], zero["contract"], zero["bounds"])["model_status"] == "winning_within_model"
    assert timing_reference_analyze(delayed["snapshot"], delayed["contract"], delayed["bounds"])["model_status"] == "no_winning_strategy"


def test_pending_completion_and_attack_budget_are_hidden_even_with_full_physical_observation():
    case = next(case for case in CASES if case["id"] == "disable-delay-1-2-horizon-3")
    model = _TimingReference(case["snapshot"], case["contract"], case["bounds"])
    physical = (1, *model.initial.physical[1:])
    history = ((0, physical),)
    one = World(physical, 1, 7, (), history)
    accepted = Pending("kms:EnableKey", model.physical.key, 0, 2, 3, expected_key=1)
    two = World(physical, 2, 6, (accepted,), history)
    lost, children = model.successors(0, frozenset({one, two}), None)
    assert lost is False
    assert len(children) == 1 and len(next(iter(children))[1]) == 2
    # Full physical projection does not reveal accepted request metadata or
    # the attack/response budgets; these worlds must share an observation.
    for _, worlds in children:
        assert len({model.projection(world.physical) for world in worlds}) == 1


def test_partial_observation_requires_one_common_authorized_operation():
    case = next(case for case in CASES if case["id"] == "disable-lag-1-fields-attacker-only")
    model = _TimingReference(case["snapshot"], case["contract"], case["bounds"])
    enabled = model.initial
    disabled = World((1, *enabled.physical[1:]), enabled.attacks_left - 1,
                     enabled.responses_left, (), enabled.history)
    actions = model.actions(frozenset({enabled, disabled}))
    assert ("iam:PutRolePolicy", model.physical.roles[0]) in actions
    assert ("kms:EnableKey", model.physical.key) not in actions


@pytest.mark.parametrize("mutation", [
    lambda s, c, b: b.pop("containment_timing"),
    lambda s, c, b: b["containment_timing"].update(initial_attacker_role_arns=[]),
    lambda s, c, b: b["containment_timing"].update(assumptions_reference=""),
    lambda s, c, b: b["containment_timing"].update(observation_fields=["pending"]),
    lambda s, c, b: b["containment_timing"]["operation_delays"]["iam:PutRolePolicy"].update(min_ticks=3, max_ticks=1),
    lambda s, c, b: s["resources"][1]["properties"].update(state="Disabled"),
    lambda s, c, b: s["principals"][0]["identity_policies"][0]["Statement"].append({"Effect": "Allow", "Action": "kms:ScheduleKeyDeletion", "Resource": s["resources"][1]["id"]}),
])
def test_reference_refuses_outside_closed_timing_fragment(mutation):
    case = deepcopy(CASES[0])
    mutation(case["snapshot"], case["contract"], case["bounds"])
    result = timing_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["model_status"] == "unknown" and result["complete"] is False
    assert result["reason"]
