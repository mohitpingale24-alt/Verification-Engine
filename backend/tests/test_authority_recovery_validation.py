"""Generated validation stays outside the normal inventory/application DB."""
import ast
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

import pytest

from backend.app.engine import analyze_inventory
from backend.validation.authority_recovery import (_AuthorityReference, AuthorityFrame,
    generated_authority_recovery_cases, authority_recovery_reference_analyze, DENY)

CASES = list(generated_authority_recovery_cases())


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_authority_reference_matches_retained_hand_obligation(case):
    original = deepcopy(case)
    result = authority_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is True and result["complete"] is True, (case["id"], result)
    assert result["model_status"] == case["hand_checked_model_status"], (case["id"], result)
    assert result["phase_entries_preserve_tick_budget_belief_observation"] is True
    assert case == original


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_application_matches_independent_acquired_session_reference(case):
    original = deepcopy(case)
    result = authority_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    timed = analyze_inventory(case["snapshot"], case["contract"], case["bounds"])["strategy"]["timed_model"]
    assert timed["model_status"] == result["model_status"], (case["id"], result, timed)
    for field in ("model_recovery_strategy_verified", "model_overall_restore_deadline_verified"):
        assert timed[field] is result[field]
    for field in ("actual_aws_mode_b_verified", "recovery_strategy_verified", "overall_restore_deadline_verified"):
        assert timed[field] is False
    assert case == original


def named(identity):
    return deepcopy(next(c for c in CASES if c["id"] == identity))


def test_effective_source_role_denial_never_erases_an_already_acquired_session():
    case = named("held-derived-depth2-deny1")
    model = _AuthorityReference(case["snapshot"], case["contract"], case["bounds"])
    world = next(iter(model.root[3]))
    bad, children = model.transition(model.root, (1, DENY, 0))
    assert bad is False
    assert children
    for token in children:
        for successor in token[3]:
            assert successor.frame.held == world.frame.held == 9
            assert successor.frame.denied & 1
            assert not successor.frame.denied & 8
            assert model.allowed(successor.frame, 3, "kms:DisableKey", model.keys[0])
            assert not model.durable_containment(successor.frame)


def test_denials_gate_authority_without_deleting_numeric_held_mask():
    case = named("held-derived-depth0-deny1")
    model = _AuthorityReference(case["snapshot"], case["contract"], case["bounds"])
    frame = next(iter(model.root[3])).frame
    assert isinstance(frame, AuthorityFrame)
    assert model.durable_containment(frame) is False
    both_denied = replace(frame, denied=frame.held)
    assert both_denied.held == frame.held
    assert model.durable_containment(both_denied) is True
    assert model.projection(frame, ("attacker_roles",)) == model.projection(both_denied, ("attacker_roles",))


def test_target_role_identity_denial_does_not_rewrite_its_trust():
    case = named("acquire-deny00-visible1-derived-deny1")
    model = _AuthorityReference(case["snapshot"], case["contract"], case["bounds"])
    frame = replace(next(iter(model.root[3])).frame, denied=8)
    assert model.attacker_can_assume(frame, 0, 3) is True
    acquired = [f for f in model.attack_states(frame) if f.held == 9]
    assert acquired
    assert all(not model.allowed(f, 3, "kms:DisableKey", model.keys[0]) for f in acquired)


def test_hidden_acquisition_creates_one_common_belief_not_an_omniscient_choice():
    case = named("acquire-deny01-visible0-derived-deny1")
    model = _AuthorityReference(case["snapshot"], case["contract"], case["bounds"])
    assert model.solve() == "winning_within_model"
    hidden = [token for token in model.graph if len({w.frame.held for w in token[3]}) > 1]
    assert hidden
    assert any((1, DENY, 3) in model.actions(0, token[3]) for token in hidden)
    assert all(before[:2] == after[:2] and before[3:] == after[3:] for before, after in model.phase_entries)


@pytest.mark.parametrize("mutate", [
    lambda s, c, b: s["principals"][3]["trust_policy"]["Statement"][0].update(Principal={"AWS": "*"}),
    lambda s, c, b: s["principals"][3]["trust_policy"]["Statement"][0].update(Condition={"StringEquals": {"x": "y"}}),
    lambda s, c, b: s["principals"][3]["trust_policy"]["Statement"][0].update(Action="sts:*"),
    lambda s, c, b: s["principals"][3].update(permissions_boundary={"Statement": []}),
    lambda s, c, b: s["principals"][3]["coverage"].update(trust_complete=False),
    lambda s, c, b: s["principals"][3]["identity_policies"][0].update(Statement=[{"Effect": "Allow", "Action": "iam:UpdateAssumeRolePolicy", "Resource": "*"}]),
    lambda s, c, b: s["principals"][3]["identity_policies"][0].update(Statement=[{"Effect": "Allow", "Action": "kms:*", "Resource": "*"}]),
    lambda s, c, b: s["principals"][3].update(session_policies=[{"Statement": []}]),
    lambda s, c, b: s["principals"][3].update(request_context={"aws:PrincipalTag/x": "y"}),
    lambda s, c, b: s["principals"][3]["coverage"].update(scp="unknown"),
    lambda s, c, b: s["resources"][1]["properties"].update(multi_region=True),
    lambda s, c, b: b["containment_timing"].update(initial_attacker_role_arns=["arn:aws:iam::123456789012:role/Uncollected"]),
])
def test_original_unsupported_auxiliary_facts_are_refused_before_projection(mutate):
    case = named("held-derived-depth0-deny1")
    mutate(case["snapshot"], case["contract"], case["bounds"]); original = deepcopy(case)
    result = authority_recovery_reference_analyze(case["snapshot"], case["contract"], case["bounds"])
    assert result["supported"] is False and result["complete"] is False and result["model_status"] == "unknown"
    assert result["reason"] and case == original


def test_extension_and_transitive_references_import_no_production_helpers():
    root = Path(__file__).resolve().parents[2]
    allowed = {"__future__", "collections", "copy", "dataclasses", "datetime", "fnmatch", "itertools", "math", "time", "reference", "joint_recovery"}
    for filename in ("authority_recovery.py", "joint_recovery.py", "reference.py"):
        tree = ast.parse((root / "backend/validation" / filename).read_text())
        imports = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        imports += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        assert set(imports) <= allowed
        assert not any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"__import__", "eval", "exec"} for n in ast.walk(tree))


def test_matrix_has_explicit_hand_reasons_and_positive_negative_unknown_labels():
    assert len(CASES) >= 80
    assert len({c["family"] for c in CASES}) >= 8
    assert {c["hand_checked_model_status"] for c in CASES} == {"winning_within_model", "no_winning_strategy", "unknown"}
    assert all(c["hand_checked_reason"] and c["input_kind"] == "generated_model_test" for c in CASES)
