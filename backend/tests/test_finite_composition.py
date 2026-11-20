from scripts.validate_composition import attractor, compare, run


def test_cycles_and_empty_actions_do_not_prove_eventual_recovery():
    assert attractor([[[0]]], {0}, set()) == set()
    assert attractor([[[]]], {0}, set()) == set()


def test_hidden_handoff_requires_all_successors_to_recover():
    case = {'containment': [[]], 'recovery': [[], []], 'safe_c': [0],
            'safe_r': [0, 1], 'terminal': [0], 'handoff': [[0, 1]]}
    assert compare(case) == {'composed': [], 'joint': [], 'agreement': True}


def test_shared_deadline_can_be_encoded_without_reset_at_handoff():
    # Recovery state 0 is the only on-time goal. State 1 represents expired
    # time. A handoff preserving the expired state cannot reach the goal.
    case = {'containment': [[]], 'recovery': [[], []], 'safe_c': [0],
            'safe_r': [0, 1], 'terminal': [0], 'handoff': [[1]]}
    assert compare(case)['joint'] == []
    case['handoff'] = [[0]]
    assert compare(case)['joint'] == [0]  # Counterfactual reset changes verdict.


def test_generated_composition_and_assumption_negative_controls():
    report = run(seed=42, count=100)
    assert report['cases'] == report['agreements'] == 164
    assert report['disagreements'] == 0
    assert all(x['false_win_detected'] for x in report['negative_controls'])
    assert run(seed=42, count=100) == report
