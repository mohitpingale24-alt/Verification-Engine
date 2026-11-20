"""The refinement harness must reject corrupted transition evidence."""
import sys
from scripts import validate_timed_refinement as checker


def fixture():
    return next(c for c in checker.generated_timing_cases() if c['id'] == 'disable-delay-1-2-horizon-3')


def test_complete_delayed_graph_agrees_and_restores_profiler():
    previous = sys.getprofile()
    result = checker.check_case(fixture())
    assert result['agreement'] and result['actions'] > 0 and result['successor_beliefs'] > 0
    assert sys.getprofile() is previous


def test_missing_successors_are_rejected(monkeypatch):
    original = checker.capture
    def corrupt(model):
        kernel = original(model)
        transition = kernel['transition']
        def missing(token, action):
            children, traces, witness, uncertain = transition(token, action)
            return {}, traces, witness, uncertain
        kernel['transition'] = missing
        return kernel
    monkeypatch.setattr(checker, 'capture', corrupt)
    result = checker.check_case(fixture())
    assert not result['agreement']
    assert 'Successor belief mismatch' in result['failures']


def test_invented_losing_branch_is_rejected(monkeypatch):
    original = checker.capture
    def corrupt(model):
        kernel = original(model)
        transition = kernel['transition']
        def false_loss(token, action):
            children, traces, witness, uncertain = transition(token, action)
            return children, traces, {'reason': 'invented'}, uncertain
        kernel['transition'] = false_loss
        return kernel
    monkeypatch.setattr(checker, 'capture', corrupt)
    assert 'Losing or unknown transition mismatch' in checker.check_case(fixture())['failures']


def test_missing_action_is_rejected(monkeypatch):
    original = checker.capture
    def corrupt(model):
        kernel = original(model)
        kernel['candidates'] = lambda belief: ([], False)
        return kernel
    monkeypatch.setattr(checker, 'capture', corrupt)
    assert 'Action set mismatch' in checker.check_case(fixture())['failures']
