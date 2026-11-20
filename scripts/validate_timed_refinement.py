"""Check every reachable one-step timed action in a declared finite fragment.

The test-only profile hook captures production closures before search starts;
no engine code or transition is replaced. Losing actions are absorbing: their
safe siblings need not be retained by either implementation.
"""
from __future__ import annotations
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.engine.analysis import Model
from backend.app.engine.timed import synthesize_timed_containment
from backend.validation.timing import _TimingReference, World, Pending, generated_timing_cases
from backend.validation.reporting import source_manifest


def capture(model):
    captured = {}
    class Captured(Exception):
        pass
    def hook(frame, event, arg):
        if event == 'call' and frame.f_code.co_name == 'solve' and frame.f_back and frame.f_back.f_code is synthesize_timed_containment.__code__:
            captured.update(frame.f_back.f_locals)
            raise Captured
    previous = sys.getprofile()
    try:
        sys.setprofile(hook)
        synthesize_timed_containment(model)
    except Captured:
        pass
    finally:
        sys.setprofile(previous)
    if not captured:
        raise ValueError('Production timed kernel was not reached')
    return captured


def abstract(token, reference):
    elapsed, responses, belief, _ = token
    p = reference.physical
    def physical(state):
        return (('Enabled', 'Disabled', 'PendingDeletion', 'Deleted').index(state.key(p.key)),
                int(p.backup in state.deleted), int(p.lock_mode == "none" or p.vault in state.unlocked),
                sum(1 << i for i, role in enumerate(p.roles) if role in state.denied_roles))
    worlds = []
    for world in belief:
        pending = tuple(sorted((Pending(x.operation, x.resource, elapsed - x.issued_at,
                              x.earliest - x.issued_at, x.latest - x.issued_at,
                              ('Enabled', 'Disabled', 'PendingDeletion', 'Deleted').index(x.expected) if x.expected else -1)
                              for x in world.pending), key=lambda x: (x.target, x.operation)))
        history = tuple((elapsed - len(world.history) + 1 + i, physical(s)) for i, s in enumerate(world.history))
        worlds.append(World(physical(world.state), world.attacks_remaining, responses, pending, history))
    return elapsed, frozenset(worlds)


def check_case(case):
    inputs = {key: case[key] for key in ('snapshot', 'contract', 'bounds')}
    reference = _TimingReference(**inputs)
    model = Model(**inputs)
    kernel = capture(model)
    root = kernel['root']
    assert abstract(root, reference) == reference.root, 'Initial state mismatch'
    queue, seen = deque([root]), {root}
    edges = losing = children_count = 0
    failures = []
    while queue:
        token = queue.popleft()
        elapsed, belief = abstract(token, reference)
        safe = all(reference.recoverable(w.physical) for w in belief)
        actual_safe = all(kernel['guard'](w.state) == 'winning' for w in token[2])
        if safe != actual_safe:
            failures.append('Recovery predicate mismatch')
        terminal = reference.terminal(belief)
        actual_terminal = all(not w.pending and (w.state.attacker_roles <= w.state.denied_roles or not model.attacks(w.state)) for w in token[2])
        if terminal != actual_terminal:
            failures.append('Terminal predicate mismatch')
        if not safe or terminal or elapsed >= reference.horizon:
            continue
        available, unknown = kernel['candidates'](token[2]) if token[1] else ([], False)
        actions = {(a['action'], a['resource_id']): a for a in available}
        actions[None] = None
        if unknown or set(actions) != set(reference.actions(belief)):
            failures.append('Action set mismatch')
        for label, action in actions.items():
            edges += 1
            expected_loss, expected_children = reference.successors(elapsed, belief, label)
            children, _, witness, uncertain = kernel['transition'](token, action)
            if uncertain or bool(witness) != expected_loss:
                failures.append('Losing or unknown transition mismatch')
            if expected_loss:
                losing += 1
                continue
            actual_children = frozenset(abstract(c, reference) for c in children.values())
            children_count += len(actual_children)
            if actual_children != expected_children:
                failures.append('Successor belief mismatch')
            for child in children.values():
                if child not in seen:
                    seen.add(child)
                    queue.append(child)
    return {'id': case['id'], 'states': len(seen), 'actions': edges, 'losing_actions': losing,
            'successor_beliefs': children_count, 'agreement': not failures, 'failures': sorted(set(failures)),
            'input_sha256': hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()}


def run():
    paths = ['scripts/validate_timed_refinement.py', 'backend/validation/timing.py', 'backend/validation/reference.py']
    before = source_manifest(paths)
    rows, exclusions = [], []
    for case in generated_timing_cases():
        # Refusal cases deliberately violate the complete closed-fragment assumptions.
        if case['hand_checked_model_status'] == 'unknown':
            exclusions.append({'id': case['id'], 'reason': 'Explicit unknown/refusal case; covered by verdict validator'})
            continue
        rows.append(check_case(case))
    return {'scope': 'Reachable generated single-key timed fragment, absorbing loss quotient; not a general proof or AWS correspondence',
            'cases': len(rows), 'states': sum(r['states'] for r in rows), 'actions': sum(r['actions'] for r in rows),
            'agreements': sum(r['agreement'] for r in rows), 'rows': rows, 'exclusions': exclusions,
            'sources': before, 'sources_unchanged': before == source_manifest(paths)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = run()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('cases', 'states', 'actions', 'agreements', 'sources_unchanged')}))
    raise SystemExit(report['cases'] != report['agreements'] or not report['sources_unchanged'])
