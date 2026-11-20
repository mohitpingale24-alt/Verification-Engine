"""Independent finite-game check of the conditional composition lemma.

No production engine imports. This checks the algebraic abstraction, not its
refinement by Python/cloud transitions. Generated games never enter app storage.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import random


def attractor(actions, safe, targets):
    winning = set(targets) & safe
    while True:
        added = {state for state in safe - winning if any(
            successors and set(successors) <= winning for successors in actions[state])}
        if not added:
            return winning
        winning |= added


def queue_winning(actions, safe, targets):
    """Independent reverse-edge worklist solver, not a call to attractor.

    An action becomes a winning witness only after each distinct successor
    has been removed from its outstanding set. Empty actions never qualify.
    Unsafe and unreachable cyclic successors therefore block that action.
    """
    from collections import defaultdict, deque
    outstanding, parents = {}, defaultdict(list)
    for state, choices in enumerate(actions):
        if state not in safe:
            continue
        for choice, successors in enumerate(choices):
            if successors:
                key = (state, choice)
                outstanding[key] = set(successors)
                for child in set(successors):
                    parents[child].append(key)
    wins = set(targets) & set(safe)
    pending = deque(wins)
    while pending:
        child = pending.popleft()
        for key in parents[child]:
            outstanding[key].discard(child)
            state, _ = key
            if not outstanding[key] and state not in wins:
                wins.add(state)
                pending.append(state)
    return wins


def compare(case):
    c, r = case['containment'], case['recovery']
    safe_c, safe_r, terminal = map(set, (case['safe_c'], case['safe_r'], case['terminal']))
    handoff = case['handoff']
    recovery_wins = attractor(r, safe_r, terminal)
    safe_handoff = {i for i, targets in enumerate(handoff) if targets and set(targets) <= recovery_wins}
    composed = attractor(c, safe_c, safe_handoff)
    # Separately materialized product game; handoff is an ordinary defender
    # choice with every hidden successor retained, not a fresh safety oracle.
    n = len(c)
    joint = [[list(a) for a in choices] + [[n + s for s in handoff[i]]] for i, choices in enumerate(c)]
    joint += [[[n + s for s in a] for a in choices] for choices in r]
    joint_wins = queue_winning(joint, safe_c | {n + i for i in safe_r}, {n + i for i in terminal})
    return {'composed': sorted(composed), 'joint': sorted(i for i in joint_wins if i < n),
            'agreement': composed == {i for i in joint_wins if i < n}}


def cases(seed, count):
    # Exhaust all one-world graphs, safety/terminal flags and handoff presence.
    for bits in itertools.product((False, True), repeat=6):
        c, r, sc, sr, terminal, handoff = bits
        yield {'containment': [[[0]] if c else []], 'recovery': [[[0]] if r else []],
               'safe_c': [0] if sc else [], 'safe_r': [0] if sr else [],
               'terminal': [0] if terminal else [], 'handoff': [[0] if handoff else []]}
    rng = random.Random(seed)
    for _ in range(count):
        n = rng.randint(2, 8)
        subset = lambda: [i for i in range(n) if rng.getrandbits(1)]
        graph = lambda: [[subset() for _ in range(rng.randint(0, 3))] for _ in range(n)]
        yield {'containment': graph(), 'recovery': graph(), 'safe_c': subset(),
               'safe_r': subset(), 'terminal': subset(), 'handoff': [subset() for _ in range(n)]}


def run(seed=20261020, count=2000):
    rows = [{'id': i, 'inputs': case, **compare(case)} for i, case in enumerate(cases(seed, count))]
    # Removing universal handoff or destination safety must create a false win.
    negatives = [
        {'containment': [[]], 'recovery': [[], []], 'safe_c': [0], 'safe_r': [0, 1],
         'terminal': [0], 'handoff': [[0, 1]]},
        {'containment': [[]], 'recovery': [[]], 'safe_c': [0], 'safe_r': [],
         'terminal': [0], 'handoff': [[0]]}]
    controls = []
    for name, case in zip(('existential_handoff', 'unchecked_recovery_safety'), negatives):
        sound = compare(case)
        recovery_wins = attractor(case['recovery'], set(case['safe_r']), set(case['terminal']))
        bad_targets = {i for i, target in enumerate(case['handoff']) if
                       (any(s in recovery_wins for s in target) if name == 'existential_handoff' else bool(set(target) & set(case['terminal'])))}
        weakened = attractor(case['containment'], set(case['safe_c']), bad_targets)
        controls.append({'name': name, 'inputs': case, 'sound': sound['joint'],
                         'weakened': sorted(weakened), 'false_win_detected': bool(weakened - set(sound['joint']))})
    return {'schema_version': 1, 'seed': seed, 'random_cases': count, 'exhaustive_one_world_cases': 64,
            'cases': len(rows), 'agreements': sum(x['agreement'] for x in rows),
            'disagreements': sum(not x['agreement'] for x in rows), 'negative_controls': controls,
            'scope': 'Finite explicit perfect-information reachability games; no production refinement or AWS proof',
            'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), 'rows': rows}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seed', type=int, default=20261020)
    parser.add_argument('--random-cases', type=int, default=2000)
    args = parser.parse_args()
    if not 0 <= args.random_cases <= 100000:
        parser.error('random-cases must be between 0 and 100000')
    report = run(args.seed, args.random_cases)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('cases', 'agreements', 'disagreements')}))
    raise SystemExit(bool(report['disagreements']) or not all(x['false_win_detected'] for x in report['negative_controls']))
