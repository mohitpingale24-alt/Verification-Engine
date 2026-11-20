"""Check a finite implementation-to-reference transition mapping, not AWS."""
import argparse
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.app.engine.analysis import Model
from backend.validation.reference import _generated_fixture
from backend.validation.authority_mutations import transitions, configurations


def inputs(config):
    trusted, explicit_deny, blocked, mutate, remove = config
    snapshot, contract, bounds = _generated_fixture()
    parent, recovery = (contract[k] for k in ('compromised_principal_arn', 'recovery_principal_arn'))
    derived = parent + 'Derived'
    key = next(r['id'] for r in snapshot['resources'] if r['type'] == 'kms_key')
    names = {'parent': parent, 'derived': derived, 'recovery': recovery, 'key': key}
    actions = ['sts:AssumeRole'] + (['iam:UpdateAssumeRolePolicy'] if mutate else []) + (['iam:DeleteRolePermissionsBoundary'] if remove else [])
    snapshot['principals'][0]['identity_policies'] = [{'Statement': [{'Effect': 'Allow', 'Action': actions, 'Resource': derived}]}]
    helper = deepcopy(snapshot['principals'][0]); helper['arn'] = derived
    helper['identity_policies'] = [{'Statement': [
        {'Effect': 'Allow', 'Action': 'iam:PutRolePolicy', 'Resource': recovery},
        {'Effect': 'Allow', 'Action': 'kms:DisableKey', 'Resource': key}]}]
    helper['permissions_boundary'] = {'Statement': [{'Effect': 'Allow', 'Action': ['iam:PutRolePolicy'] + ([] if blocked else ['kms:DisableKey']), 'Resource': '*'}]}
    helper['trust_policy'] = {'Statement': [
        {'Effect': effect, 'Action': 'sts:AssumeRole', 'Principal': {'AWS': parent}}
        for effect, present in [('Allow', trusted), ('Deny', explicit_deny)] if present]}
    snapshot['principals'].append(helper)
    return snapshot, contract, bounds, names


def concrete(initial, mask, names):
    return replace(initial, changed_trust=frozenset([names['derived']]) if mask & 1 else frozenset(),
        removed_boundaries=frozenset([names['derived']]) if mask & 2 else frozenset(),
        attacker_roles=frozenset([names['parent']] + ([names['derived']] if mask & 4 else [])),
        denied_roles=frozenset(names[name] for bit, name in [(8, 'recovery'), (16, 'parent'), (32, 'derived')] if mask & bit),
        keys=((names['key'], 'Disabled' if mask & 64 else 'Enabled'),))


def run():
    rows = []
    for index, config in enumerate(configurations()):
        snapshot, contract, bounds, names = inputs(config)
        model = Model(snapshot, contract, bounds)
        states = {concrete(model.initial, mask, names): mask for mask in range(128)}
        reverse = {v: k for k, v in names.items()}
        comparisons = []
        for state, mask in states.items():
            actual = {(reverse.get(step['actor'], step['actor']), step['action'], reverse.get(step['resource_id'], step['resource_id']), states.get(successor, -1)) for step, successor in model.attacks(state)}
            expected = transitions(mask, config)
            comparisons.append({'mask': mask, 'reference': sorted(expected), 'application': sorted(actual),
                                'agreement': expected == actual, 'unresolved': sorted(model.last_attack_unknown)})
        rows.append({'id': index, 'config': config, 'inputs': {'snapshot': snapshot, 'contract': contract, 'bounds': bounds}, 'states': comparisons})
    flat = [state for row in rows for state in row['states']]
    sources = ['backend/validation/authority_mutations.py', 'backend/app/engine/analysis.py', 'backend/app/engine/policy.py', 'scripts/validate_authority_mutations.py']
    return {'scope': 'Exact generated monotone authority-transition fragment; not timed game refinement, arbitrary IAM, or provider correspondence',
            'configurations': len(rows), 'states': len(flat), 'agreements': sum(x['agreement'] for x in flat),
            'unknown_states': sum(bool(x['unresolved']) for x in flat), 'rows': rows,
            'source_sha256': {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in sources}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(); report = run()
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('configurations', 'states', 'agreements', 'unknown_states')}))
    raise SystemExit(report['states'] != report['agreements'] or bool(report['unknown_states']))
