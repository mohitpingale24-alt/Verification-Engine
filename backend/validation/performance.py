"""Offline conservation checks for engine performance changes.

Generated AWS-shaped inputs are test facts, never application or cloud data.
The preserved engine is a regression baseline rather than an independent
provider-semantics oracle. No AWS SDK or application database is accessed.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import importlib.util
import itertools
import hashlib
import inspect
import json
from pathlib import Path
import sys
from contextlib import contextmanager
from tempfile import TemporaryDirectory
from uuid import uuid4
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[2]

from scripts.benchmark_engine import make_fixture


def load_engine(name, directory):
    spec = importlib.util.spec_from_file_location(name, Path(directory) / '__init__.py',
                                                submodule_search_locations=[str(directory)])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module, sys.modules[name + '.analysis']


def source_manifest(directory):
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(Path(directory).glob('*.py'))}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


ENGINE_FILES = {'__init__.py', 'analysis.py', 'containment.py', 'hardening.py',
                'inventory.py', 'policy.py'}


@contextmanager
def baseline_directory(path):
    """Read a verified engine directory or a flat, bounded baseline archive."""
    path = Path(path)
    if path.is_dir():
        directory = path
        archive_hash = None
        manager = None
    else:
        if not path.is_file():
            raise ValueError('Baseline engine directory or archive does not exist')
        archive_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        manager = TemporaryDirectory(prefix='csx-engine-comparison-')
        directory = Path(manager.name)
        try:
            with ZipFile(path) as archive:
                names = archive.namelist()
                if len(names) != len(set(names)) or set(names) != ENGINE_FILES | {'manifest.json'}:
                    raise ValueError('Baseline archive must contain exactly six engine files and manifest.json')
                if sum(info.file_size for info in archive.infolist()) > 5_000_000:
                    raise ValueError('Baseline archive exceeds the validation size limit')
                for name in names:
                    (directory / name).write_bytes(archive.read(name))
        except BadZipFile as error:
            manager.cleanup()
            raise ValueError('Baseline archive is not a valid zip file') from error
        except Exception:
            manager.cleanup()
            raise
    try:
        manifest_path = directory / 'manifest.json'
        if not manifest_path.is_file():
            raise ValueError('Baseline source manifest is required')
        saved = json.loads(manifest_path.read_text())
        observed = source_manifest(directory)
        if set(observed) != ENGINE_FILES or saved.get('files') != observed:
            raise ValueError('Baseline files do not match the saved source manifest')
        yield directory, {'files_sha256': observed, 'manifest': saved,
                          'archive_sha256': archive_hash}
    finally:
        if manager is not None:
            manager.cleanup()


def fixture(size=2, account_id="123456789012", region="us-east-1"):
    case = {'id': 'semantics-review', 'family': 'recovery_candidates', 'size': size}
    snapshot, contract = make_fixture(case, account_id, region)
    # An independently declared recovery role can assume a narrowly scoped
    # key-repair role. Both search orders must retain this alternative.
    recovery = contract['recovery_principal_arn']
    from scripts.benchmark_engine import principal, policy
    role = f'arn:aws:iam::{account_id}:role/ReviewKeyRepair'
    repair = principal(role, account_id, ['kms:EnableKey', 'kms:CancelKeyDeletion'])
    repair['trust_policy'] = {'Statement': [{'Effect': 'Allow', 'Action': 'sts:AssumeRole',
                                           'Principal': {'AWS': recovery}}]}
    snapshot['principals'].append(repair)
    snapshot['principals'][1]['identity_policies'].append(policy('sts:AssumeRole', role))
    return snapshot, contract


def generated_performance_cases(account_id="123456789012", region="us-east-1"):
    for depth in [3, 4, 5, 6, 8]:
        for key_states in itertools.product(['Enabled', 'Disabled', 'PendingDeletion'], repeat=2):
            snapshot, contract = fixture(account_id=account_id, region=region)
            keys = [r for r in snapshot['resources'] if r['type'] == 'kms_key']
            for key, state in zip(keys, key_states):
                key['properties']['state'] = state
            yield f'key-combinations-d{depth}-' + '-'.join(key_states), snapshot, contract, depth, {}
    for family in ['shared-key', 'global-required-keys', 'one-stale', 'one-unknown-age',
                   'one-missing', 'one-destination-unknown', 'one-encryption-unknown',
                   'one-unknown-key', 'one-rto-unknown', 'rto-exceeds', 'rto-repair',
                   'role-unknown-coverage', 'repair-via-assumed-role', 'actor-context']:
        snapshot, contract = fixture(account_id=account_id, region=region)
        backups = [r for r in snapshot['resources'] if r['type'] == 'recovery_point']
        keys = [r for r in snapshot['resources'] if r['type'] == 'kms_key']
        if family == 'shared-key':
            snapshot['relationships'] = [
                {**r, 'target': keys[0]['id']} if r['kind'] == 'encrypted_by' else r
                for r in snapshot['relationships']]
            keys[0]['properties']['state'] = 'PendingDeletion'
        elif family == 'global-required-keys':
            contract['required_key_ids'] = [k['id'] for k in keys]
            keys[0]['properties']['state'] = 'Disabled'
            keys[1]['properties']['state'] = 'PendingDeletion'
        elif family == 'one-stale':
            backups[0]['properties']['created_at'] = '2026-10-10T00:00:00Z'
        elif family == 'one-unknown-age':
            backups[0]['properties'].pop('created_at')
        elif family == 'one-missing':
            snapshot['resources'].remove(backups[0])
        elif family == 'one-destination-unknown':
            contract['destination'].pop('network_available')
        elif family == 'one-encryption-unknown':
            backups[0]['properties']['encryption_association_complete'] = False
        elif family == 'one-unknown-key':
            keys[0]['properties']['state'] = 'Unknown'
            keys[1]['properties']['state'] = 'Disabled'
        elif family == 'one-rto-unknown':
            contract['rto_minutes'] = 30
        elif family in {'rto-exceeds', 'rto-repair'}:
            contract['rto_minutes'] = 21
            contract['validation'].update(evidence_status='measured',
                                          measured_restore_minutes=22 if family == 'rto-exceeds' else 20,
                                          artifact_reference='review-local-not-real-restore',
                                          repair_step_minutes={'kms:EnableKey': 2,
                                                               'kms:CancelKeyDeletion': 2,
                                                               'sts:AssumeRole': 1})
            keys[0]['properties']['state'] = 'PendingDeletion'
            keys[1]['properties']['state'] = 'Disabled'
        elif family == 'role-unknown-coverage':
            snapshot['principals'][1]['coverage']['scp'] = 'unknown'
            keys[0]['properties']['state'] = 'Disabled'
        elif family == 'repair-via-assumed-role':
            snapshot['principals'][1]['identity_policies'][0]['Statement'][0]['Action'] = [
                'backup:StartRestoreJob', 'iam:PassRole', 'iam:PutRolePolicy']
            keys[0]['properties']['state'] = 'Disabled'
            keys[1]['properties']['state'] = 'PendingDeletion'
        elif family == 'actor-context':
            from scripts.benchmark_engine import policy
            snapshot['principals'][1]['request_context'] = {'review:context': 'expected'}
            snapshot['principals'][1]['identity_policies'] = [policy(
                ['backup:StartRestoreJob', 'iam:PassRole', 'kms:EnableKey',
                 'kms:CancelKeyDeletion', 'iam:PutRolePolicy', 'sts:AssumeRole'],
                Condition={'StringEquals': {'review:context': 'expected'}})]
            keys[0]['properties']['state'] = 'Disabled'
        yield family, snapshot, contract, 8, {}
    snapshot, contract = fixture(account_id=account_id, region=region)
    all_roles = [p['arn'] for p in snapshot['principals']]
    for kind in ['denied_roles', 'removed_boundaries', 'changed_trust']:
        for role in all_roles:
            yield f'{kind}-{role}', deepcopy(snapshot), deepcopy(contract), 8, {kind: frozenset({role})}
    for key in [r['id'] for r in snapshot['resources'] if r['type'] == 'kms_key']:
        yield 'denied_keys-' + key, deepcopy(snapshot), deepcopy(contract), 8, {'denied_keys': frozenset({key})}
    for deleted in contract['backup_ids']:
        yield 'deleted-' + deleted, deepcopy(snapshot), deepcopy(contract), 8, {'deleted': frozenset({deleted})}
    yield 'all-deleted', deepcopy(snapshot), deepcopy(contract), 8, {'deleted': frozenset(contract['backup_ids'])}


def _changes(changes):
    return {key: sorted(value) if isinstance(value, (set, frozenset)) else value
            for key, value in changes.items()}


def _decision(decision):
    return {'value': decision.value, 'reasons': list(decision.reasons)}


def _counts(model):
    return {'total_states': model.visited, 'recovery_queries': model.recovery_queries}


def _analysis_semantics(result):
    # Timing and work counters can change when execution becomes faster.
    # Every semantic plan, witness, policy node/edge, reason and scope remains.
    strategy = {key: value for key, value in result['strategy'].items()
                if key not in {'duration_seconds', 'evaluated_game_states',
                               'evaluated_defender_actions', 'evaluated_attacker_branches'}}
    return {'status': result['status'], 'recovery_plans': result['recovery_plans'],
            'attack_sequences': result['attack_sequences'], 'strategy': strategy,
            'bounds': result['bounds'],
            'evidence': {key: value for key, value in result['evidence'].items()
                         if key != 'engine_version'},
            'findings': result['findings'],
            'summary': {key: value for key, value in result['summary'].items()
                        if key not in {'duration_seconds', 'attack_states'}},
            'authorization_coverage': [entry for entry in result['coverage']
                                       if entry['component'] == 'authorization and recovery evidence']}


def _analysis_counts(result):
    exploration = next(entry['details'] for entry in result['coverage']
                       if entry['component'] == 'bounded exploration')
    return {**exploration,
            'containment_game_states': result['strategy']['evaluated_game_states'],
            'containment_defender_actions': result['strategy']['evaluated_defender_actions'],
            'containment_attacker_branches': result['strategy']['evaluated_attacker_branches']}


def compare_engines(baseline, current_directory=None, *, account_id='123456789012',
                    region='us-east-1', timeout_seconds=30, max_states=200000):
    """Run paired exact-output checks, including full atomic game policies.

    This deliberately requires a saved source manifest. A report with limits
    reached in an ordinary comparison case is incomplete, even when both
    engines return the same unknown result. Limit guards have separate scope.
    """
    current_directory = Path(current_directory or ROOT / 'backend/app/engine')
    current_before = source_manifest(current_directory)
    if set(current_before) != ENGINE_FILES:
        raise ValueError('Current engine directory must contain the six expected engine files')
    generated = list(generated_performance_cases(account_id, region))
    with baseline_directory(baseline) as (preserved, baseline_source):
        suffix = uuid4().hex
        old_api, old = load_engine('csx_baseline_' + suffix, preserved)
        new_api, new = load_engine('csx_current_' + suffix, current_directory)
        base_bounds = {'attack_depth': 1, 'recovery_depth': 8, 'max_states': max_states,
                       'timeout_seconds': timeout_seconds}
        details = []
        capability_details = []
        permission_details = []
        analysis_details = []
        limits = []
        failures = []
        for name, snapshot, contract, depth, changes in generated:
            original = deepcopy((snapshot, contract))
            bounds = {**base_bounds, 'recovery_depth': depth}
            old_model = old.Model(snapshot, contract, bounds)
            new_model = new.Model(snapshot, contract, bounds)
            old_state = replace(old_model.initial, **changes)
            new_state = replace(new_model.initial, **changes)
            try:
                before = old_model.plan_recovery(old_state)
                after = new_model.plan_recovery(new_state)
            except (old.LimitReached, new.LimitReached) as error:
                failures.append({'case': name, 'kind': 'comparison_limit', 'reason': str(error)})
                details.append({'case': name, 'complete': False, 'matched': False})
                continue
            unmutated = (snapshot, contract) == original
            matched = before == after and unmutated
            details.append({'case': name, 'complete': True, 'matched': matched, 'bounds': bounds,
                            'snapshot_sha256': digest(snapshot), 'contract_sha256': digest(contract),
                            'state_changes': _changes(changes), 'input_not_mutated': unmutated,
                            'baseline': {'status': before[0], 'plans': before[1],
                                         'work': _counts(old_model)},
                            'current': {'status': after[0], 'plans': after[1],
                                        'work': _counts(new_model)}})
            if not matched:
                failures.append({'case': name, 'kind': 'recovery_plan_mismatch'})
            if 'complete' in inspect.signature(new.Model.plan_recovery).parameters:
                capability_model = new.Model(snapshot, contract, bounds)
                capability_state = replace(capability_model.initial, **changes)
                try:
                    capability = capability_model.plan_recovery(capability_state, complete=False)
                    capability_work = _counts(capability_model)
                    exported_after_capability = capability_model.plan_recovery(capability_state)
                except new.LimitReached as error:
                    failures.append({'case': name, 'kind': 'capability_comparison_limit', 'reason': str(error)})
                    capability_details.append({'case': name, 'complete': False, 'matched': False})
                    continue
                witness_complete = (capability[0] != 'holds' or
                                    any(plan['feasible'] is True for plan in capability[1]))
                evidence_matches = all(plan in before[1] for plan in capability[1])
                unknown_failure_complete = capability[0] == 'holds' or capability[1] == before[1]
                cache_isolation = exported_after_capability == before
                capability_matched = (capability[0] == before[0] and witness_complete and evidence_matches
                                      and unknown_failure_complete and cache_isolation
                                      and (snapshot, contract) == original)
                capability_details.append({'case': name, 'complete': True, 'matched': capability_matched,
                                           'baseline_status': before[0], 'capability_status': capability[0],
                                           'plans': capability[1], 'work': capability_work,
                                           'complete_positive_witness': witness_complete if capability[0] == 'holds' else None,
                                           'witness_plans_equal_baseline_plans': evidence_matches,
                                           'negative_unknown_alternatives_complete': unknown_failure_complete if capability[0] != 'holds' else None,
                                           'subsequent_full_export_equal_baseline': cache_isolation})
                if not capability_matched:
                    failures.append({'case': name, 'kind': 'capability_or_export_mismatch'})

        # Reuse Models across successive authority mutations to exercise exact
        # request-context and authority projection cache keys.
        snapshot, contract = fixture(account_id=account_id, region=region)
        roles = [p['arn'] for p in snapshot['principals']]
        keys = [r['id'] for r in snapshot['resources'] if r['type'] == 'kms_key']
        snapshot['principals'][1]['permissions_boundary'] = {
            'Statement': [{'Effect': 'Allow', 'Action': ['backup:*', 'iam:PassRole', 'sts:AssumeRole'],
                           'Resource': '*'}]}
        authorization_snapshot_hash = digest(snapshot)
        authorization_contract_hash = digest(contract)
        original = deepcopy((snapshot, contract))
        old_model = old.Model(snapshot, contract, base_bounds)
        new_model = new.Model(snapshot, contract, base_bounds)
        mutations = [{}, *[{'denied_roles': frozenset({role})} for role in roles],
                     *[{'removed_boundaries': frozenset({role})} for role in roles],
                     *[{'changed_trust': frozenset({role})} for role in roles],
                     *[{'denied_keys': frozenset({key})} for key in keys], {}]
        actions = ['kms:EnableKey', 'kms:CancelKeyDeletion', 'kms:Decrypt', 'kms:PutKeyPolicy',
                   'iam:PassRole', 'ec2:CreateVolume', 'iam:PutRolePolicy']
        contexts = [None, {'iam:PassedToService': 'backup.amazonaws.com'},
                    {'iam:PassedToService': 'ec2.amazonaws.com'},
                    {'kms:BypassPolicyLockoutSafetyCheck': 'true'},
                    {'kms:BypassPolicyLockoutSafetyCheck': 'false'}]
        for index, mutation in enumerate(mutations):
            before_records, after_records, mismatches = [], [], []
            old_state = replace(old_model.initial, **mutation)
            new_state = replace(new_model.initial, **mutation)
            for actor, action, target, context in itertools.product(roles, actions, keys + ['*'] + roles, contexts):
                before = _decision(old_model.authorize(old_state, actor, action, target, context))
                after = _decision(new_model.authorize(new_state, actor, action, target, context))
                query = {'kind': 'authorize', 'actor': actor, 'action': action,
                         'target': target, 'context': context}
                before_records.append({**query, 'decision': before})
                after_records.append({**query, 'decision': after})
                if before != after:
                    mismatches.append({**query, 'baseline': before, 'current': after})
            for actor, target in itertools.product(roles, roles):
                before = _decision(old_model.authorizer(old_state).assume(actor, target, old_model.context(actor)))
                after = _decision(new_model.assume(new_state, actor, target)
                                  if hasattr(new_model, 'assume') else
                                  new_model.authorizer(new_state).assume(actor, target, new_model.context(actor)))
                query = {'kind': 'assume', 'actor': actor, 'target': target}
                before_records.append({**query, 'decision': before})
                after_records.append({**query, 'decision': after})
                if before != after:
                    mismatches.append({**query, 'baseline': before, 'current': after})
            matched = not mismatches and (snapshot, contract) == original
            permission_details.append({'case': f'authority-projection-{index}',
                                       'state_changes': _changes(mutation), 'matched': matched,
                                       'comparison_count': len(before_records),
                                       'baseline_decisions_sha256': digest(before_records),
                                       'current_decisions_sha256': digest(after_records),
                                       'mismatches': mismatches})
            if not matched:
                failures.append({'case': f'authority-projection-{index}', 'kind': 'permission_mismatch'})

        typed_context_guards = []
        from scripts.benchmark_engine import policy
        for label, first, second, expected in [
            ('signed-zero', 0.0, -0.0, '-0.0'),
            ('bool-versus-int', True, 1, 'True'),
            ('list-versus-string', ['x'], "['x']", "['x']"),
            ('dict-versus-string', {'x': 1}, "{'x': 1}", "{'x': 1}"),
            ('tuple-versus-string', ('x',), "('x',)", "('x',)"),
            ('set-versus-string', {'x'}, "{'x'}", "{'x'}"),
        ]:
            guard_snapshot, guard_contract = fixture(account_id=account_id, region=region)
            guard_snapshot['principals'][1]['identity_policies'] = [policy(
                'iam:PassRole', Condition={'StringEquals': {'review:typed-context': expected}})]
            old_guard = old.Model(guard_snapshot, guard_contract, base_bounds)
            new_guard = new.Model(guard_snapshot, guard_contract, base_bounds)
            queries = []
            for value in (first, second):
                request_context = {'review:typed-context': value}
                before = _decision(old_guard.authorize(old_guard.initial,
                                                      guard_contract['recovery_principal_arn'],
                                                      'iam:PassRole', guard_contract['destination']['restore_role_arn'],
                                                      request_context))
                after = _decision(new_guard.authorize(new_guard.initial,
                                                      guard_contract['recovery_principal_arn'],
                                                      'iam:PassRole', guard_contract['destination']['restore_role_arn'],
                                                      request_context))
                # These non-JSON collection contexts exercise the public Python
                # engine's conservative behavior, not the HTTP input format.
                queries.append({'context_python_type': type(value).__name__,
                                'context_repr': repr(value), 'baseline': before, 'current': after,
                                'matched': before == after})
            passed = all(query['matched'] for query in queries)
            typed_context_guards.append({'case': label, 'passed': passed, 'queries': queries})
            if not passed:
                failures.append({'case': label, 'kind': 'typed_context_permission_mismatch'})

        selected = {'shared-key', 'global-required-keys', 'one-stale', 'one-unknown-age',
                    'one-destination-unknown', 'one-encryption-unknown', 'one-unknown-key',
                    'one-rto-unknown', 'rto-exceeds', 'rto-repair',
                    'repair-via-assumed-role', 'actor-context'}
        for name, snapshot, contract, depth, changes in generated:
            if name not in selected:
                continue
            original = deepcopy((snapshot, contract))
            bounds = {**base_bounds, 'attack_depth': 2, 'recovery_depth': depth}
            before = old_api.analyze_inventory(snapshot, contract, bounds)
            after = new_api.analyze_inventory(snapshot, contract, bounds)
            old_semantics, new_semantics = _analysis_semantics(before), _analysis_semantics(after)
            complete = before['summary']['analysis_complete'] and after['summary']['analysis_complete']
            complete = complete and before['strategy']['synthesis_complete'] and after['strategy']['synthesis_complete']
            matched = complete and old_semantics == new_semantics and (snapshot, contract) == original
            analysis_details.append({'case': name, 'matched': matched, 'complete': complete,
                                     'bounds': bounds, 'snapshot_sha256': digest(snapshot),
                                     'contract_sha256': digest(contract),
                                     'baseline': {'semantics': old_semantics, 'work': _analysis_counts(before)},
                                     'current': {'semantics': new_semantics, 'work': _analysis_counts(after)}})
            if not matched:
                failures.append({'case': name, 'kind': 'full_analysis_mismatch_or_limit'})

        # Limits are refusal checks, not equality checks over partially visited
        # graph prefixes. Different speeds can yield different bounded prefixes.
        snapshot, contract = fixture(account_id=account_id, region=region)
        for label, bounds in [('max_states', {**base_bounds, 'max_states': 1})]:
            before = old_api.analyze_inventory(snapshot, contract, bounds)
            after = new_api.analyze_inventory(snapshot, contract, bounds)
            preserved_refusal = (before['status'] == after['status'] == 'unknown'
                                 and before['strategy']['atomic_model_status'] ==
                                 after['strategy']['atomic_model_status'] == 'unknown')
            limits.append({'guard': label, 'passed': preserved_refusal, 'bounds': bounds,
                           'baseline_status': before['status'], 'current_status': after['status'],
                           'baseline_containment_status': before['strategy']['atomic_model_status'],
                           'current_containment_status': after['strategy']['atomic_model_status']})
            if not preserved_refusal:
                failures.append({'case': label, 'kind': 'limit_refusal_failed'})
        # Deterministic deadline checks complement measured timeout benchmark
        # cases; no wall-clock speed difference can make this deadline future.
        deadline_check = []
        for module in (old, new):
            model = module.Model(snapshot, contract, base_bounds)
            model.deadline = float('-inf')
            try:
                model.plan_recovery(model.initial)
                deadline_check.append(False)
            except module.LimitReached as error:
                deadline_check.append('timeout_seconds' in str(error))
        limits.append({'guard': 'expired_search_deadline', 'passed': all(deadline_check),
                       'baseline_refused': deadline_check[0], 'current_refused': deadline_check[1],
                       'scope': 'direct recovery search with a deliberately expired deadline'})
        if not all(deadline_check):
            failures.append({'case': 'expired_search_deadline', 'kind': 'limit_refusal_failed'})

        stable = (source_manifest(preserved) == baseline_source['files_sha256']
                  and source_manifest(current_directory) == current_before)
        if not stable:
            failures.append({'case': 'source_integrity', 'kind': 'source_changed_during_comparison'})
        report = {
            'generated_at': datetime.now(timezone.utc).isoformat(),
            'scope': 'generated_closed_fragment_conservation_against_preserved_engine',
            'baseline_kind': 'regression baseline, not independent provider-semantics oracle',
            'aws_calls': 0, 'application_database_access': False,
            'source': {'baseline': baseline_source, 'current': {'files_sha256': current_before,
                        'version': new.VERSION}, 'stable_during_run': stable,
                        'validation_module_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                        'fixture_module_sha256': hashlib.sha256((ROOT / 'scripts/benchmark_engine.py').read_bytes()).hexdigest()},
            'parameters': {'account_id': account_id, 'region': region, 'bounds': base_bounds},
            'summary': {'recovery_cases': len(details),
                        'recovery_cases_matched': sum(case['matched'] for case in details),
                        'capability_cases': len(capability_details),
                        'capability_cases_matched': sum(case['matched'] for case in capability_details),
                        'authorization_comparisons': sum(case['comparison_count'] for case in permission_details),
                        'authorization_comparisons_matched': sum(case['comparison_count'] - len(case['mismatches'])
                                                                 for case in permission_details),
                        'typed_context_guard_comparisons': sum(len(case['queries']) for case in typed_context_guards),
                        'typed_context_guard_comparisons_matched': sum(query['matched'] for case in typed_context_guards
                                                                      for query in case['queries']),
                        'full_analysis_cases': len(analysis_details),
                        'full_analysis_cases_matched': sum(case['matched'] for case in analysis_details),
                        'limit_guards_passed': sum(guard['passed'] for guard in limits),
                        'limit_guards': len(limits), 'failure_count': len(failures),
                        'passed': not failures},
            'recovery': details,
            'existential_capability': capability_details,
            'authorization': {'snapshot_sha256': authorization_snapshot_hash,
                              'contract_sha256': authorization_contract_hash,
                              'roles': roles, 'keys': keys,
                              'actions': actions, 'contexts': contexts,
                              'target_order': keys + ['*'] + roles,
                              'cases': permission_details},
            'typed_context_guards': typed_context_guards,
            'full_analysis': analysis_details, 'limit_guards': limits, 'failures': failures,
            'limitations': ['Generated fixtures establish no actual AWS authorization or restore success',
                            'Matching a preserved baseline does not independently prove cloud semantics correct',
                            'Only the finite operations and generated mutation families in this report are compared',
                            'Work counts retain per-engine definitions and are not semantic equivalence obligations',
                            'Ordinary comparison limits make the report incomplete; partial limited graphs are not compared'],
        }
        return report

