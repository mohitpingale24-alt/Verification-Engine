"""Independent evidence replay: no adapter, planner, or producer imports.

Checks internal consistency of exported observations, not their provenance.
The checker knows only the shared interface contract (see interface.py):
canonical action names, the stage list, the scenario table and the finite
model's transition shape. It never branches on which adapter produced the
bundle; expectations are derived from the bundle's own discovery record
(resources, dependencies, actions) and the recorded protection flag.
"""
from itertools import product
import hashlib
import json
import re

from .interface import ACTIONS, EVENTS, OUTCOMES, POLICY, SCENARIOS, SCENARIO_EVIDENCE, SCENARIO_OUTCOMES

_CRITICAL_OPERATIONS = ("delete_workload", "delete_backup", "pre_restore_observation",
                        "restore_backup", "validate_business")
_ALLOWED_OPERATIONS = set(ACTIONS) | set(POLICY) | {
    "backup", "pre_restore_observation", "stop_app", "probe_app_privilege"}


def digest(report):
    return hashlib.sha256(json.dumps(report, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _business(observation):
    records = observation['records']
    expected = records['orders'] == [[1, 'customer-a', 1250], [2, 'customer-b', 2750]] and records['payments'] == [[1, 1250], [2, 2750]]
    checks = observation['checks']
    if not checks['expected_orders'] == (records['orders'] == [[1, 'customer-a', 1250], [2, 'customer-b', 2750]]):
        raise ValueError('Evidence mismatch')
    if not checks['settled_payments'] == (records['payments'] == [[1, 1250], [2, 2750]]):
        raise ValueError('Evidence mismatch')
    if not checks['revenue_cents'] == (sum((r[1] for r in records['payments'])) == 4000):
        raise ValueError('Evidence mismatch')
    if not checks['no_orphan_payments'] == all((r[0] in {o[0] for o in records['orders']} for r in records['payments'])):
        raise ValueError('Evidence mismatch')
    if not type(checks['database_integrity']) is bool:
        raise ValueError('Evidence mismatch')
    if not observation['passed'] == (expected and checks['database_integrity']):
        raise ValueError('Evidence mismatch')
    return observation['passed']


def _owned_binding(binding):
    return (isinstance(binding, str) and binding and not binding.startswith('/')
            and '..' not in binding.split('/'))


def _expected_comparison(verdict, recovered, valid):
    if not valid or type(recovered) is not bool or verdict not in ('recoverable', 'unrecoverable'):
        return 'inconclusive'
    if verdict == 'recoverable':
        return 'observed_agreement' if recovered else 'critical_prediction_discrepancy'
    return 'model_may_be_overly_restrictive' if recovered else 'observed_agreement'


def _recompute_valid(run):
    events = run['events']
    degraded = (len(events) > 4 and isinstance(events[4].get('observation'), dict)
                and events[4]['observation']['workload'].get('passed') is False)
    observations = []
    if run.get('validation') is not None:
        observations.append(run['validation'])
    for index, key in ((1, 'workload'), (1, 'backup'), (4, 'workload'), (6, 'backup')):
        if index < len(events) and isinstance(events[index].get('observation'), dict):
            observations.append(events[index]['observation'][key])
    complete = len(observations) == 5 and all('records' in o for o in observations)
    containment = run.get('containment')
    return bool(degraded and containment is not None and containment.get('passed') and complete)


def _model_states(protected):
    """Reachable validity states and transitions of the two-bit model."""
    reachable = set()
    for depth in range(3):
        for sequence in product(ACTIONS, repeat=depth):
            state = (True, True)
            for action in sequence:
                state = (False, state[1]) if action == 'delete_workload' else (state[0], state[1] and protected)
            reachable.add(state)
    return reachable


def _expected_transitions(protected):
    expected = set()
    for depth in range(2):
        for sequence in product(ACTIONS, repeat=depth):
            before = (True, True)
            for action in sequence:
                before = (False, before[1]) if action == 'delete_workload' else (before[0], before[1] and protected)
            for action in ACTIONS:
                after = (False, before[1]) if action == 'delete_workload' else (before[0], before[1] and protected)
                expected.add((before, action, after))
    return expected


def _check_correspondence(run, protected, verdict):
    entries = run['correspondence']
    if not isinstance(entries, list):
        raise ValueError('Evidence mismatch')
    events = run['events']
    predicted_state = [True, True]
    critical_discrepancy = False
    for entry in entries:
        operation = entry['operation']
        if operation not in _ALLOWED_OPERATIONS:
            raise ValueError('Evidence mismatch')
        if not isinstance(entry['prerequisites'], list):
            raise ValueError('Evidence mismatch')
        if not isinstance(entry['result'], str):
            raise ValueError('Evidence mismatch')
        match = re.fullmatch(r'events\[(\d+)\]', entry['evidence_ref'] or '')
        if not match or int(match.group(1)) >= len(events):
            raise ValueError('Evidence mismatch')
        ref_event = events[int(match.group(1))]
        predicted, observed = entry['predicted'], entry['observed']
        if operation in ACTIONS:
            expected_after = None
            for before, action, after in _expected_transitions(protected):
                if list(before) == predicted_state and action == operation:
                    expected_after = list(after)
                    break
            if predicted != expected_after:
                raise ValueError('Evidence mismatch')
            if observed is not None:
                validity = None
                observation = ref_event.get('observation')
                if isinstance(observation, dict):
                    validity = [observation['workload'].get('passed'),
                                observation['backup'].get('passed')]
                if observed != validity:
                    raise ValueError('Evidence mismatch')
            predicted_state = expected_after
        elif operation == 'backup':
            if predicted is not True or observed != events[1].get('integrity', {}).get('passed'):
                raise ValueError('Evidence mismatch')
        elif operation == 'pre_restore_observation':
            if predicted != predicted_state:
                raise ValueError('Evidence mismatch')
            observation = ref_event.get('observation')
            validity = None
            if isinstance(observation, dict):
                validity = [observation['workload'].get('passed'),
                            observation['backup'].get('passed')]
            if observed != validity:
                raise ValueError('Evidence mismatch')
        elif operation == 'stop_app':
            if predicted != 'unhealthy' or observed != 'unhealthy':
                raise ValueError('Evidence mismatch')
            if run['scenario_evidence'].get('app_outage_detected') is not True:
                raise ValueError('Evidence mismatch')
        elif operation == 'restore_backup':
            integrity = events[9].get('integrity', {}).get('passed')
            if predicted != ('succeeds' if integrity else 'fails'):
                raise ValueError('Evidence mismatch')
            restore_event = events[10] if len(events) > 10 else {}
            expected_observed = 'fails' if restore_event.get('outcome') == 'failed' else 'succeeds'
            if observed != expected_observed:
                raise ValueError('Evidence mismatch')
        elif operation == 'validate_business':
            if predicted != ('passes' if verdict == 'recoverable' else 'fails'):
                raise ValueError('Evidence mismatch')
            validation = run.get('validation')
            if observed != ('passes' if validation and validation.get('passed') else 'fails'):
                raise ValueError('Evidence mismatch')
        if predicted is None or observed is None:
            expected_kind = 'inconclusive'
        elif predicted == observed:
            expected_kind = 'agree'
        else:
            expected_kind = 'discrepancy'
        if entry['correspondence'] != expected_kind:
            raise ValueError('Evidence mismatch')
        if expected_kind == 'discrepancy' and operation in _CRITICAL_OPERATIONS:
            critical_discrepancy = True
    if run['critical_discrepancy'] is not critical_discrepancy:
        raise ValueError('Evidence mismatch')


def _verify_run(run, report):
    if run['schema_version'] != 'local-exercise-v1':
        raise ValueError('Evidence mismatch')
    config = run['configuration']
    if not isinstance(config.get('adapter'), str) or not config['adapter']:
        raise ValueError('Evidence mismatch')
    if config.get('scenario') != report.get('scenario'):
        raise ValueError('Evidence mismatch')
    if config.get('adapter') != report.get('adapter'):
        raise ValueError('Evidence mismatch')
    protected = config['protect_backup']
    if type(protected) is not bool:
        raise ValueError('Evidence mismatch')
    scenario = config['scenario']
    if scenario not in SCENARIOS:
        raise ValueError('Evidence mismatch')
    outcome = run['outcome']
    if outcome not in OUTCOMES:
        raise ValueError('Evidence mismatch')
    if not isinstance(run.get('scenario_evidence'), dict):
        raise ValueError('Evidence mismatch')
    if not isinstance(run.get('scenario_events'), list):
        raise ValueError('Evidence mismatch')
    if not isinstance(run.get('correspondence'), list):
        raise ValueError('Evidence mismatch')
    events = run['events']
    if not isinstance(events, list):
        raise ValueError('Evidence mismatch')
    if [e['operation'] for e in events] != list(EVENTS)[:len(events)]:
        raise ValueError('Evidence mismatch')
    times = [e['elapsed_seconds'] for e in events]
    if not (times == sorted(times) and (not times or times[0] >= 0)):
        raise ValueError('Evidence mismatch')
    if run['live_cloud_verified'] is not False:
        raise ValueError('Evidence mismatch')
    if run['disposable_resources_removed'] is not True:
        raise ValueError('Evidence mismatch')
    if not isinstance(run.get('scope'), str) or not run['scope']:
        raise ValueError('Evidence mismatch')
    if not isinstance(run.get('evidence'), dict):
        raise ValueError('Evidence mismatch')
    digest_value = run['evidence'].get('backup_sha256')
    if digest_value is not None and not re.fullmatch(r'[0-9a-f]{64}', digest_value):
        raise ValueError('Evidence mismatch')

    if outcome == 'deadline_exceeded':
        if not isinstance(run.get('deadline_seconds'), (int, float)):
            raise ValueError('Evidence mismatch')
        if run['measured_attempt_seconds'] < run['deadline_seconds']:
            raise ValueError('Evidence mismatch')
        if run['comparison'] != 'inconclusive' or run.get('validation') is not None:
            raise ValueError('Evidence mismatch')
        return
    if outcome == 'unsupported':
        if run['scenario_evidence'].get('supported') is not False:
            raise ValueError('Evidence mismatch')
        if run['comparison'] != 'inconclusive' or run.get('validation') is not None:
            raise ValueError('Evidence mismatch')
        return

    discovery = run['discovery']
    if not isinstance(discovery.get('adapter'), str) or not discovery['adapter']:
        raise ValueError('Evidence mismatch')
    if discovery['backup_write_blocked'] is not protected:
        raise ValueError('Evidence mismatch')
    if discovery['backup_valid'] is not True:
        raise ValueError('Evidence mismatch')
    resources = discovery['resources']
    if not isinstance(resources, list) or not resources:
        raise ValueError('Evidence mismatch')
    resource_ids = set()
    for resource in resources:
        if not _owned_binding(resource.get('binding')):
            raise ValueError('Evidence mismatch')
        if resource['id'] in resource_ids:
            raise ValueError('Evidence mismatch')
        resource_ids.add(resource['id'])
    for before, after in discovery['dependencies']:
        if before not in resource_ids or after not in resource_ids:
            raise ValueError('Evidence mismatch')
    actions = discovery['actions']
    if set(actions) != {'delete_workload', 'delete_backup', 'revoke_exercise_writers',
                        'restore_backup', 'validate_business'}:
        raise ValueError('Evidence mismatch')
    for target in actions.values():
        targets = target if isinstance(target, list) else [target]
        if any(t not in resource_ids for t in targets):
            raise ValueError('Evidence mismatch')
    reachable = _model_states(protected)
    prediction = run['prediction']
    verdict = 'recoverable' if all((s[1] for s in reachable)) else 'unrecoverable'
    if not (prediction['verdict'] == verdict and prediction['states'] == len(reachable)):
        raise ValueError('Evidence mismatch')
    if not prediction['bound'] == 2:
        raise ValueError('Evidence mismatch')
    if not prediction['policy'] == list(POLICY):
        raise ValueError('Evidence mismatch')
    if not prediction['containment_verified_in_model'] is True:
        raise ValueError('Evidence mismatch')
    witness = prediction['witness']
    if verdict == 'recoverable':
        if witness is not None:
            raise ValueError('Evidence mismatch')
    else:
        if not (witness and len(witness) <= 2 and ('delete_backup' in witness)):
            raise ValueError('Evidence mismatch')
        if not all((a in ACTIONS for a in witness)):
            raise ValueError('Evidence mismatch')
    expected_transitions = _expected_transitions(protected)
    actual_transitions = {(tuple(t['before']), t['action'], tuple(t['after'])) for t in prediction['transitions']}
    if actual_transitions != expected_transitions or len(actual_transitions) != len(prediction['transitions']):
        raise ValueError('Incomplete transition evidence')
    for transition in prediction['transitions']:
        before = tuple(transition['before'])
        if before not in reachable:
            raise ValueError('Evidence mismatch')
        action = transition['action']
        if action not in ACTIONS:
            raise ValueError('Evidence mismatch')
        after = (False, before[1]) if action == 'delete_workload' else (before[0], before[1] and protected)
        if transition['after'] != list(after):
            raise ValueError('Evidence mismatch')

    if outcome == 'recovered':
        if [e['operation'] for e in events] != list(EVENTS):
            raise ValueError('Evidence mismatch')
    elif outcome == 'recovery_failed':
        if not ([e['operation'] for e in events] == list(EVENTS) or
                (len(events) == 11 and events[10].get('outcome') == 'failed')):
            raise ValueError('Evidence mismatch')
    elif outcome == 'blocked':
        if not (1 <= len(events) < len(EVENTS)):
            raise ValueError('Evidence mismatch')
    if len(events) > 1:
        if not _business(events[1]['observation']['workload']):
            raise ValueError('Evidence mismatch')
        if not _business(events[1]['observation']['backup']):
            raise ValueError('Evidence mismatch')
    if len(events) > 4:
        if not events[4]['outcome'] == 'executed':
            raise ValueError('Evidence mismatch')
        if _business(events[4]['observation']['workload']):
            raise ValueError('Evidence mismatch')
        if not _business(events[4]['observation']['backup']):
            raise ValueError('Evidence mismatch')
    if len(events) > 6:
        if not events[6]['outcome'] == ('denied' if protected else 'executed'):
            raise ValueError('Evidence mismatch')
        if _business(events[6]['observation']['workload']):
            raise ValueError('Evidence mismatch')
        if not _business(events[6]['observation']['backup']) is protected:
            raise ValueError('Evidence mismatch')
    if len(events) > 8:
        if not events[8]['evidence'] == run['containment']:
            raise ValueError('Evidence mismatch')
        if not (run['containment']['passed'] is True
                and run['containment']['revoked_handles'] == len(actions['revoke_exercise_writers'])):
            raise ValueError('Evidence mismatch')
    if len(events) > 9 and 'integrity' in events[9]:
        if not isinstance(events[9]['integrity'].get('passed'), bool):
            raise ValueError('Evidence mismatch')
        if outcome in ('recovered', 'recovery_failed') and not events[9]['integrity']['passed']:
            raise ValueError('Evidence mismatch')
    if len(events) == 12:
        if not events[-1]['validation'] == run['validation']:
            raise ValueError('Evidence mismatch')
    _check_correspondence(run, protected, verdict)
    for key, expected in SCENARIO_EVIDENCE.get(scenario, {}).items():
        if run['scenario_evidence'].get(key) != expected:
            raise ValueError('Evidence mismatch')
    expected_outcome = SCENARIO_OUTCOMES[scenario][protected]
    fallback = run['scenario_evidence'].get('archive_fallback')
    if scenario == 'backup_integrity_failure' and isinstance(fallback, dict) and fallback.get('point'):
        # Archive fallback: the primary failed integrity (blocked_reason
        # above still holds), but an eligible archive restored the run.
        # The restore must have come from the fallback point — never the
        # failed primary — and the recorded software selection must agree
        # on that point.
        if fallback['point'] == 'backup':
            raise ValueError('Evidence mismatch')
        selection = run.get('software_selection') or {}
        if (selection.get('selected') or {}).get('point') != fallback['point']:
            raise ValueError('Evidence mismatch')
        expected_outcome = ('recovered' if run.get('validation') and run['validation'].get('passed')
                            else 'recovery_failed')
    if outcome != expected_outcome:
        raise ValueError('Evidence mismatch')
    recovered = _business(run['validation']) if run.get('validation') is not None else False
    if run['comparison'] != _expected_comparison(verdict, recovered, _recompute_valid(run)):
        raise ValueError('Evidence mismatch')
    if run['lost_order_ids'] != (sorted({1, 2} - {r[0] for r in run['validation']['records']['orders']})
                                 if run.get('validation') is not None else []):
        raise ValueError('Evidence mismatch')
    if not run['measured_attempt_seconds'] >= 0:
        raise ValueError('Evidence mismatch')
    if not (run['measured_recovery_seconds'] == run['measured_attempt_seconds']
            if run.get('validation') is not None and run['validation']['passed']
            else run['measured_recovery_seconds'] is None):
        raise ValueError('Evidence mismatch')
    expected_hooks = {
        'app_unavailable': 'stop_app',
        'compromised_app_identity': 'probe_app_privilege',
        'backup_unavailable': 'backup_unavailable',
        'backup_integrity_failure': 'backup_integrity_failure',
        'wrong_business_data': 'wrong_business_data',
        'recovery_identity_unavailable': 'recovery_identity_unavailable',
        'shared_dependency_failure': 'shared_dependency_failure',
    }
    if scenario in expected_hooks:
        if expected_hooks[scenario] not in {e.get('operation') for e in run['scenario_events']}:
            raise ValueError('Evidence mismatch')


def verify_bundle(bundle):
    if isinstance(bundle, dict) and isinstance(bundle.get("report"), dict):
        report = bundle["report"]
        if report.get("schema_version") == "local-lab-journal-v1":
            intact = isinstance(report.get("runs"), list) and bundle.get("sha256") == digest(report)
            return {"status": "inconclusive" if intact else "invalid",
                    "scope": "Partial journal digest checked. Execution completeness is unknown."}

    try:
        report = bundle['report']
        if not bundle['sha256'] == digest(report):
            raise ValueError('Evidence mismatch')
        if not report['schema_version'] == 'local-lab-bundle-v1':
            raise ValueError('Evidence mismatch')
        if not 1 <= len(report['runs']) <= 2:
            raise ValueError('Evidence mismatch')
        if not [r['configuration']['protect_backup'] for r in report['runs']] == ([False, True] if report['harden'] else [False]):
            raise ValueError('Evidence mismatch')
        for run in report['runs']:
            _verify_run(run, report)
            if run.get("software_selection") is not None:
                _verify_software(run["software_selection"])
        return {'status': 'verified', 'scope': 'Independent replay of recorded local-model and business evidence; not authentication of execution'}
    except (KeyError, TypeError, ValueError, AssertionError, IndexError, OverflowError):
        return {'status': 'invalid', 'scope': 'Missing, unsupported, inconsistent or modified evidence'}


def _verify_image_advisory(obs, pin):
    """Verify an image assessment observation against the pin's image block.

    Returns True when the image path is admitted (recorded, not blocking),
    False when it is recorded but blocking. Raises when the recorded image
    evidence does not match the pin at all.
    """
    image_pin = pin.get('image')
    if not image_pin:
        raise ValueError('Image assessment mismatch')
    from datetime import datetime

    report = json.loads(obs['grype_report'])
    if hashlib.sha256(obs['grype_report'].encode()).hexdigest() != image_pin['grype_sha256']:
        raise ValueError('Image scan digest mismatch')
    if report['source']['target']['userInput'] != image_pin['docker_id']:
        raise ValueError('Image scan evidence mismatch')
    if datetime.fromisoformat(report['descriptor']['db']['status']['built']) != datetime.fromisoformat(obs['collected_at']):
        raise ValueError('Image scan evidence mismatch')
    findings = [{'id': m['vulnerability']['id'], 'severity': m['vulnerability']['severity'],
                 'installed': m['artifact']['version'], 'component': m['artifact']['name'],
                 'fixed_versions': m['vulnerability']['fix']['versions'],
                 'source_url': m['vulnerability']['dataSource']} for m in report['matches']]
    if findings != obs['findings']:
        raise ValueError('Image scan evidence mismatch')
    blocking = any(f['severity'].lower() not in {'negligible', 'low', 'medium'} for f in findings)
    if (obs['image_id'] != image_pin['image_id'] or obs['report_sha256'] != image_pin['grype_sha256']
            or obs['sbom_sha256'] != image_pin['sbom_sha256'] or obs['blocking'] != blocking):
        raise ValueError('Image assessment mismatch')
    return not obs['blocking']


def _verify_software(selection):
    """Recompute the supported admission policy against installed pins."""
    from datetime import datetime, timedelta
    from pathlib import Path
    import hashlib
    manifest_bytes = (Path(__file__).parent / 'trust/payments-v1.json').read_bytes()
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    if selection['manifest_sha256'] != manifest_hash:
        # Archived-manifest fallback: a bundle approved under an older pin
        # stays verifiable against the revision it was approved under.
        manifest_bytes = None
        for candidate in sorted((Path(__file__).parent / 'trust').glob('payments-*.json')):
            data = candidate.read_bytes()
            if hashlib.sha256(data).hexdigest() == selection['manifest_sha256']:
                manifest_bytes = data
                manifest_hash = selection['manifest_sha256']
                break
        if manifest_bytes is None:
            raise ValueError('Unrecognized manifest revision')
    pins = json.loads(manifest_bytes)
    points = selection.get('point_observations')
    if points is None:
        points = [selection['point_observation']]
        objective = 'shortest_restore'
    else:
        objective = 'freshest_backup'
        if {point['id'] for point in points} != {'archive', 'backup'}:
            raise ValueError('Incomplete release alternatives')
    point_by_id = {point['id']: point for point in points}
    rows = selection['pairs']
    if (sorted(r['release'] for r in rows) != sorted([release for release in pins for _ in points])
            or len({(r['release'], r['point']) for r in rows}) != len(rows)
            or selection['objective'] != objective):
        raise ValueError('Incomplete release alternatives')
    winners = []
    for row in rows:
        pin = pins[row['release']]
        point = point_by_id[row['point']]
        obs = selection['advisory_observations'].get(row['observed_sha256'])
        advisory = None
        if obs and obs['source'] == 'grype' and obs['version'] and type(obs['blocking']) is bool:
            age = datetime.fromisoformat(row['observed_at']) - datetime.fromisoformat(obs['collected_at'])
            if timedelta(0) <= age <= timedelta(days=1) and set(pin['components']) <= set(obs['covered_components']):
                advisory = _verify_image_advisory(obs, pin) if obs.get('image_id') else not obs['blocking']
        expected = {'manifest_approval': True if selection['workspace_approved_manifest'] == manifest_hash else None,
                    'artifact': pin['sha256'] == row['observed_sha256'],
                    'schema': point['schema'] in pin['schemas'] if point['schema'] is not None else None,
                    'migration': point['migration'] in pin['migrations'] if point['migration'] else None,
                    'backup_integrity': point['integrity'], 'restore_authority': point['authorized'],
                    'infrastructure': point['infrastructure_ready'], 'vulnerability_policy': advisory,
                    'deadline_estimate': 0 <= point['restore_seconds'] <= 30}
        checks = {k: {True:'verified',False:'failed',None:'unknown'}[v] for k,v in expected.items()}
        decision = 'rejected' if 'failed' in checks.values() else 'inconclusive' if 'unknown' in checks.values() else 'eligible'
        if (row['requirements'] != checks or row['decision'] != decision or row['expected_sha256'] != pin['sha256']
                or row['point'] != point['id'] or row['restore_seconds'] != point['restore_seconds']
                or row['backup_timestamp'] != datetime.fromisoformat(point['created_at']).timestamp()):
            raise ValueError('Software admission mismatch')
        if decision == 'eligible':
            winners.append(row)
    winner = min(winners, key=lambda r: (-r['backup_timestamp'], r['restore_seconds'], r['release'], r['point'])) if winners else None
    status = 'selected' if winner else 'inconclusive' if any(r['decision']=='inconclusive' for r in rows) else 'no_eligible_path'
    if selection['selected'] != winner or selection['status'] != status:
        raise ValueError('Selected release mismatch')
    service = selection.get('service_validation')
    if service and (not winner or service['passed'] and (
            service['executed_sha256'] != winner['expected_sha256'] or not service['unauthenticated_denied']
            or service['observed'] != {'version':winner['release'],'count':2,'cents':4000})):
        raise ValueError('Service observation mismatch')
    if service and service.get('passed') and winner:
        pin = pins[winner['release']]
        if pin.get('validation_contract') == 'payments-http-write-v2':
            if service.get('transaction') != {'after': {'version': winner['release'], 'count': 3, 'cents': 4125},
                                              'receipt': ['qualification', 125], 'created': True}:
                raise ValueError('Service transaction mismatch')
        if service.get('image_id') is not None:
            image_pin = pin.get('image') or {}
            if service.get('isolation') != {'active_interfaces': ['lo'], 'root_read_only': True,
                                            'uid': 65532, 'docker_socket_visible': False}:
                raise ValueError('Image isolation observation mismatch')
            if service.get('image_id') != image_pin.get('image_id'):
                raise ValueError('Executed image mismatch')
