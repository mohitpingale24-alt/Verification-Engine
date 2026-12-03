"""Finite local-adapter model. Deliberately separate from AWS semantics.

Two data-validity bits, two allowlisted destructive actions, depth two.
Containment revokes both exercise writer handles before restore. Recovery
requires a valid backup; it never reopens an exercise writer.
"""
from collections import deque

ACTIONS = ('delete_workload', 'delete_backup')
POLICY = ('revoke_exercise_writers', 'restore_backup', 'validate_business')


def assess_local_recovery(discovery: dict) -> dict:
    # The finite model is about two data-validity bits and two allowlisted
    # actions; it does not depend on which adapter owns the data. Both
    # adapters report the same bits, so both are accepted here with the
    # identical transition enumeration.
    if discovery.get('adapter') not in ('sqlite_payments_v1', 'postgres_payments_v1') or discovery.get('backup_valid') is not True:
        return {'verdict': 'unknown', 'policy': [], 'reason': 'Unsupported adapter or incomplete backup evidence'}
    protected = discovery.get('backup_write_blocked')
    if type(protected) is not bool:
        return {'verdict': 'unknown', 'policy': [], 'reason': 'Backup authority observation missing'}
    queue = deque([((True, True), [])])
    seen = {(True, True)}
    witness = None
    transitions = []
    while queue:
        state, trace = queue.popleft()
        if not state[1] and witness is None:
            witness = trace
        if len(trace) == 2:
            continue
        for action in ACTIONS:
            after = (False, state[1]) if action == 'delete_workload' else (state[0], state[1] if protected else False)
            transitions.append({'before': list(state), 'action': action, 'after': list(after)})
            if after not in seen:
                seen.add(after)
                queue.append((after, trace + [action]))
    return {'verdict': 'recoverable' if witness is None else 'unrecoverable',
            'bound': 2, 'states': len(seen), 'witness': witness, 'transitions': transitions,
            'policy': list(POLICY), 'containment_verified_in_model': True,
            'scope': 'All allowlisted sequences of at most two actions, then revoke writers and restore; no concurrent adversary or AWS claim'}


def compare_prediction(prediction: str, recovered: bool | None, *, valid: bool) -> str:
    if not valid or type(recovered) is not bool or prediction not in ('recoverable', 'unrecoverable'):
        return 'inconclusive'
    if prediction == 'recoverable':
        return 'observed_agreement' if recovered else 'critical_prediction_discrepancy'
    return 'model_may_be_overly_restrictive' if recovered else 'observed_agreement'
