"""Same-process reuse never replaces complete selected-policy replay."""
from copy import deepcopy
import inspect

import pytest

from backend.tests.test_certificate_verifier import inputs, handcrafted_certificate
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate
from backend.validation.requalification import ModelRequalificationSession
from backend.validation.joint_recovery import _JointReference


def fixture(**kwargs):
    source = inputs(**kwargs)
    return source, handcrafted_certificate(*source)


def oracle(certificate, source):
    candidate = deepcopy(certificate)
    candidate['inputs_sha256'] = {key: canonical_sha256(value) for key, value in zip(('snapshot', 'contract', 'bounds'), source)}
    return verify_strategy_certificate(candidate, *source)


@pytest.mark.parametrize('objective', ['conservative', 'strategy_specific'])
def test_reuses_predicates_but_replays_all_nodes_and_branches(objective):
    source, certificate = fixture(objective=objective, alternatives=2, delay=1)
    session = ModelRequalificationSession(certificate, *source)
    assert session.baseline_result['status'] == 'verified'
    result = session.requalify(*source)
    expected = oracle(certificate, source)
    assert result['status'] == expected['status'] == 'verified'
    assert result['reuse']['eligible']
    assert result['reuse']['hit_entries'] > 0
    assert result['reuse']['hit_count'] >= result['reuse']['hit_entries']
    assert result['verification']['visited_nodes'] == len(certificate['nodes'])
    assert result['verification']['verified_edges'] == sum(len(node['branches']) for node in certificate['nodes'])
    assert result['verification']['validated_terminals'] == expected['validated_terminals']
    assert result['candidate_certificate'] == certificate
    for flag in ('execution_authorized', 'live_cloud_verified', 'provider_conformance_verified', 'certificate_authenticity_verified', 'freshness_qualified'):
        assert result[flag] is False


def test_descriptive_edit_can_reuse_with_new_binding_and_complete_replay():
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source)
    changed = deepcopy(source)
    changed[0]['resources'][0]['name'] = 'New display label'
    changed[1]['name'] = 'Updated contract label'
    result = session.requalify(*changed)
    assert result['status'] == 'verified'
    assert result['reuse']['eligible'] and result['reuse']['hit_count'] > 0
    assert result['candidate_certificate']['inputs_sha256']['snapshot'] != certificate['inputs_sha256']['snapshot']
    assert result['candidate_certificate']['nodes'] == certificate['nodes']
    independently = verify_strategy_certificate(result['candidate_certificate'], *changed)
    assert independently['verified']


@pytest.mark.parametrize('mutation', ['responder_permissions', 'key_state', 'validation_outcomes', 'restore_outcomes', 'added_role', 'unknown_policy_condition', 'missing_coverage', 'recorded_gap'])
def test_changed_semantics_or_unsupported_sources_never_borrow_stale_predicates(mutation):
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source)
    changed = deepcopy(source)
    snapshot, contract, bounds = changed
    if mutation == 'responder_permissions':
        snapshot['principals'][1]['identity_policies'] = [{'Statement': []}]
    elif mutation == 'key_state':
        key = next(resource for resource in snapshot['resources'] if resource['type'] == 'kms_key')
        key['properties']['state'] = 'Disabled'
    elif mutation == 'validation_outcomes':
        bounds['containment_timing']['recovery']['validation_outcomes'] = ['passed', 'failed']
    elif mutation == 'restore_outcomes':
        bounds['containment_timing']['recovery']['restore_outcomes'] = ['COMPLETED', 'FAILED']
    elif mutation == 'added_role':
        role = deepcopy(snapshot['principals'][0]); role['arn'] += '-new-attacker'
        snapshot['principals'].append(role)
    elif mutation == 'unknown_policy_condition':
        snapshot['principals'][0]['identity_policies'][0]['Statement'][0]['Condition'] = {'Bool': {'new:condition': 'true'}}
    elif mutation == 'missing_coverage':
        snapshot['principals'][0]['coverage']['identity_policies_complete'] = False
    else:
        snapshot['gaps'] = [{'service': 'iam', 'operation': 'ListRolePolicies', 'message': 'Collection incomplete'}]
    result, expected = session.requalify(*changed), oracle(certificate, changed)
    assert result['status'] == expected['status']
    assert not result['reuse']['eligible']
    assert result['reuse']['hit_count'] == 0
    assert result['model_policy_verified'] == expected['verified']
    assert (result['candidate_certificate'] is not None) == expected['verified']
    if expected['verified']:
        assert verify_strategy_certificate(result['candidate_certificate'], *changed)['verified']


@pytest.mark.parametrize('mutation', ['root_action', 'missing_branch', 'binding', 'claimed_version_only'])
def test_tampered_baseline_cannot_seed_reuse(mutation):
    source, certificate = fixture(delay=1)
    if mutation == 'root_action':
        certificate['nodes'][0]['action'] = {'action': 'validated_terminal'}
    elif mutation == 'missing_branch':
        next(node for node in certificate['nodes'] if node['branches'])['branches'].pop()
    elif mutation == 'binding':
        certificate['inputs_sha256']['snapshot'] = '0' * 64
    else:
        certificate = {'verified': True, 'verifier_version': '1.4.0'}
    session = ModelRequalificationSession(certificate, *source)
    assert session.baseline_result['verified'] is False
    result = session.requalify(*source)
    assert result['status'] == 'baseline_unverified'
    assert not result['model_policy_verified']
    assert result['candidate_certificate'] is None
    assert result['reuse']['seeded_entries'] == 0


@pytest.mark.parametrize('field', ['collected_at', 'incident_at', 'tick_seconds', 'horizon_ticks', 'deadline_ticks', 'sessions_valid_through_tick'])
def test_requalification_does_not_reset_original_clock(field):
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source)
    changed = deepcopy(source)
    if field == 'collected_at':
        changed[0][field] = '2026-10-30T00:00:00+00:00'
    elif field == 'incident_at':
        changed[1][field] = '2026-10-30T00:00:00+00:00'
    elif field in ('tick_seconds', 'horizon_ticks'):
        changed[2]['containment_timing'][field] += 1
    else:
        changed[2]['containment_timing']['recovery'][field] += 1
    result = session.requalify(*changed)
    assert result['status'] == 'reanalysis_required'
    assert result['candidate_certificate'] is None
    assert result['reuse']['hit_count'] == 0
    assert result['freshness_qualified'] is False


def test_external_mutations_cannot_poison_frozen_baseline_or_cache():
    source, certificate = fixture()
    original = deepcopy((source, certificate))
    session = ModelRequalificationSession(certificate, *source)
    assert (source, certificate) == original
    baseline = session.baseline_result
    baseline['verified'] = False
    baseline['status'] = 'invalid'
    certificate['nodes'][0]['branches'] = []
    source[0]['principals'][1]['identity_policies'] = []
    assert session.baseline_result['verified']
    before_recheck = deepcopy(original[0])
    result = session.requalify(*original[0])
    result['candidate_certificate']['nodes'][0]['branches'] = []
    result['reuse']['by_predicate'].clear()
    again = session.requalify(*original[0])
    assert again['status'] == 'verified' and again['reuse']['hit_count'] > 0
    assert again['candidate_certificate'] == original[1]
    assert original[0] == before_recheck


def test_failed_recheck_does_not_poison_later_replay():
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source)
    changed = deepcopy(source)
    changed[0]['principals'][1]['identity_policies'] = []
    assert session.requalify(*changed)['status'] != 'verified'
    result = session.requalify(*source)
    assert result['status'] == 'verified' and result['reuse']['hit_count'] > 0


@pytest.mark.parametrize('limit', [{'max_states': 0}, {'timeout_seconds': float('nan')}, {'max_nodes': 0}, {'max_edges': -1}, {'max_certificate_bytes': 1}])
def test_invalid_or_exhausted_baseline_limits_cannot_enable_reuse(limit):
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source, **limit)
    assert not session.baseline_result['verified']
    result = session.requalify(*source)
    assert result['status'] == 'baseline_unverified'
    assert result['candidate_certificate'] is None


@pytest.mark.parametrize('key', ['cache', 'baseline_result', '_model_ready', '_model_verified', 'arbitrary'])
def test_cache_and_verification_claims_cannot_be_loaded_from_arguments(key):
    source, certificate = fixture()
    with pytest.raises(TypeError):
        ModelRequalificationSession(certificate, *source, **{key: {}})
    assert '_model_ready' not in inspect.signature(verify_strategy_certificate).parameters
    assert '_model_verified' not in inspect.signature(verify_strategy_certificate).parameters


def test_runtime_method_replacement_invalidates_reuse(monkeypatch):
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source)
    original = _JointReference.allowed
    def replacement(self, *args, **kwargs):
        return original(self, *args, **kwargs)
    monkeypatch.setattr(_JointReference, 'allowed', replacement)
    result = session.requalify(*source)
    assert result['status'] == 'verified'  # same semantics, new implementation
    assert not result['reuse']['eligible']
    assert result['reuse']['hit_count'] == 0
    assert 'implementation changed' in result['reuse']['reason']


@pytest.mark.parametrize('malformed', [None, [], {'containment_timing': None}, {'containment_timing': {'recovery': []}}])
def test_malformed_update_never_raises_or_approves(malformed):
    source, certificate = fixture()
    session = ModelRequalificationSession(certificate, *source)
    result = session.requalify(source[0], source[1], malformed)
    assert result['status'] in ('invalid', 'reanalysis_required')
    assert not result['model_policy_verified']
    assert result['candidate_certificate'] is None
