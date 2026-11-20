"""Semantic outcome changes may reuse predicates but never old transitions."""
from copy import deepcopy
import pytest
from backend.tests.test_certificate_verifier import inputs, handcrafted_certificate
from backend.validation.requalification import ModelRequalificationSession
from backend.validation.certificates import verify_strategy_certificate, canonical_sha256

@pytest.mark.parametrize('field,value', [
    ('validation_outcomes', ['passed','failed']),
    ('restore_outcomes', ['COMPLETED','FAILED']),
    ('operation_delays', {'application:Validate': {'min_ticks':1,'max_ticks':2}}),
])
def test_changed_transition_semantics_replay_despite_predicate_hits(field,value):
    source=inputs(delay=1)
    cert=handcrafted_certificate(*source)
    session=ModelRequalificationSession(cert,*source,dependency_mode='physical_predicates')
    changed=deepcopy(source)
    recovery=changed[2]['containment_timing']['recovery']
    if field=='operation_delays': recovery[field].update(value)
    else: recovery[field]=value
    candidate=deepcopy(cert)
    candidate['inputs_sha256']={k:canonical_sha256(v) for k,v in zip(('snapshot','contract','bounds'),changed)}
    full=verify_strategy_certificate(candidate,*changed)
    reused=session.requalify(*changed)
    assert reused['status']==full['status']
    assert reused['reuse']['eligible'] and reused['reuse']['hit_count']>0
    assert not reused['model_policy_verified']
    assert reused['candidate_certificate'] is None
    assert session.requalify(*source)['status']=='verified'

def test_authority_change_still_invalidates_physical_predicates():
    source=inputs(); cert=handcrafted_certificate(*source)
    session=ModelRequalificationSession(cert,*source,dependency_mode='physical_predicates')
    changed=deepcopy(source); changed[0]['principals'][1]['identity_policies']=[]
    result=session.requalify(*changed)
    assert not result['reuse']['eligible'] and not result['model_policy_verified']

@pytest.mark.parametrize('helper,alternatives', [(False,1),(False,2),(True,1)])
@pytest.mark.parametrize('operation', ['iam:PutRolePolicy','application:Validate'])
def test_delay_changes_preserve_exact_uncached_verdict(helper,alternatives,operation):
    source=inputs(helper=helper,alternatives=alternatives,delay=1)
    cert=handcrafted_certificate(*source)
    session=ModelRequalificationSession(cert,*source,dependency_mode='physical_predicates')
    changed=deepcopy(source)
    timing=changed[2]['containment_timing']
    profile=timing if operation.startswith('iam:') else timing['recovery']
    profile['operation_delays'][operation]={'min_ticks':1,'max_ticks':2}
    candidate=deepcopy(cert)
    candidate['inputs_sha256']={k:canonical_sha256(v) for k,v in zip(('snapshot','contract','bounds'),changed)}
    expected=verify_strategy_certificate(candidate,*changed)
    actual=session.requalify(*changed)
    assert actual['status']==expected['status']
    assert actual['reuse']['eligible']
    assert actual['model_policy_verified']==expected['verified']

def test_cached_code_digest_still_detects_in_place_code_replacement(monkeypatch):
    from backend.validation.joint_recovery import _JointReference
    source=inputs(); cert=handcrafted_certificate(*source)
    session=ModelRequalificationSession(cert,*source)
    function=_JointReference.allowed
    original=function.__code__
    # Equivalent behavior with a new code object must still invalidate reuse.
    replacement=original.replace(co_consts=original.co_consts+('changed-code-marker',))
    monkeypatch.setattr(function,'__code__',replacement)
    result=session.requalify(*source)
    assert result['status']=='verified'
    assert not result['reuse']['eligible']

def test_unknown_compiled_dependency_changes_invalidate_reuse(monkeypatch):
    from backend.validation.certificates import _CertificateReference
    original=_CertificateReference.__init__
    changing={'value':1}
    def constructor(self,*args,**kwargs):
        original(self,*args,**kwargs)
        self.future_semantic_dependency=changing['value']
    monkeypatch.setattr(_CertificateReference,'__init__',constructor)
    source=inputs(); cert=handcrafted_certificate(*source)
    session=ModelRequalificationSession(cert,*source,dependency_mode='physical_predicates')
    assert session.requalify(*source)['reuse']['eligible']
    changing['value']=2
    result=session.requalify(*source)
    assert result['status']=='verified'
    assert not result['reuse']['eligible']

def test_unrepresentable_dependency_falls_back_without_resetting_clock(monkeypatch):
    from backend.validation.certificates import _CertificateReference
    original=_CertificateReference.__init__
    def constructor(self,*args,**kwargs):
        original(self,*args,**kwargs)
        self.future_semantic_dependency=object()
    monkeypatch.setattr(_CertificateReference,'__init__',constructor)
    source=inputs(); cert=handcrafted_certificate(*source)
    session=ModelRequalificationSession(cert,*source,dependency_mode='physical_predicates')
    assert session.baseline_result['status']=='verified'
    result=session.requalify(*source)
    assert result['status']=='verified'
    assert not result['reuse']['eligible']

@pytest.mark.parametrize('base_id',['single_direct','distinct_alternatives','recovery_helper','shared_held_delayed','shared_hidden_acquisition'])
def test_physical_predicates_do_not_read_excluded_transition_tables(monkeypatch,base_id):
    from backend.validation.requalification_cases import generated_requalification_cases
    from backend.validation.certificates import _construct_reference
    from dataclasses import replace
    case=next(c for c in generated_requalification_cases() if c['base_id']==base_id and c['change']=='unchanged')
    source=deepcopy(case['original_inputs']);source['bounds'].pop('strategy_certificate',None)
    model=_construct_reference(**source)
    kind=type(model);original=kind.__getattribute__
    excluded={'containment_delays','recovery_delays','restore_outcomes','validation_outcomes'}
    def guarded(self,name):
        if name in excluded: raise AssertionError('Physical predicate read excluded dependency: '+name)
        return original(self,name)
    monkeypatch.setattr(kind,'__getattribute__',guarded)
    frame=next(iter(model.root[3])).frame
    for state in range(4):
        changed=replace(frame,keys=tuple(state for _ in frame.keys))
        model.repairable(changed)
        model.safe(changed)
        model.durable_containment(changed)
