"""Predeclared transition-change stress cases; generated, not external data."""
from copy import deepcopy
from .requalification_cases import generated_requalification_cases
from .certificates import canonical_sha256

def generated_extended_cases():
    bases={c['base_id']:c for c in generated_requalification_cases() if c['change']=='unchanged'}
    for base in bases.values():
        for lag in (0,1):
            for delay in (1,2,3):
                for failing in (False,True):
                    case=deepcopy(base)
                    case.update(id=f"{base['base_id']}__lag{lag}_delay{delay}_failure{int(failing)}",category='semantic',
                                change='composed_transition_change',split='prospective_generated',
                                purpose='Compose delayed containment, validation, stale observation and optional failed restoration.')
                    timing=case['updated_inputs']['bounds']['containment_timing']
                    timing['observation_lag_ticks']=lag
                    timing['operation_delays']['iam:PutRolePolicy']={'min_ticks':0,'max_ticks':delay}
                    timing['recovery']['operation_delays']['application:Validate']={'min_ticks':1,'max_ticks':delay}
                    if failing: timing['recovery']['restore_outcomes']=['COMPLETED','FAILED']
                    yield case

def extended_manifest():
    cases=list(generated_extended_cases())
    return {'version':'1.0.0','case_count':len(cases),'case_manifest_sha256':canonical_sha256(cases),
            'scope':'New compositions of existing generated structural families; not externally unseen data'}
