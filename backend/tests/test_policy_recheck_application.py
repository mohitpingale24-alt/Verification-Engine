from copy import deepcopy
from backend.tests.test_application import workspace
from backend.tests.test_certificate_application import saved_assessment

def test_browser_json_number_roundtrip_preserves_original_clock(workspace):
    saved=saved_assessment(workspace); client,_,_=workspace
    path=f'/api/analyses/{saved["id"]}'
    original=client.get(path).json()
    inputs=client.get(path+'/certificate/bundle').json()['expected_inputs']
    timing=inputs['bounds']['containment_timing']
    assert type(timing['tick_seconds']) is float and timing['tick_seconds']==1.0
    # JSON.parse/stringify in the browser serializes integral numbers as 1,
    # including a downloaded Python 1.0. The elapsed-time scale is unchanged.
    timing['tick_seconds']=1
    response=client.post(path+'/certificate/recheck',json=inputs)
    assert response.status_code==200,response.text
    checked=response.json()
    assert checked['status']=='verified',checked
    assert checked['baseline_verification']['verified']
    assert checked['verification_bundle']['expected_inputs']==inputs
    assert checked['candidate_certificate']['inputs_sha256']['bounds']!=original['result']['strategy']['timed_model']['strategy_certificate']['certificate']['inputs_sha256']['bounds']
    assert not checked['execution_authorized'] and not checked['freshness_qualified']
    assert client.get(path).json()==original
    # A real duration change still invalidates the old schedule.
    timing['tick_seconds']=1.5
    assert client.post(path+'/certificate/recheck',json=inputs).json()['status']=='reanalysis_required'

def test_recheck_saved_baseline_never_mutates_assessment(workspace):
    saved=saved_assessment(workspace); client,_,_=workspace
    path=f'/api/analyses/{saved["id"]}'
    original=client.get(path).json()
    inputs=client.get(path+'/certificate/bundle').json()['expected_inputs']
    inputs['contract']['name']='Hypothetical rename'
    response=client.post(path+'/certificate/recheck',json=inputs)
    assert response.status_code==200,response.text
    result=response.json()
    assert result['status']=='verified'
    assert not result['execution_authorized'] and not result['freshness_qualified']
    assert client.get(path).json()==original
    changed=deepcopy(inputs)
    changed['bounds']['containment_timing']['recovery']['validation_outcomes']=['passed','failed']
    changed['dependency_mode']='physical_predicates'
    result=client.post(path+'/certificate/recheck',json=changed).json()
    assert result['status']=='invalid' and result['candidate_certificate'] is None
    assert client.get(path).json()==original
    inputs['snapshot']['collected_at']='2026-11-03T00:00:00+00:00'
    assert client.post(path+'/certificate/recheck',json=inputs).json()['status']=='reanalysis_required'
    assert client.post(path+'/certificate/recheck',json={**inputs,'verified':True}).status_code==422

def test_recheck_requires_authentication(workspace):
    client,_,_=workspace
    assert client.post('/api/analyses/missing/certificate/recheck',json={'snapshot':{},'contract':{},'bounds':{}}).status_code in (401,403)

def test_complete_recheck_bundle_passes_offline_verifier(workspace,tmp_path):
    import json,subprocess,sys
    from pathlib import Path
    saved=saved_assessment(workspace);client,_,_=workspace
    path=f'/api/analyses/{saved["id"]}/certificate'
    updated=client.get(path+'/bundle').json()['expected_inputs']
    updated['contract']['name']='Portable hypothetical model'
    checked=client.post(path+'/recheck',json=updated).json()
    bundle=checked['verification_bundle']
    assert bundle['expected_inputs']==updated
    source=tmp_path/'bundle.json';source.write_text(json.dumps(bundle))
    process=subprocess.run([sys.executable,str(Path(__file__).resolve().parents[2]/'scripts/verify_strategy_certificate.py'),'--bundle',str(source)],capture_output=True,text=True,timeout=15)
    assert process.returncode==0,process.stderr
    assert json.loads(process.stdout)['status']=='verified'
    updated['bounds']['containment_timing']['recovery']['validation_outcomes']=['failed']
    rejected=client.post(path+'/recheck',json=updated).json()
    assert rejected['status']=='invalid' and 'verification_bundle' not in rejected
