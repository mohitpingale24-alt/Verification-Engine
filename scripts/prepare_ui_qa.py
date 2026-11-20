"""Prepare generated fixtures only in a NEW explicitly isolated UI QA directory."""
from pathlib import Path
import argparse, json, os, sys
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root))
p=argparse.ArgumentParser();p.add_argument('--output-dir',type=Path,required=True);args=p.parse_args()
d=args.output_dir.resolve()
if d == root/'runtime' or (root/'runtime') in d.parents: raise SystemExit('Use a separate temporary QA directory')
d.mkdir(parents=True,exist_ok=False)
os.environ.update(CSX_DATA_DIR=str(d),CSX_CLOUD_ACCESS_ENABLED='false',CSX_EMBEDDED_WORKER='false',CSX_ALLOWED_ORIGINS='http://127.0.0.1:18030')
from fastapi.testclient import TestClient
from backend.app.main import app
from backend.app.database import Analysis
from backend.app.engine import analyze_inventory
from backend.validation.joint_recovery import _joint_fixture
snapshot,contract,bounds=_joint_fixture(2,False)
for resource in snapshot['resources']: resource.setdefault('name',resource['type']+' generated QA')
for principal in snapshot['principals']: principal.setdefault('name',principal['arn'].split('/')[-1]+' generated QA')
bounds['strategy_certificate']=True
bounds['containment_timing']['recovery_containment']='strategy_specific'
bounds['containment_timing']['observation_lag_ticks']=1
bounds['containment_timing']['recovery']['deadline_ticks']=12
with TestClient(app,base_url='http://127.0.0.1:18030',headers={'origin':'http://127.0.0.1:18030'}) as c:
    a=c.post('/api/auth/setup',json={'name':'Generated UI QA','email':'ui-qa@example.test','password':'UI test password only 2026'});assert a.status_code==201,a.text
    a=a.json();c.headers['X-CSRF-Token']=a['csrf_token']
    r=c.post('/api/inventories/import',json={'name':'Generated local QA inventory','payload':snapshot});assert r.status_code==201,r.text
    inventory=r.json();snapshot=inventory['payload']
    contract.update(name='Generated complete recovery contract',snapshot_id=inventory['id'])
    r=c.post('/api/contracts',json=contract);assert r.status_code==201,r.text
    good=r.json();contract={k:v for k,v in good.items() if k not in ('id','version','created_at','updated_at')}
    contract['name']='Generated missing-operation-principal contract'
    contract['required_operations']=[{'principal_arn':'arn:aws:iam::111122223333:role/missing-ui-qa-role','action':'ec2:DescribeVolumes','resource_arn':'*','context':{}}]
    r=c.post('/api/contracts',json=contract);assert r.status_code==201,r.text
    missing=r.json()
    contract={k:v for k,v in good.items() if k not in ('id','version','created_at','updated_at')}
    result=analyze_inventory(snapshot,contract,bounds)
    capture=result['strategy']['timed_model']['strategy_certificate'];assert capture['status']=='available',capture
    with app.state.session_factory() as db:
        row=Analysis(contract_id=good['id'],snapshot_id=inventory['id'],contract_version=good['version'],contract_snapshot=contract,bounds=bounds,status=result['status'],result=result,summary=result['summary'],coverage=result['coverage'],finding_count=len(result['findings']),created_by=a['user']['id'])
        db.add(row);db.commit();analysis_id=row.id
    (d/'inventory.json').write_text(json.dumps(snapshot,indent=2))
    manifest={'scope':'Generated local UI fixtures only, no cloud observations','inventory_id':inventory['id'],'complete_contract_id':good['id'],'missing_contract_id':missing['id'],'analysis_id':analysis_id,'policy_nodes':capture['node_count'],'policy_edges':capture['edge_count']}
    (d/'fixture-manifest.json').write_text(json.dumps(manifest,indent=2))
    print(json.dumps(manifest))
