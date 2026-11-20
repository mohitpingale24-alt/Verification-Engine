"""Measure summary projection with generated data in a disposable SQLite DB."""
import argparse
import gc
import hashlib
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
import tracemalloc
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import select
from sqlalchemy.orm import undefer
from backend.app.database import Analysis, Inventory, Job, RecoveryContract, User, make_database, migrate_database
from backend.app.main import analysis_view, job_view, collection_page


def run(rows=1001, payload_bytes=65536, repeats=5):
    with tempfile.TemporaryDirectory(prefix='csx-summary-benchmark-') as directory:
        url = 'sqlite:///' + str(Path(directory) / 'test.db')
        migrate_database(url)
        engine, factory = make_database(url)
        try:
            payload = {'generated_test_padding': 'x' * payload_bytes}
            with factory() as db:
                db.add(User(id='user', email='generated@example.test', name='Generated fixture', password_hash='not a login'))
                db.flush()
                db.add(Inventory(id='inventory', name='Generated fixture', account_id='test', regions=[], source='test', payload={}, created_by='user'))
                db.flush()
                db.add(RecoveryContract(id='contract', name='Generated fixture', snapshot_id='inventory', body={}, created_by='user'))
                db.flush()
                for i in range(rows):
                    db.add(Analysis(id=f'a-{i}', contract_id='contract', snapshot_id='inventory', contract_version=1,
                        contract_snapshot=payload, bounds=payload, status='unknown', result={}, coverage=[payload], created_by='user', created_at=i))
                    db.add(Job(id=f'j-{i}', kind='evidence_review', status='succeeded', params={**payload, 'analysis_id':f'a-{i}'}, created_by='user', created_at=i))
                db.commit()
            measurements = {}
            for model, view, fields in [(Analysis, analysis_view, [Analysis.contract_snapshot, Analysis.bounds, Analysis.coverage]),
                                         (Job, job_view, [Job.params])]:
                variants, outputs = {}, {}
                for name, eager in [('summary_projection',False), ('eager_input_control',True)]:
                    samples = []
                    for _ in range(repeats):
                        gc.collect(); tracemalloc.start(); start = time.perf_counter()
                        with factory() as db:
                            query = select(model).order_by(model.created_at.desc(),model.id.desc()).limit(50)
                            if eager: query = query.options(*(undefer(field) for field in fields))
                            result = [view(row) for row in db.scalars(query)]
                        elapsed = time.perf_counter() - start
                        _, peak = tracemalloc.get_traced_memory(); tracemalloc.stop()
                        samples.append({'seconds':elapsed, 'peak_python_bytes':peak})
                    outputs[name] = result
                    variants[name] = {'samples':samples, 'median_seconds':statistics.median(s['seconds']for s in samples),
                        'median_peak_python_bytes':statistics.median(s['peak_python_bytes']for s in samples)}
                assert outputs['summary_projection'] == outputs['eager_input_control']
                reached, cursor = set(), None
                while True:
                    with factory() as db: page = collection_page(db,model,view,50,cursor)
                    for row in page['items']:
                        assert row['id'] not in reached
                        reached.add(row['id'])
                    cursor = page['next_cursor']
                    if not cursor: break
                assert len(reached) == rows
                measurements[model.__tablename__] = {'variants':variants,'summary_outputs_equal':True,'reachable_rows':len(reached)}
            return {'schema_version':1,'rows_per_table':rows,'padding_bytes_per_field':payload_bytes,'repeats':repeats,
                    'generated_only':True,'normal_workspace_accessed':False,'measurements':measurements,
                    'limits':'Local SQLite warm-process summary query microbenchmark, not throughput, PostgreSQL, or production qualification',
                    'source_sha256':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in
                        [Path('backend/app/database.py'),Path('backend/app/main.py'),Path('scripts/benchmark_summary_queries.py')]}}
        finally:
            engine.dispose()


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report=run()
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({name:{'reachable_rows':item['reachable_rows'], 'equal':item['summary_outputs_equal'],
        'variants':{key:{k:v for k,v in variant.items()if k!='samples'} for key,variant in item['variants'].items()}}
        for name,item in report['measurements'].items()},indent=2))
