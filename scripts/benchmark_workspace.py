"""Bounded generated-data local API measurement, isolated from real workspaces."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fastapi.testclient import TestClient
from sqlalchemy import insert, text
from backend.app.config import Settings
from backend.app.main import create_app
from backend.app.database import Inventory, Job
from backend.tests.test_application import sign_in, import_and_contract


def run(records=10000, seconds=30):
    with tempfile.TemporaryDirectory(prefix='csx-workspace-benchmark-') as folder:
        root = Path(folder)
        settings = Settings(root, f'sqlite:///{root / "workspace.db"}', 'isolated-benchmark-secret-' * 2,
                            ('http://testserver',), embedded_worker=False, cloud_access_enabled=False)
        app = create_app(settings, worker_enabled=False)
        with TestClient(app) as client:
            user = sign_in(client)['user']['id']
            _, _, body = import_and_contract(client)
            with app.state.session_factory() as db:
                db.execute(insert(Inventory), [{'id': f'{n:036d}', 'name': f'Generated inventory {n}', 'account_id': '123456789012',
                    'regions': [], 'source': 'generated-benchmark-only', 'payload': {}, 'resource_count': 0, 'gap_count': 0,
                    'created_by': user, 'created_at': 1000 + n} for n in range(records)])
                db.execute(insert(Job), [{'id': f'{n:036d}', 'kind': 'analyze', 'status': 'succeeded', 'params': {},
                    'created_by': user, 'created_at': 1000 + n} for n in range(records)])
                db.commit()
                plan = [list(row) for row in db.execute(text('EXPLAIN QUERY PLAN SELECT id, created_at FROM inventories ORDER BY created_at DESC, id DESC LIMIT 51'))]
            ids, cursor = set(), None
            while True:
                response = client.get('/api/inventories', params={'limit': 500, **({'cursor': cursor} if cursor else {})})
                response.raise_for_status(); page = response.json()
                assert not any('payload' in row for row in page['items'])
                for row in page['items']:
                    assert row['id'] not in ids
                    ids.add(row['id'])
                cursor = page['next_cursor']
                if not cursor: break
            assert len(ids) == records + 1
            first_cursor = client.get('/api/jobs?limit=50').json()['next_cursor']
            paths = ['/api/overview', '/api/inventories?limit=50', '/api/inventories?limit=50&q=999',
                     '/api/jobs?limit=50&status=succeeded', '/api/contracts?limit=50']
            deadline = time.monotonic() + seconds
            def reader(worker):
                measurements, failures, writes = [], [], 0
                count = 0
                while time.monotonic() < deadline:
                    started = time.perf_counter()
                    if worker == 0 and count % 20 == 0:
                        response = client.post('/api/contracts', json={**body, 'name': f'Generated benchmark contract {count}'})
                        writes += 1
                    elif count % 7 == 0:
                        response = client.get('/api/jobs', params={'limit': 50, 'cursor': first_cursor})
                    else:
                        response = client.get(paths[(count + worker) % len(paths)])
                    measurements.append((time.perf_counter() - started) * 1000)
                    if response.status_code not in (200, 201): failures.append(response.status_code)
                    count += 1
                    time.sleep(.02)
                return measurements, failures, writes
            with ThreadPoolExecutor(max_workers=4) as pool:
                rows = list(pool.map(reader, range(4)))
            durations = sorted(x for values, _, _ in rows for x in values)
            failures = [x for _, errors, _ in rows for x in errors]
            p95 = durations[int(.95 * (len(durations) - 1))]
            return {'scope': 'Generated local SQLite TestClient concurrency, not network/hosted/provider qualification',
                'records_per_inventory_and_jobs': records, 'inventory_rows_traversed': len(ids), 'all_rows_reachable': True,
                'duration_seconds': seconds, 'concurrent_clients': 4, 'requests': len(durations),
                'contract_writes': sum(x[2] for x in rows), 'http_failures': failures,
                'latency_ms': {'median': statistics.median(durations), 'p95': p95, 'maximum': max(durations)},
                'acceptance': {'zero_http_failures': not failures, 'p95_under_500_ms': p95 < 500, 'complete_traversal': True},
                'query_plan': plan, 'source_sha256': {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in
                    ['backend/app/main.py', 'backend/app/database.py', 'scripts/benchmark_workspace.py']}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=30)
    parser.add_argument('--records', type=int, default=10000)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 600 or not 100 <= args.records <= 100000: parser.error('Use 1-600 seconds and 100-100000 records')
    result = run(args.records, args.seconds)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ['requests', 'latency_ms', 'acceptance']}))
    raise SystemExit(not all(result['acceptance'].values()))
