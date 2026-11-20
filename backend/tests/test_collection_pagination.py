"""Real database pages beyond the old cap, with ties and concurrent changes."""
import base64
import json

import pytest
from sqlalchemy import select

from backend.app.database import Inventory, Job, Audit
from backend.tests.test_application import workspace, sign_in, import_and_contract


def test_all_collections_expose_validated_pages_and_require_auth(workspace):
    client, _, _ = workspace
    for endpoint in ('inventories', 'contracts', 'jobs', 'analyses', 'audit'):
        assert client.get('/api/' + endpoint).status_code == 401
    sign_in(client)
    import_and_contract(client)
    for endpoint in ('inventories', 'contracts', 'jobs', 'analyses', 'audit'):
        page = client.get('/api/' + endpoint).json()
        assert 'next_cursor' in page and page['has_more'] is False
        for query in ('limit=0', 'limit=501', 'cursor=broken!', 'cursor=' + 'a' * 1025):
            assert client.get('/api/' + endpoint + '?' + query).status_code == 422


def test_inventory_pagination_retains_all_records_with_ties_and_deleted_cursor(workspace):
    client, app, _ = workspace
    user = sign_in(client)['user']['id']
    with app.state.session_factory() as db:
        db.add_all(Inventory(id=f'{index:036d}', name=f'Imported {index}', account_id='123456789012',
                            regions=[], source='import', payload={}, created_by=user,
                            created_at=1000) for index in range(415))
        db.commit()
    first = client.get('/api/inventories?limit=200').json()
    assert len(first['items']) == 200 and first['has_more']
    seen = [row['id'] for row in first['items']]
    cursor = first['next_cursor']
    # A cursor need not reference a surviving row; newer insertions don't shift
    # creation-order pages. They appear on the next refreshed traversal.
    with app.state.session_factory() as db:
        db.delete(db.get(Inventory, seen[-1]))
        db.add(Inventory(id='new', name='New import', account_id='123456789012', regions=[],
                         source='import', payload={}, created_by=user, created_at=1001))
        db.commit()
    while cursor:
        page = client.get('/api/inventories', params={'cursor': cursor, 'limit': 73}).json()
        seen.extend(row['id'] for row in page['items'])
        cursor = page['next_cursor']
    assert len(seen) == len(set(seen)) == 415
    assert set(seen) == {f'{index:036d}' for index in range(415)}
    assert client.get('/api/inventories?limit=1').json()['items'][0]['id'] == 'new'
    assert client.get('/api/jobs', params={'cursor': first['next_cursor']}).status_code == 422


@pytest.mark.parametrize('payload', [ ['inventories', float('nan'), 'id'], ['inventories', True, 'id'],
                                     ['inventories', 1, {}], ['inventories', 1], {'unexpected': 1} ])
def test_malformed_cursor_returns_validation_error(workspace, payload):
    client, _, _ = workspace
    sign_in(client)
    cursor = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
    assert client.get('/api/inventories', params={'cursor': cursor}).status_code == 422


def test_server_search_crosses_pages_and_binds_cursor_to_filter(workspace):
    client, app, _ = workspace
    user = sign_in(client)['user']['id']
    with app.state.session_factory() as db:
        db.add_all(Inventory(id=f'{index:036d}', name=('Needle_' if index % 2 else 'Other') + str(index),
                            account_id='123456789012', regions=[], source='import', payload={},
                            created_by=user, created_at=1000) for index in range(240))
        db.commit()
    first = client.get('/api/inventories', params={'q': 'needle_', 'limit': 7}).json()
    seen = [x['id'] for x in first['items']]
    cursor = first['next_cursor']
    assert client.get('/api/inventories', params={'q': 'other', 'cursor': cursor}).status_code == 422
    assert client.get('/api/inventories', params={'cursor': cursor}).status_code == 422
    while cursor:
        response = client.get('/api/inventories', params={'q': 'needle_', 'limit': 19, 'cursor': cursor})
        assert response.status_code == 200
        page = response.json()
        seen += [x['id'] for x in page['items']]
        cursor = page['next_cursor']
    assert len(seen) == len(set(seen)) == 120
    assert all(int(identity) % 2 for identity in seen)
    # Percent and underscore are literal search characters, not SQL wildcards.
    assert client.get('/api/inventories', params={'q': '%'}).json()['items'] == []
    assert client.get('/api/inventories', params={'q': '_'}).json()['has_more'] is False
    assert client.get('/api/inventories', params={'q': 'x' * 201}).status_code == 422


def test_contract_workload_search_and_job_status_filters(workspace):
    client, app, _ = workspace
    user = sign_in(client)['user']['id']
    _, contract, body = import_and_contract(client)
    assert client.get('/api/contracts', params={'q': body['workload_id']}).json()['items'][0]['id'] == contract['id']
    with app.state.session_factory() as db:
        db.add_all(Job(id=f'job-{i}', kind='analyze', status=status, params={}, created_by=user,
                       created_at=i) for i, status in enumerate(['queued', 'succeeded', 'queued']))
        db.commit()
    first = client.get('/api/jobs', params={'status': 'queued', 'limit': 1}).json()
    assert first['items'][0]['status'] == 'queued' and first['has_more']
    assert client.get('/api/jobs', params={'status': 'succeeded', 'cursor': first['next_cursor']}).status_code == 422
    assert len(client.get('/api/jobs', params={'status': 'queued'}).json()['items']) == 2
    assert client.get('/api/jobs', params={'q': "' OR 1=1 --"}).json()['items'] == []
