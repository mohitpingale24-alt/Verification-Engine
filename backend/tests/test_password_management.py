from fastapi.testclient import TestClient
from backend.tests.test_application import workspace, sign_in


def test_change_password_ends_sessions_and_requires_old_password(workspace):
    client, app, _ = workspace
    sign_in(client)
    old = 'Strong test passphrase 42'
    new = 'New unique password for owner 52'
    with TestClient(app) as other:
        assert other.post('/api/auth/login', json={'email': 'admin@example.test', 'password': old}).status_code == 200
        assert client.post('/api/auth/password', json={'current_password': 'wrong', 'new_password': new}).status_code == 403
        assert client.post('/api/auth/password', json={'current_password': old, 'new_password': old}).status_code == 422
        assert client.post('/api/auth/password', json={'current_password': old, 'new_password': new}).status_code == 204
        assert other.get('/api/inventories').status_code == 401
        assert client.get('/api/auth/session').json()['authenticated'] is False
        assert client.post('/api/auth/login', json={'email': 'admin@example.test', 'password': old}).status_code == 401
        assert client.post('/api/auth/login', json={'email': 'admin@example.test', 'password': new}).status_code == 200


def test_owner_restores_revoked_member_without_changing_identity(workspace):
    owner, app, _ = workspace
    identity = sign_in(owner)['user']['id']
    created = owner.post('/api/team', json={'name': 'Person', 'email': 'person@example.test', 'password': 'Initial password for person 42'}).json()
    path = f'/api/team/{created["id"]}/password'
    with TestClient(app) as member:
        login = member.post('/api/auth/login', json={'email': created['email'], 'password': 'Initial password for person 42'}).json()
        member.headers['X-CSRF-Token'] = login['csrf_token']
        assert member.post(path, json={'new_password': 'Another password for person 72'}).status_code == 403
        assert owner.post(f'/api/team/{identity}/password', json={'new_password': 'Another password for person 72'}).status_code == 409
        assert owner.post(f'/api/team/{created["id"]}/revoke').status_code == 204
        assert owner.post(path, json={'new_password': 'Replacement password for person 82'}).status_code == 204
        assert member.get('/api/inventories').status_code == 401
        restored = member.post('/api/auth/login', json={'email': created['email'], 'password': 'Replacement password for person 82'})
        assert restored.status_code == 200 and restored.json()['user']['id'] == created['id']
        assert owner.post(path, json={'new_password': 'short'}).status_code == 422
        token = owner.headers.pop('X-CSRF-Token')
        assert owner.post(path, json={'new_password': 'Replacement password for person 82'}).status_code == 403
        owner.headers['X-CSRF-Token'] = token
