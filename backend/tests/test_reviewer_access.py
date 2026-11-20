import pytest
from fastapi.testclient import TestClient
from backend.tests.test_application import workspace, sign_in


def test_reviewer_can_read_but_cannot_mutate_any_shared_route(workspace):
    owner, app, _ = workspace
    sign_in(owner)
    result = owner.post('/api/team', json={'name': 'Reviewer', 'email': 'reader@example.test',
        'password': 'Reader secret passphrase 42', 'role': 'reviewer'})
    assert result.status_code == 201 and result.json()['role'] == 'reviewer'
    with TestClient(app) as reader:
        login = reader.post('/api/auth/login', json={'email': 'reader@example.test', 'password': 'Reader secret passphrase 42'})
        assert login.status_code == 200 and login.json()['user']['role'] == 'reviewer'
        reader.headers['X-CSRF-Token'] = login.json()['csrf_token']
        for path in ['/api/overview', '/api/inventories', '/api/contracts', '/api/analyses', '/api/jobs', '/api/evidence-sources']:
            assert reader.get(path).status_code == 200, path
        # Every current authenticated shared mutation, including routes added in
        # future, is exercised through the common dependency with an empty body.
        for route in app.routes:
            if not hasattr(route, 'methods') or not route.path.startswith('/api/'):
                continue
            if route.path.startswith('/api/auth/'):
                continue
            for method in route.methods & {'POST', 'PUT', 'PATCH', 'DELETE'}:
                path = route.path.replace('{record_id}', 'missing')
                response = reader.request(method, path, json={})
                assert response.status_code == 403, (method, path, response.text)
        changed = reader.post('/api/auth/password', json={'current_password': 'Reader secret passphrase 42',
            'new_password': 'Replacement reader passphrase 72'})
        assert changed.status_code == 204
        logged = reader.post('/api/auth/login', json={'email': 'reader@example.test', 'password': 'Replacement reader passphrase 72'})
        reader.headers['X-CSRF-Token'] = logged.json()['csrf_token']
        assert reader.post('/api/auth/logout').status_code == 204


def test_owner_cannot_create_unknown_or_owner_role(workspace):
    client, _, _ = workspace
    sign_in(client)
    for role in ['owner', 'admin', '', None]:
        assert client.post('/api/team', json={'name': 'Test', 'email': 'test@example.test',
            'password': 'Strong test passphrase 42', 'role': role}).status_code == 422


def test_database_rejects_unknown_role_and_preserves_reviewer_on_reset(workspace):
    from sqlalchemy.exc import IntegrityError
    from backend.app.database import User
    owner, app, _ = workspace
    sign_in(owner)
    created = owner.post('/api/team', json={'name': 'Reader', 'email': 'review@example.test',
        'password': 'Reader secret passphrase 42', 'role': 'reviewer'}).json()
    assert owner.post(f'/api/team/{created["id"]}/revoke').status_code == 204
    assert owner.post(f'/api/team/{created["id"]}/password', json={
        'new_password': 'New reader secret passphrase 52'}).status_code == 204
    with app.state.session_factory() as db:
        member = db.get(User, created['id'])
        assert member.role == 'reviewer'
        member.role = 'owner'
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
        assert db.get(User, created['id']).role == 'reviewer'
