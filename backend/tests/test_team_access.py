from fastapi.testclient import TestClient
from sqlalchemy import select
from backend.app import auth
from backend.app.database import User, LoginSession, Audit
from backend.tests.test_application import workspace, sign_in


def test_owner_can_create_collaborator_and_revoke_sessions_preserving_history(workspace):
    owner, app, _ = workspace
    identity = sign_in(owner)
    body = {'name': 'Collaborator', 'email': 'member@example.test', 'password': 'Unique collaborator password 42'}
    created = owner.post('/api/team', json=body)
    assert created.status_code == 201
    member_id = created.json()['id']
    assert 'password' not in created.text
    assert owner.post('/api/team', json=body).status_code == 409
    with TestClient(app) as member:
        login = member.post('/api/auth/login', json={k: body[k] for k in ('email', 'password')})
        assert login.status_code == 200
        member.headers['X-CSRF-Token'] = login.json()['csrf_token']
        assert member.get('/api/team/access').json() == {'can_manage_team': False}
        assert member.get('/api/inventories').status_code == 200
        assert member.get('/api/team').status_code == 403
        assert member.post('/api/team', json=body).status_code == 403
        assert member.post(f'/api/team/{identity["user"]["id"]}/revoke').status_code == 403
        assert owner.post(f'/api/team/{identity["user"]["id"]}/revoke').status_code == 409
        assert owner.post(f'/api/team/{member_id}/revoke').status_code == 204
        assert member.get('/api/inventories').status_code == 401
        assert member.post('/api/auth/login', json={k: body[k] for k in ('email', 'password')}).status_code == 401
    with app.state.session_factory() as db:
        assert db.get(User, member_id).password_hash == auth.REVOKED_PASSWORD
        assert list(db.scalars(select(LoginSession).where(LoginSession.user_id == member_id))) == []
        assert db.scalar(select(Audit).where(Audit.action == 'team.member.revoked')).target_id == member_id
    listing = owner.get('/api/team?limit=1').json()
    assert listing['has_more'] and listing['next_cursor']
    assert 'password_hash' not in str(listing)


def test_team_requires_auth_csrf_and_strict_inputs(workspace):
    client, _, _ = workspace
    assert client.get('/api/team').status_code == 401
    sign_in(client)
    body = {'name': 'New member', 'email': 'new@example.test', 'password': 'Unique member password 42'}
    csrf = client.headers.pop('X-CSRF-Token')
    assert client.post('/api/team', json=body).status_code == 403
    client.headers['X-CSRF-Token'] = csrf
    assert client.post('/api/team', json={**body, 'role': 'owner'}).status_code == 422
    assert client.post('/api/team', json={**body, 'password': 'short'}).status_code == 422
    assert client.post('/api/team/missing/revoke').status_code == 404
