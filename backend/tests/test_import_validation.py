from copy import deepcopy

import pytest
from sqlalchemy import func, select

from backend.app.database import Audit, Inventory, Job
from backend.app.import_validation import validate_import
from backend.app.schemas import ImportInventory, InventoryPayload
from backend.tests.test_application import workspace, sign_in
from backend.tests.test_engine import configuration


def draft():
    snapshot, _ = configuration()
    for item in snapshot["resources"]:
        item["name"] = item["id"]
    for item in snapshot["principals"]:
        item["name"] = item["arn"]
    return {"name": "Local evidence", "payload": snapshot}


def test_preflight_requires_session_csrf_and_has_no_saved_side_effects(workspace):
    client, app, _ = workspace
    assert client.post('/api/inventories/validate', json=draft()).status_code == 401
    sign_in(client)
    def counts():
        with app.state.session_factory() as db:
            return [db.scalar(select(func.count()).select_from(model)) for model in (Inventory, Audit, Job)]
    before = counts()
    token = client.headers.pop('X-CSRF-Token')
    assert client.post('/api/inventories/validate', json=draft()).status_code == 403
    client.headers['X-CSRF-Token'] = token
    result = client.post('/api/inventories/validate', json=draft())
    assert result.status_code == 200 and result.json()['valid'] is True
    assert result.json()['summary']['resources'] == len(draft()['payload']['resources'])
    assert counts() == before
    assert client.post('/api/inventories/import', json=draft()).status_code == 201


@pytest.mark.parametrize('case', ['missing', 'duplicates', 'timezone', 'extra', 'root'])
def test_preflight_and_save_reject_the_same_invalid_inputs(workspace, case):
    client, _, _ = workspace
    sign_in(client)
    value = draft()
    if case == 'missing':
        del value['payload']['account_id']
    elif case == 'duplicates':
        value['payload']['resources'].append(deepcopy(value['payload']['resources'][0]))
    elif case == 'timezone':
        value['payload']['collected_at'] = '2026-10-25T12:00:00'
    elif case == 'extra':
        value['payload']['unrecognized'] = 'sensitive-do-not-echo'
    else:
        value = []
    response = client.post('/api/inventories/validate', json=value)
    assert response.status_code == 200
    result = response.json()
    assert result['valid'] is False and result['errors'] and result['summary'] is None
    assert 'sensitive-do-not-echo' not in response.text
    assert client.post('/api/inventories/import', json=value).status_code == 422


def test_empty_inventory_is_shape_valid_without_security_or_completeness_claim():
    value = draft()
    for key in ('resources', 'principals', 'relationships', 'gaps'):
        value['payload'][key] = []
    result = validate_import(value)
    assert result['valid'] and result['summary'] == dict.fromkeys(('resources', 'principals', 'relationships', 'gaps'), 0)
    assert 'structure only' in result['scope'] and 'does not verify' in result['scope']


def test_diagnostic_limit_discloses_total_and_does_not_echo_input():
    value = draft()
    value['payload']['resources'] = [{'id': 'secret-input'} for _ in range(101)]
    result = validate_import(value)
    assert len(result['errors']) == 100 and result['error_count'] > 100
    assert 'secret-input' not in str(result)


def test_published_inventory_schemas_match_actual_import_contract(workspace):
    client, _, _ = workspace
    sign_in(client)
    schemas = client.get('/api/capabilities').json()['input_schemas']
    for model in (InventoryPayload, ImportInventory):
        assert schemas[model.__name__] == model.model_json_schema()
