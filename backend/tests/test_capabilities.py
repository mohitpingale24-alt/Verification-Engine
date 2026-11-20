from backend.app.schemas import Bounds, Resource
from backend.tests.test_application import workspace, sign_in


def test_capabilities_require_session_and_match_actual_validation(workspace):
    client, _, _ = workspace
    assert client.get('/api/capabilities').status_code == 401
    sign_in(client)
    data = client.get('/api/capabilities').json()
    assert data['version'] == 1
    assert data['resource_types'] == Resource.model_json_schema()['properties']['type']['enum']
    for name, field in data['bounds'].items():
        assert field == {k: v for k, v in Bounds.model_json_schema()['properties'][name].items()
                         if k in ('type', 'default', 'minimum', 'maximum')}
        assert getattr(Bounds(), name) == field['default']
    assert data['input_schemas']['Bounds'] == Bounds.model_json_schema()


def test_timing_capabilities_match_authoritative_schemas():
    from backend.app.capabilities import catalog
    from backend.app.schemas import ContainmentTiming, RecoveryTiming, DelayInterval
    schemas = catalog()['input_schemas']
    for model in (ContainmentTiming, RecoveryTiming, DelayInterval):
        assert schemas[model.__name__] == model.model_json_schema()
    assert schemas['ContainmentTiming']['properties']['tick_seconds']['exclusiveMinimum'] == 0
    assert 'default' not in schemas['ContainmentTiming']['properties']['tick_seconds']


def test_operation_catalog_matches_allowed_delay_keys():
    from typing import get_args
    import pytest
    from pydantic import TypeAdapter, ValidationError
    from backend.app.capabilities import catalog
    from backend.app.schemas import ContainmentOperation, RecoveryOperation, DelayInterval
    schemas = catalog()['input_schemas']
    for name, operation in [('ContainmentTiming', ContainmentOperation), ('RecoveryTiming', RecoveryOperation)]:
        choices = schemas[name]['properties']['operation_delays']['propertyNames']['enum']
        assert choices == list(get_args(operation))
        adapter = TypeAdapter(dict[operation, DelayInterval])
        for choice in choices:
            assert choice in adapter.validate_python({choice: {'min_ticks': 0, 'max_ticks': 1}})
        with pytest.raises(ValidationError):
            adapter.validate_python({'unsupported:Operation': {'min_ticks': 0, 'max_ticks': 1}})
