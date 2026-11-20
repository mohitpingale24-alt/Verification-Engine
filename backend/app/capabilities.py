"""Publish validated input capabilities from the authoritative API schemas."""
from .schemas import Bounds, Resource, ContractBody, ContainmentTiming, RecoveryTiming, DelayInterval, Validation, InventoryPayload, ImportInventory


def catalog():
    schemas = {model.__name__: model.model_json_schema() for model in
               (Bounds, Resource, ContractBody, ContainmentTiming, RecoveryTiming, DelayInterval, Validation, InventoryPayload, ImportInventory)}
    return {'version': 1, 'bounds': {name: {key: value for key, value in field.items()
            if key in ('type', 'default', 'minimum', 'maximum')} for name, field in
            schemas['Bounds']['properties'].items() if field.get('type') == 'integer'},
            'resource_types': schemas['Resource']['properties']['type']['enum'],
            'input_schemas': schemas,
            'scope': 'Supported input declarations and limits, not evidence of provider conformance'}
