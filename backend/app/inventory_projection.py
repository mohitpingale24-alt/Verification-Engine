"""The read-only inventory representation shared with non-owners."""

from .data_collection.redact import redact_obj

_RESOURCE_FIELDS = ("id", "type", "name", "account_id", "region")
_CONFIGURATION = {
    "network_interface": ("name", "prefixes", "up", "loopback", "scope", "evidence_source"),
    "service": ("address", "port", "binding", "scope", "evidence_source"),
    "iam_role": ("arn",),
}


def _pick(record, keys):
    return {key: record[key] for key in keys if key in record}


def _rows(payload, name):
    value = payload.get(name)
    return (entry for entry in value if isinstance(entry, dict)) if isinstance(value, list) else ()


def shared_inventory_payload(payload):
    resources = []
    for original in _rows(payload, "resources"):
        resource = _pick(original, _RESOURCE_FIELDS)
        kind = resource.get("type")
        fields = _CONFIGURATION.get(kind, ()) if isinstance(kind, str) else ()
        properties = original.get("properties")
        if fields and isinstance(properties, dict):
            resource["properties"] = {
                key: value for key, value in _pick(properties, fields).items()
                if isinstance(value, (str, int, float, bool))
                or (key == "prefixes" and isinstance(value, list)
                    and all(isinstance(prefix, str) for prefix in value))
            }
        resources.append(resource)
    return redact_obj({
        **_pick(payload, ("account_id", "regions", "collected_at", "source")),
        "resources": resources,
        "principals": [_pick(row, ("arn", "account_id", "name")) for row in _rows(payload, "principals")],
        "relationships": [_pick(row, ("source", "target", "kind")) for row in _rows(payload, "relationships")],
        "gaps": [_pick(row, ("service", "operation", "message", "region", "resource_id"))
                 for row in _rows(payload, "gaps")],
    })
