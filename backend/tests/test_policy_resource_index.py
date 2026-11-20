"""ARN lookup equivalence for immutable per-state authorization views."""
from copy import deepcopy

from backend.app.engine.policy import Authorizer
from backend.tests.test_engine import configuration, RESTORE, KEY


def test_alias_lookup_preserves_first_resource_and_explicit_id_precedence():
    snapshot, _ = configuration()
    key = snapshot["resources"][1]
    alias = key["id"]
    first = deepcopy(key)
    first["id"] = "first-inventory-key"
    first["properties"]["arn"] = alias
    second = deepcopy(first)
    second["id"] = "second-inventory-key"
    second["properties"]["key_policy_complete"] = False
    resources = {first["id"]: first, second["id"]: second}
    auth = Authorizer({p["arn"]: p for p in snapshot["principals"]}, resources)
    assert auth.authorize(RESTORE, "kms:Decrypt", alias).value == "allow"
    assert auth.authorize(RESTORE, "kms:Decrypt", alias, resource_id=second["id"]).value == "unknown"
    # A directly identified resource still takes precedence over any alias.
    resources = {alias: second, first["id"]: first}
    auth = Authorizer({p["arn"]: p for p in snapshot["principals"]}, resources)
    assert auth.authorize(RESTORE, "kms:Decrypt", alias).value == "unknown"


def test_missing_alias_stays_unknown_and_lookup_does_not_mutate_inputs():
    snapshot, _ = configuration()
    original = deepcopy(snapshot)
    auth = Authorizer({p["arn"]: p for p in snapshot["principals"]},
                      {r["id"]: r for r in snapshot["resources"]})
    missing = KEY + "-uncollected"
    assert auth.authorize(RESTORE, "kms:Decrypt", missing).value == "unknown"
    assert auth.authorize(RESTORE, "kms:Decrypt", KEY).value == "allow"
    assert snapshot == original
