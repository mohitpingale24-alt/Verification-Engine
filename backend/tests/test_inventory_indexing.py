"""Input-driven index equivalence; these fixtures never enter the application DB."""
from copy import deepcopy
from datetime import datetime, timezone
from types import MappingProxyType

import pytest

from backend.app.engine.inventory import Inventory


def scan_related(relationships, source, kind):
    """Pre-index semantics, evaluated against the supplied raw observation."""
    return [row["target"] for row in relationships
            if isinstance(row, dict) and row.get("source") == source
            and row.get("kind") == kind and row.get("target")]


def resource(identity, resource_type, **properties):
    return {"id": identity, "type": resource_type, "properties": properties}


def test_relationship_lookup_preserves_order_duplicates_and_malformed_targets():
    relationships = [
        {"source": "rp", "kind": "encrypted_by", "target": "key-z", "unknown": "retained"},
        None, "not an edge", 17,
        {"source": "rp", "kind": "encrypted_by", "target": "key-a"},
        {"source": "rp", "kind": "encrypted_by", "target": "key-z"},
        {"source": "rp", "kind": "encrypted_by", "target": ""},
        {"source": "rp", "kind": "encrypted_by", "target": 0},
        {"source": "rp", "kind": "encrypted_by", "target": None},
        {"source": "rp", "kind": "encrypted_by", "target": []},
        {"source": "rp", "kind": "encrypted_by", "target": ["malformed target"]},
        {"source": "rp", "kind": "encrypted_by", "target": {"unrecognized": True}},
        {"source": "rp", "kind": "stored_in", "target": "vault"},
        {"source": "other", "kind": "encrypted_by", "target": "other-key"},
        {"source": ["rp"], "kind": "encrypted_by", "target": "list-source"},
        {"source": "rp", "kind": {"kind": "encrypted_by"}, "target": "dict-kind"},
        {"target": "missing-identifiers"},
    ]
    snapshot = {"relationships": relationships}
    before = deepcopy(snapshot)
    inventory = Inventory(snapshot)
    for source, kind in [("rp", "encrypted_by"), ("rp", "stored_in"),
                         ("other", "encrypted_by"), ("absent", "encrypted_by"),
                         (["rp"], "encrypted_by"), ("rp", {"kind": "encrypted_by"}),
                         (None, None)]:
        assert inventory.related(source, kind) == scan_related(relationships, source, kind)
    assert inventory.relationships[0]["unknown"] == "retained"
    assert snapshot == before


def test_lookup_outputs_and_index_container_cannot_corrupt_later_queries():
    inventory = Inventory({"relationships": [
        {"source": "rp", "kind": "encrypted_by", "target": "key"},
        {"source": "rp", "kind": "encrypted_by", "target": "key"},
    ]})
    first = inventory.related("rp", "encrypted_by")
    first.append("caller-local")
    first.reverse()
    assert inventory.related("rp", "encrypted_by") == ["key", "key"]
    assert isinstance(inventory._relationships_by_source_kind, MappingProxyType)
    with pytest.raises(TypeError):
        inventory._relationships_by_source_kind[("rp", "encrypted_by")] = ("replacement",)
    with pytest.raises(TypeError):
        inventory.relationships[0]["target"] = "replacement"


def test_relationship_observation_is_snapshotted_and_new_inventory_reindexes_new_input():
    snapshot = {"relationships": [{"source": "rp", "kind": "encrypted_by", "target": "key-a"}]}
    observed = Inventory(snapshot)
    snapshot["relationships"][0]["target"] = "key-b"
    snapshot["relationships"].append({"source": "rp", "kind": "encrypted_by", "target": "key-c"})
    assert observed.related("rp", "encrypted_by") == ["key-a"]
    assert Inventory(snapshot).related("rp", "encrypted_by") == ["key-b", "key-c"]


@pytest.mark.parametrize("wrapped", [False, True])
def test_backup_key_union_preserves_aliases_unknown_ids_and_specific_metadata_only(wrapped):
    snapshot = {
        "resources": [
            resource("rp", "recovery_point", arn="backup-arn", required_key_ids=["metadata-key"],
                     kms_key_id="underlying-key-id", EncryptionKeyArn="vault-encryption-arn"),
            resource("key-observed", "kms_key", arn="observed-key-arn"),
            resource("key-underlying", "kms_key", arn="underlying-key-arn", key_id="underlying-key-id"),
            resource("key-vault", "kms_key", arn="vault-encryption-arn"),
            resource("snapshot", "ebs_snapshot"),
        ],
        "relationships": [
            {"source": "rp", "kind": "encrypted_by", "target": "key-observed"},
            {"source": "rp", "kind": "encrypted_by", "target": "key-observed"},
            {"source": "rp", "kind": "depends_on", "target": "snapshot"},
            {"source": "rp", "kind": "depends_on", "target": "uncollected-dependency"},
            {"source": "snapshot", "kind": "encrypted_by", "target": "uncollected-key"},
            {"source": "uncollected-dependency", "kind": "encrypted_by", "target": "key-observed"},
        ],
    }
    before = deepcopy(snapshot)
    required = ["explicit-key", "explicit-key", "underlying-key-id"]
    inventory = Inventory({"payload": snapshot} if wrapped else snapshot)
    assert inventory.backup_keys("backup-arn", required) == sorted([
        "explicit-key", "key-observed", "key-underlying", "metadata-key",
        "uncollected-key", "underlying-key-id",
    ])
    assert "key-vault" not in inventory.backup_keys("rp", [])
    result = inventory.backup_keys("rp", [])
    result.append("caller-local")
    assert "caller-local" not in inventory.backup_keys("rp", [])
    assert required == ["explicit-key", "explicit-key", "underlying-key-id"]
    assert snapshot == before


def test_uncollected_backup_retains_required_ids_without_invented_normalization():
    required = ["missing-key", "missing-key", "key-alias"]
    inventory = Inventory({"resources": [resource("key", "kms_key", key_id="key-alias")]})
    result = inventory.backup_keys("not-collected", required)
    assert result == required
    assert result is not required
    result.append("local")
    assert inventory.backup_keys("not-collected", required) == required


@pytest.mark.parametrize("recovery_point_first", [True, False])
def test_shared_backup_snapshot_arn_keeps_generic_and_type_specific_resolution(recovery_point_first):
    backup = resource("rp", "recovery_point", arn="shared-arn", vault_id="rp-vault")
    snapshot = resource("snapshot", "ebs_snapshot", arn="shared-arn", vault_id="snapshot-vault")
    ordered = [backup, snapshot] if recovery_point_first else [snapshot, backup]
    inventory = Inventory({
        "resources": ordered + [resource("rp-vault", "backup_vault"), resource("snapshot-vault", "backup_vault")],
        "relationships": [
            {"source": "rp", "kind": "encrypted_by", "target": "backup-key"},
            {"source": "snapshot", "kind": "encrypted_by", "target": "snapshot-key"},
        ],
    })
    assert inventory.get("shared-arn")["id"] == ordered[-1]["id"]
    assert inventory.get("shared-arn", "recovery_point")["id"] == "rp"
    assert inventory.backup_keys("shared-arn", []) == ["snapshot-key" if recovery_point_first else "backup-key"]
    assert inventory.vault("shared-arn")["id"] == "rp-vault"


def test_vault_uses_first_observed_edge_even_if_uncollected_or_unexpected_type():
    snapshot = {
        "resources": [resource("rp", "recovery_point", vault_id="metadata-vault"),
                      resource("metadata-vault", "backup_vault"),
                      resource("unexpected", "kms_key")],
        "relationships": [
            {"source": "rp", "kind": "stored_in", "target": "missing-vault"},
            {"source": "rp", "kind": "stored_in", "target": "metadata-vault"},
        ],
    }
    assert Inventory(snapshot).vault("rp") is None
    snapshot["relationships"][0]["target"] = "unexpected"
    assert Inventory(snapshot).vault("rp")["type"] == "kms_key"
    # Missing observed evidence stays missing; it does not fall through to a
    # later edge or metadata to fabricate a known-vault association.
    assert Inventory(snapshot).vault("uncollected") is None


@pytest.mark.parametrize("property_name", ["vault_id", "BackupVaultArn", "backup_vault_arn"])
def test_vault_metadata_fallback_and_lock_observation_semantics(property_name):
    snapshot = {"resources": [
        resource("rp", "recovery_point", **{property_name: "vault-arn"}),
        resource("vault", "backup_vault", arn="vault-arn", locked=True,
                 lock_date="2026-10-12T00:00:00Z"),
    ]}
    inventory = Inventory(snapshot)
    assert inventory.vault("rp")["id"] == "vault"
    assert inventory.lock("vault", datetime(2026, 10, 11, tzinfo=timezone.utc)) == ("compliance_grace", [])
    assert inventory.lock("vault", datetime(2026, 10, 12, tzinfo=timezone.utc)) == ("compliance", [])
    assert inventory.lock("vault")[0] == "unknown"
    assert inventory.lock("uncollected")[0] == "unknown"
