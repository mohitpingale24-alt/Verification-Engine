"""Normalized, immutable input views. Inventory facts are never fabricated."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any


def timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def prop(resource: dict, *names: str, default=None):
    properties = resource.get("properties", {})
    for name in names:
        if name in properties:
            return properties[name]
    return default


def arn(resource: dict) -> str:
    return str(prop(resource, "arn", "recovery_point_arn", "RecoveryPointArn", "Arn", "KeyArn", default=resource.get("id", "")))


class Inventory:
    def __init__(self, snapshot: dict):
        self.payload = snapshot.get("payload", snapshot)
        self.resources = {r["id"]: r for r in self.payload.get("resources", []) if isinstance(r, dict) and isinstance(r.get("id"), str)}
        self.principals = {p["arn"]: p for p in self.payload.get("principals", []) if isinstance(p, dict) and isinstance(p.get("arn"), str)}
        # An Inventory represents one observation. Snapshot edge records so an
        # input list/record edited later cannot make its lookup index stale.
        # Read-only records retain unknown fields and malformed target values;
        # only dictionaries participated in the former relationship scan.
        self.relationships = tuple(
            MappingProxyType(deepcopy(r)) if isinstance(r, dict) else r
            for r in self.payload.get("relationships", [])
        )
        by_source_kind = {}
        for relationship in self.relationships:
            if not isinstance(relationship, MappingProxyType) or not relationship.get("target"):
                continue
            pair = (relationship.get("source"), relationship.get("kind"))
            if not all(isinstance(value, str) for value in pair):
                # Malformed identifiers cannot match string queries. Retain
                # them in the observation for the equality-scan fallback.
                continue
            by_source_kind.setdefault(pair, []).append(relationship["target"])
        self._relationships_by_source_kind = MappingProxyType({
            pair: tuple(targets) for pair, targets in by_source_kind.items()
        })
        self.gaps = self.payload.get("gaps", [])
        self.collected_at = timestamp(self.payload.get("collected_at"))
        self.aliases = {arn(r): r["id"] for r in self.resources.values()}
        # Backup points and their underlying EBS snapshots may share an ARN.
        # Preserve type-specific aliases rather than relying on input order.
        self.typed_aliases = {(r.get("type"), arn(r)): r["id"] for r in self.resources.values()}
        for r in self.resources.values():
            if r.get("type") == "kms_key":
                key_id = prop(r, "key_id", "KeyId")
                if key_id:
                    self.aliases[str(key_id)] = r["id"]

    def get(self, identity: str, resource_type: str | None = None) -> dict | None:
        direct = self.resources.get(identity)
        if direct is not None and (resource_type is None or direct.get("type") == resource_type):
            return direct
        alias = self.typed_aliases.get((resource_type, identity), "") if resource_type else self.aliases.get(identity, "")
        return self.resources.get(alias)

    def related(self, source: str, kind: str) -> list[str]:
        if isinstance(source, str) and isinstance(kind, str):
            # A fresh list preserves the public API and callers can extend it
            # without mutating the shared index. Tuples preserve edge order and
            # duplicates; association evidence is not normalized away.
            return list(self._relationships_by_source_kind.get((source, kind), ()))
        # Direct Python callers can still inspect malformed list/dict or
        # missing identifiers with exactly the former equality semantics.
        return [r["target"] for r in self.relationships
                if isinstance(r, MappingProxyType) and r.get("source") == source
                and r.get("kind") == kind and r.get("target")]

    def backup_keys(self, backup_id: str, required_ids: list[str]) -> list[str]:
        backup = self.get(backup_id)
        if not backup:
            return list(required_ids)
        found = self.related(backup["id"], "encrypted_by")
        found.extend(prop(backup, "required_key_ids", default=[]) or [])
        # Generic AWS Backup EncryptionKeyArn metadata can refer to vault
        # encryption rather than the EBS ciphertext dependency. Only a
        # specific underlying-key alias or observed association is accepted.
        direct = prop(backup, "kms_key_id", "KmsKeyId")
        if direct:
            found.append(self.aliases.get(str(direct), str(direct)))
        for dependency in self.related(backup["id"], "depends_on"):
            found.extend(self.related(dependency, "encrypted_by"))
        return sorted(set(found + list(required_ids)))

    def vault(self, backup_id: str) -> dict | None:
        backup = self.get(backup_id, "recovery_point") or self.get(backup_id)
        if not backup:
            return None
        stored = self.related(backup["id"], "stored_in")
        identity = prop(backup, "vault_id", "BackupVaultArn", "backup_vault_arn")
        return self.get(stored[0] if stored else str(identity)) if stored or identity else None

    def lock(self, vault_id: str, at: datetime | None = None) -> tuple[str, list[str]]:
        vault = self.get(vault_id)
        if not vault:
            return "unknown", ["Backup vault was not collected"]
        locked = prop(vault, "locked", "Locked")
        if locked is False:
            return "none", []
        if locked is not True:
            return "unknown", ["Vault lock state was not collected"]
        mode = prop(vault, "lock_mode")
        lock_date = timestamp(prop(vault, "lock_date", "LockDate"))
        if mode == "governance":
            return "governance", []
        if lock_date and at:
            return "compliance" if at >= lock_date else "compliance_grace", []
        if mode in {"compliance", "compliance_grace"}:
            return mode, []
        return "unknown", ["Compliance lock grace date or observation time is missing"]
