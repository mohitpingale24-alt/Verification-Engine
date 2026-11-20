"""Read-only AWS inventory collection with explicit evidence and coverage gaps.

Credentials come exclusively from the local SDK chain or an optional STS session.
Only configuration facts are collected; a scan is not an authorization simulation
or a restore test. No credential, request header, or STS response is serialized.
"""

from __future__ import annotations

import json
import re
from datetime import date, datetime, timezone
from typing import Any, Callable, Iterator
from urllib.parse import unquote

import boto3
from botocore.config import Config
from botocore.credentials import CredentialResolver
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound
from botocore.session import Session as BotocoreSession

from .aws_cost_guard import (
    AWSRequestCostBlocked, SUPPORTED_CREDENTIAL_PROVIDERS,
    guard_client, require_free_request, service_is_allowed,
)


SDK_CONFIG = Config(
    connect_timeout=5,
    read_timeout=20,
    retries={"mode": "standard", "total_max_attempts": 3},
    user_agent_extra="CloudSentinel/1.0 read-only-inventory",
    ignore_configured_endpoint_urls=True,
)
ROLE_ARN = re.compile(r"^arn:(aws|aws-cn|aws-us-gov):iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$")
REGION_NAME = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-[0-9]+$")
EXTERNAL_ID = re.compile(r"^[\w+=,.@:/-]{2,1224}$")
Progress = Callable[[int, str], None]


class AWSCollectionError(ValueError):
    """Safe user-facing configuration or authentication error."""


def _jsonable(value: Any) -> Any:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items() if key != "ResponseMetadata"}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _safe_error(exc: Exception) -> str:
    """Do not persist provider error messages (which may echo input or tokens)."""
    if isinstance(exc, AWSRequestCostBlocked):
        return str(exc)
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", "AWSServiceError"))
        code = re.sub(r"[^A-Za-z0-9_.-]", "", code)[:80] or "AWSServiceError"
        return f"AWS returned {code}; configuration evidence for this operation is unavailable."
    if isinstance(exc, ProfileNotFound):
        return "The configured AWS profile is unavailable."
    return f"AWS SDK {type(exc).__name__}; configuration evidence for this operation is unavailable."


def list_profiles() -> dict:
    """Return SDK configuration names and region only, without resolving credentials."""
    try:
        session = boto3.Session()
        return {"profiles": sorted(session.available_profiles), "default_region": session.region_name}
    except BotoCoreError as exc:
        raise AWSCollectionError(_safe_error(exc)) from None


def _restrict_credentials(session):
    """Allow local static sources only, before the SDK resolves credentials.

    Automatic profile roles, SSO/login, web identity, credential processes and
    network metadata providers cannot create unguarded ancillary requests.
    An explicit role ARN remains supported through the guarded STS call below.
    """
    underlying = getattr(session, "_session", None)
    if not isinstance(underlying, BotocoreSession):
        raise AWSCollectionError("The AWS session has no inspectable credential resolver; collection is blocked.")
    selected = underlying.profile or "default"
    profile = underlying.full_config.get("profiles", {}).get(selected, {})
    unsupported = {
        "credential_process", "role_arn", "source_profile", "credential_source",
        "web_identity_token_file", "sso_session", "sso_start_url", "sso_account_id",
        "sso_role_name", "login_session",
    }
    if unsupported.intersection(profile):
        raise AWSCollectionError(
            "This AWS profile uses an unsupported automatic credential source. "
            "The documented-free connector accepts local static credentials, "
            "with an optional explicit existing role ARN."
        )
    resolver = underlying.get_component("credential_provider")
    if not isinstance(resolver, CredentialResolver):
        raise AWSCollectionError("The AWS session has no supported credential resolver; collection is blocked.")
    resolver.providers = [provider for provider in resolver.providers if provider.METHOD in SUPPORTED_CREDENTIAL_PROVIDERS]


def _session(profile: str | None, regions: list[str], role_arn: str | None, external_id: str | None):
    if not isinstance(regions, (list, tuple)) or not 1 <= len(regions) <= 8:
        raise AWSCollectionError("Choose between one and eight AWS Regions.")
    if any(not isinstance(region, str) or not REGION_NAME.fullmatch(region) for region in regions):
        raise AWSCollectionError("An AWS Region name is invalid.")
    if profile is not None and (not isinstance(profile, str) or not profile.strip() or len(profile) > 128):
        raise AWSCollectionError("The AWS profile name is invalid.")
    if role_arn is not None and (not isinstance(role_arn, str) or not ROLE_ARN.fullmatch(role_arn)):
        raise AWSCollectionError("The role ARN must identify an IAM role in a supported AWS partition.")
    if external_id is not None and (
        not role_arn or not isinstance(external_id, str) or not EXTERNAL_ID.fullmatch(external_id)
    ):
        raise AWSCollectionError("A valid external ID requires an IAM role ARN.")
    try:
        configured = boto3.Session()
        if profile is not None and profile not in configured.available_profiles:
            raise AWSCollectionError("The selected AWS profile is not configured on this server.")
        session = boto3.Session(profile_name=profile) if profile else configured
        _restrict_credentials(session)
        valid: dict[str, str] = {}
        for partition in ("aws", "aws-cn", "aws-us-gov"):
            valid.update({r: partition for r in session.get_available_regions("ec2", partition_name=partition)})
        if any(region not in valid for region in regions):
            raise AWSCollectionError("An AWS Region is not supported by the installed SDK.")
        partitions = {valid[region] for region in regions}
        if len(partitions) != 1:
            raise AWSCollectionError("One scan must use Regions from a single AWS partition.")
        partition = next(iter(partitions))
        if partition != "aws":
            raise AWSCollectionError("The documented-free request policy currently supports commercial AWS Regions only.")
        if role_arn and ROLE_ARN.fullmatch(role_arn).group(1) != partition:
            raise AWSCollectionError("The IAM role ARN and selected Regions must use the same AWS partition.")
        if role_arn:
            require_free_request("sts", "assume_role")
            sts = guard_client(session.client("sts", region_name=regions[0], config=SDK_CONFIG), "sts")
            params = {"RoleArn": role_arn, "RoleSessionName": "CloudSentinelReadOnly", "DurationSeconds": 3600}
            if external_id:
                params["ExternalId"] = external_id
            try:
                credentials = sts.assume_role(**params)["Credentials"]
                session = boto3.Session(
                    aws_access_key_id=credentials["AccessKeyId"],
                    aws_secret_access_key=credentials["SecretAccessKey"],
                    aws_session_token=credentials["SessionToken"],
                    region_name=regions[0],
                )
            finally:
                sts.close()
        return session, partition, list(dict.fromkeys(regions))
    except (BotoCoreError, ClientError, AWSRequestCostBlocked) as exc:
        raise AWSCollectionError(_safe_error(exc)) from None


class _Inventory:
    def __init__(self, session, partition: str, account: str, regions: list[str], collected_at: str, progress):
        self.session = session
        self.partition = partition
        self.account = account
        self.regions = regions
        self.collected_at = collected_at
        self.progress = progress
        self.resources: dict[str, dict] = {}
        self.principals: list[dict] = []
        self.relationships: list[dict] = []
        self.gaps: list[dict] = []
        self._links: set[tuple] = set()
        self._clients: dict[tuple, Any] = {}
        self._kms_refs: dict[str, set[str]] = {region: set() for region in regions}
        self._kms_ids: dict[str, str] = {}
        self._pending_encryption: list[tuple[str, str, str]] = []
        self._profiles: dict[str, set[str]] = {}

    def client(self, service: str, region: str):
        key = (service, region)
        if key not in self._clients:
            if not service_is_allowed(service):
                self.gap(service, region, "cost_policy", "Collection skipped: this service has no approved documented-free request in the fixed cost policy; its evidence remains unknown.")
                self._clients[key] = None
                return None
            try:
                self._clients[key] = guard_client(self.session.client(service, region_name=region, config=SDK_CONFIG), service)
            except (BotoCoreError, ClientError, AWSRequestCostBlocked) as exc:
                self.gap(service, region, "create_client", _safe_error(exc))
                self._clients[key] = None
        return self._clients[key]

    def close(self):
        for client in self._clients.values():
            if client is not None:
                client.close()

    def notify(self, amount: int, message: str):
        if self.progress:
            self.progress(amount, message)

    def gap(self, service: str, region: str | None, operation: str, message: str, resource_id: str | None = None):
        item = {"service": service, "operation": operation, "message": message}
        if region:
            item["region"] = region
        if resource_id:
            item["resource_id"] = resource_id
        if item not in self.gaps:
            self.gaps.append(item)

    def read(self, client, service: str, region: str, operation: str, resource_id: str | None = None, **params):
        try:
            require_free_request(service, operation)
            if client is None:
                return None
            return getattr(client, operation)(**params)
        except AWSRequestCostBlocked as exc:
            self.gap(service, region, operation, str(exc), resource_id)
            return None
        except (BotoCoreError, ClientError) as exc:
            self.gap(service, region, operation, _safe_error(exc), resource_id)
            return None

    def pages(self, client, service: str, region: str, operation: str, resource_id: str | None = None, **params) -> Iterator[dict]:
        """Keep every yielded page even if a later page fails."""
        try:
            require_free_request(service, operation)
            if client is None:
                return
            if client.can_paginate(operation):
                for page in client.get_paginator(operation).paginate(**params):
                    yield page
            else:
                yield getattr(client, operation)(**params)
        except AWSRequestCostBlocked as exc:
            self.gap(service, region, operation, str(exc), resource_id)
        except (BotoCoreError, ClientError) as exc:
            self.gap(service, region, operation, _safe_error(exc), resource_id)

    def policy(self, raw: Any, service: str, region: str, operation: str, resource_id: str) -> dict | None:
        if isinstance(raw, dict):
            return raw
        if isinstance(raw, str):
            # Prefer already-decoded JSON. Unquoting valid JSON would corrupt
            # intentional percent escapes inside policy conditions/resources.
            for candidate in (raw, unquote(raw)):
                try:
                    parsed = json.loads(candidate)
                    if isinstance(parsed, dict):
                        return parsed
                except (ValueError, TypeError):
                    pass
        self.gap(service, region, operation, "The returned policy document could not be decoded.", resource_id)
        return None

    def arn(self, service: str, region: str, resource: str, account: str | None = None) -> str:
        return f"arn:{self.partition}:{service}:{region}:{account or self.account}:{resource}"

    def add(self, resource_id: str, kind: str, region: str, name: str, properties: dict, tags=None, operation: str | None = None):
        actual_arn = properties.get("arn", resource_id)
        arn_parts = actual_arn.split(":", 5) if isinstance(actual_arn, str) else []
        owner_account = arn_parts[4] if len(arn_parts) == 6 and re.fullmatch(r"[0-9]{12}", arn_parts[4]) else self.account
        resource = {
            "id": resource_id, "type": kind, "account_id": owner_account, "region": region,
            "name": name, "properties": _jsonable(properties), "tags": _jsonable(tags or {}),
            "evidence": {"source": "aws_sdk", "operation": operation, "collected_at": datetime.now(timezone.utc).isoformat()},
        }
        self.resources[resource_id] = resource
        return resource

    def link(self, source: str, target: str, kind: str):
        token = (source, target, kind)
        if token not in self._links:
            self._links.add(token)
            self.relationships.append({"source": source, "target": target, "kind": kind})

    def encrypt(self, resource_id: str, key_id: str | None, region: str, kind: str = "encrypted_by"):
        if key_id:
            key_region = key_id.split(":")[3] if key_id.startswith("arn:") else region
            if key_region in self._kms_refs:
                self._kms_refs[key_region].add(key_id)
            else:
                self.gap("kms", key_region, "coverage", "A referenced key is outside the selected Regions.", resource_id)
            self._pending_encryption.append((resource_id, key_id, kind))

    @staticmethod
    def tags(raw) -> dict:
        return {tag["Key"]: tag.get("Value", "") for tag in raw or [] if "Key" in tag}

    def ec2(self, region: str):
        client = self.client("ec2", region)
        for page in self.pages(client, "ec2", region, "describe_instances"):
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    rid = self.arn("ec2", region, f"instance/{instance['InstanceId']}")
                    tags = self.tags(instance.get("Tags"))
                    self.add(rid, "ec2_instance", region, tags.get("Name", instance["InstanceId"]), {
                        **instance, "arn": rid, "instance_id": instance["InstanceId"],
                        "state": instance.get("State", {}).get("Name"),
                        "availability_zone": instance.get("Placement", {}).get("AvailabilityZone"),
                        "vpc_id": instance.get("VpcId"), "subnet_id": instance.get("SubnetId"),
                        "image_id": instance.get("ImageId"),
                        "security_group_ids": [g.get("GroupId") for g in instance.get("SecurityGroups", [])],
                    }, tags, "ec2:DescribeInstances")
                    instance_profile = instance.get("IamInstanceProfile", {}).get("Arn")
                    if instance_profile:
                        self._profiles.setdefault(instance_profile, set()).add(rid)
                    for mapping in instance.get("BlockDeviceMappings", []):
                        volume_id = mapping.get("Ebs", {}).get("VolumeId")
                        if volume_id:
                            self.link(self.arn("ec2", region, f"volume/{volume_id}"), rid, "attached_to")
        for page in self.pages(client, "ec2", region, "describe_volumes"):
            for volume in page.get("Volumes", []):
                rid = self.arn("ec2", region, f"volume/{volume['VolumeId']}")
                tags = self.tags(volume.get("Tags"))
                self.add(rid, "ebs_volume", region, tags.get("Name", volume["VolumeId"]), {
                    **volume, "arn": rid, "volume_id": volume["VolumeId"], "state": volume.get("State"),
                    "encrypted": volume.get("Encrypted"), "kms_key_id": volume.get("KmsKeyId"),
                    "availability_zone": volume.get("AvailabilityZone"), "size_gib": volume.get("Size"),
                    "snapshot_id": volume.get("SnapshotId"),
                }, tags, "ec2:DescribeVolumes")
                self.encrypt(rid, volume.get("KmsKeyId"), region)
                for attachment in volume.get("Attachments", []):
                    if attachment.get("InstanceId"):
                        self.link(rid, self.arn("ec2", region, f"instance/{attachment['InstanceId']}"), "attached_to")
        for page in self.pages(client, "ec2", region, "describe_snapshots", OwnerIds=["self"]):
            for snapshot in page.get("Snapshots", []):
                self.snapshot(region, snapshot)

    def snapshot(self, region: str, snapshot: dict) -> str:
        rid = self.arn("ec2", region, f"snapshot/{snapshot['SnapshotId']}", snapshot.get("OwnerId"))
        tags = self.tags(snapshot.get("Tags"))
        self.add(rid, "ebs_snapshot", region, tags.get("Name", snapshot["SnapshotId"]), {
            **snapshot, "arn": rid, "snapshot_id": snapshot["SnapshotId"], "state": snapshot.get("State"),
            "status": snapshot.get("State"), "created_at": snapshot.get("StartTime"),
            "encrypted": snapshot.get("Encrypted"), "kms_key_id": snapshot.get("KmsKeyId"),
            "size_gib": snapshot.get("VolumeSize"), "storage_tier": snapshot.get("StorageTier", "standard"),
            "resource_type": "EBS", "resource_arn": self.arn("ec2", region, f"volume/{snapshot['VolumeId']}") if snapshot.get("VolumeId") else None,
        }, tags, "ec2:DescribeSnapshots")
        self.encrypt(rid, snapshot.get("KmsKeyId"), region)
        if snapshot.get("VolumeId"):
            self.link(self.arn("ec2", region, f"volume/{snapshot['VolumeId']}"), rid, "backed_up_by")
        return rid

    def backup(self, region: str):
        client = self.client("backup", region)
        for page in self.pages(client, "backup", region, "list_backup_vaults"):
            for listed_vault in page.get("BackupVaultList", []):
                name = listed_vault["BackupVaultName"]
                rid = listed_vault.get("BackupVaultArn") or self.arn("backup", region, f"backup-vault:{name}")
                described = self.read(client, "backup", region, "describe_backup_vault", rid, BackupVaultName=name)
                facts = {**listed_vault, **(described or {})}
                response = self.read(client, "backup", region, "get_backup_vault_access_policy", rid, BackupVaultName=name)
                # An absent policy is expected and is represented as absent only
                # when AWS says ResourceNotFoundException; a denied read remains unknown.
                access_policy = None
                access_status = "unknown"
                if response is not None:
                    if response.get("Policy"):
                        access_policy = self.policy(response["Policy"], "backup", region, "get_backup_vault_access_policy", rid)
                        access_status = "collected" if access_policy else "unknown"
                    else:
                        access_status = "absent"
                else:
                    matching = next((g for g in reversed(self.gaps) if g.get("resource_id") == rid and g["operation"] == "get_backup_vault_access_policy"), None)
                    if matching and "ResourceNotFoundException" in matching["message"]:
                        self.gaps.remove(matching)
                        access_status = "absent"
                locked = facts.get("Locked") if described is not None else None
                lock_date = facts.get("LockDate")
                if locked is None:
                    mode = "unknown"
                elif not locked:
                    mode = "none"
                elif lock_date is None:
                    mode = "governance"
                else:
                    if lock_date.tzinfo is None:
                        lock_date = lock_date.replace(tzinfo=timezone.utc)
                    mode = "compliance" if lock_date <= datetime.now(timezone.utc) else "compliance_grace"
                properties = {
                    **facts, "arn": rid, "locked": locked, "lock_mode": mode, "lock_date": lock_date,
                    "min_retention_days": facts.get("MinRetentionDays"), "max_retention_days": facts.get("MaxRetentionDays"),
                    "vault_type": facts.get("VaultType", "BACKUP_VAULT"), "state": facts.get("VaultState"),
                    "encryption_key_arn": facts.get("EncryptionKeyArn"),
                    "access_policy": access_policy, "access_policy_status": access_status,
                    "access_policy_complete": access_status in ("collected", "absent"),
                    "lock_evidence_status": "collected" if described is not None else "unknown",
                }
                self.add(rid, "backup_vault", region, name, properties, operation="backup:DescribeBackupVault" if described else "backup:ListBackupVaults")
                # A vault's configured key is not evidence of EBS/EC2 backup encryption.
                self.encrypt(rid, facts.get("EncryptionKeyArn"), region, "vault_encryption_key")
                for recovery_page in self.pages(client, "backup", region, "list_recovery_points_by_backup_vault", rid, BackupVaultName=name):
                    for listed_point in recovery_page.get("RecoveryPoints", []):
                        self.recovery_point(client, region, rid, name, listed_point)

    def recovery_point(self, client, region: str, vault_id: str, vault_name: str, listed: dict):
        arn = listed["RecoveryPointArn"]
        rid = f"recovery-point::{arn}"
        details = self.read(client, "backup", region, "describe_recovery_point", rid, BackupVaultName=vault_name, RecoveryPointArn=arn)
        facts = {**listed, **(details or {})}
        metadata = self.read(client, "backup", region, "get_recovery_point_restore_metadata", rid, BackupVaultName=vault_name, RecoveryPointArn=arn)
        restore_metadata = (metadata or {}).get("RestoreMetadata")
        properties = {
            **facts, "arn": arn, "recovery_point_arn": arn, "vault_id": vault_id,
            "vault_name": vault_name, "resource_arn": facts.get("ResourceArn"),
            "resource_type": facts.get("ResourceType"), "status": facts.get("Status"),
            "created_at": facts.get("CreationDate"), "completed_at": facts.get("CompletionDate"),
            "encrypted": facts.get("IsEncrypted"), "encryption_key_arn": facts.get("EncryptionKeyArn"),
            "restore_metadata": restore_metadata,
            "restore_metadata_status": "collected" if metadata is not None else "unknown",
            "restore_metadata_complete": metadata is not None,
            "lifecycle": facts.get("Lifecycle"), "calculated_lifecycle": facts.get("CalculatedLifecycle"),
            "backup_size_bytes": facts.get("BackupSizeInBytes"),
            "validation_status": "unmeasured",
        }
        resource = self.add(rid, "recovery_point", region, facts.get("ResourceName") or arn.rsplit(":", 1)[-1], properties, operation="backup:DescribeRecoveryPoint" if details else "backup:ListRecoveryPointsByBackupVault")
        self.link(rid, vault_id, "stored_in")
        if facts.get("ResourceArn"):
            self.link(facts["ResourceArn"], rid, "backed_up_by")
        resource_type = str(facts.get("ResourceType", "")).upper()
        associated: list[str] = []
        expected_snapshot_ids: set[str] = set()
        ec2 = self.client("ec2", region)
        if resource_type == "EBS":
            match = re.search(r"snapshot[/:](snap-[0-9a-f]+)$", arn)
            if match:
                snapshot_id = match.group(1)
                expected_snapshot_ids.add(snapshot_id)
                snapshot_arn = self.arn("ec2", region, f"snapshot/{snapshot_id}")
                if snapshot_arn in self.resources:
                    associated.append(snapshot_arn)
                else:
                    response = self.read(ec2, "ec2", region, "describe_snapshots", rid, SnapshotIds=[snapshot_id], OwnerIds=["self"])
                    associated.extend(self.snapshot(region, snap) for snap in (response or {}).get("Snapshots", []))
        elif resource_type == "EC2":
            match = re.search(r"image[/:](ami-[0-9a-f]+)$", arn)
            if match:
                response = self.read(ec2, "ec2", region, "describe_images", rid, ImageIds=[match.group(1)], Owners=["self"])
                for image in (response or {}).get("Images", []):
                    for mapping in image.get("BlockDeviceMappings", []):
                        snapshot_id = mapping.get("Ebs", {}).get("SnapshotId")
                        if snapshot_id:
                            expected_snapshot_ids.add(snapshot_id)
                            snapshot_arn = self.arn("ec2", region, f"snapshot/{snapshot_id}")
                            if snapshot_arn in self.resources:
                                associated.append(snapshot_arn)
                            else:
                                snapshots = self.read(ec2, "ec2", region, "describe_snapshots", rid, SnapshotIds=[snapshot_id], OwnerIds=["self"])
                                associated.extend(self.snapshot(region, snap) for snap in (snapshots or {}).get("Snapshots", []))
        properties = resource["properties"]
        properties["snapshot_ids"] = list(dict.fromkeys(associated))
        resolved_snapshot_ids = {self.resources[sid]["properties"]["snapshot_id"] for sid in associated}
        association_complete = bool(expected_snapshot_ids) and expected_snapshot_ids == resolved_snapshot_ids
        association_complete = association_complete and all(
            isinstance(self.resources[sid]["properties"].get("encrypted"), bool)
            and (not self.resources[sid]["properties"]["encrypted"] or self.resources[sid]["properties"].get("kms_key_id"))
            for sid in associated
        )
        key_ids: set[str] = set()
        for snapshot_arn in associated:
            self.link(rid, snapshot_arn, "uses_snapshot")
            key = self.resources[snapshot_arn]["properties"].get("kms_key_id")
            if key:
                key_ids.add(key)
        if resource_type in ("EBS", "EC2"):
            if association_complete:
                properties["encryption_evidence"] = "underlying_ebs_snapshots"
                encrypted_values = [self.resources[sid]["properties"].get("encrypted") for sid in associated]
                properties["encrypted"] = any(encrypted_values) if all(v is not None for v in encrypted_values) else None
            else:
                properties["encryption_evidence"] = "unknown"
                properties["encrypted"] = None
                self.gap("ec2", region, "resolve_backup_encryption", "Underlying EBS snapshot encryption could not be verified; the vault key is not a substitute.", rid)
            properties["encryption_association_complete"] = association_complete
        elif facts.get("EncryptionKeyArn"):
            key_ids.add(facts["EncryptionKeyArn"])
            properties["encryption_evidence"] = "recovery_point_metadata"
            self.gap("backup", region, "resource_type_coverage", "Recovery execution is currently scoped to EC2/EBS; this resource type requires an additional semantics adapter.", rid)
        else:
            properties["encryption_evidence"] = "unknown"
            self.gap("backup", region, "resource_type_coverage", "This recovery-point type and its encryption dependency require an additional semantics adapter.", rid)
        properties["required_key_ids"] = sorted(key_ids)
        for key in sorted(key_ids):
            self.encrypt(rid, key, region)

    def kms(self, region: str):
        client = self.client("kms", region)
        keys = set(self._kms_refs[region])
        for page in self.pages(client, "kms", region, "list_keys"):
            keys.update(key.get("KeyArn") or key["KeyId"] for key in page.get("Keys", []))
        seen: set[str] = set()
        for key in sorted(keys):
            if key in self._kms_ids:
                continue
            response = self.read(client, "kms", region, "describe_key", key, KeyId=key)
            if response is None:
                continue
            facts = response.get("KeyMetadata", {})
            arn = facts.get("Arn") or self.arn("kms", region, f"key/{facts.get('KeyId', key)}")
            self._kms_ids[key] = arn
            if facts.get("KeyId"):
                self._kms_ids[facts["KeyId"]] = arn
            self._kms_ids[arn] = arn
            if arn in seen:
                continue
            seen.add(arn)
            policy_response = self.read(client, "kms", region, "get_key_policy", arn, KeyId=arn, PolicyName="default")
            policy = self.policy(policy_response.get("Policy"), "kms", region, "get_key_policy", arn) if policy_response is not None else None
            before = len(self.gaps)
            grants = []
            for page in self.pages(client, "kms", region, "list_grants", arn, KeyId=arn):
                grants.extend(page.get("Grants", []))
            grants_complete = len(self.gaps) == before
            state_map = {"PendingDeletion": "pending_deletion", "PendingImport": "pending_import", "PendingReplicaDeletion": "pending_replica_deletion", "Unavailable": "unavailable"}
            state = state_map.get(facts.get("KeyState"), str(facts.get("KeyState", "unknown")).lower())
            self.add(arn, "kms_key", region, facts.get("Description") or facts.get("KeyId", arn), {
                **facts, "arn": arn, "key_id": facts.get("KeyId"), "state": state,
                "enabled": facts.get("Enabled"), "key_manager": facts.get("KeyManager"),
                "key_spec": facts.get("KeySpec"), "multi_region": facts.get("MultiRegion"),
                "deletion_date": facts.get("DeletionDate"), "key_policy": policy, "grants": grants,
                "key_policy_status": "collected" if policy is not None else "unknown", "key_policy_complete": policy is not None,
                "grants_complete": grants_complete,
            }, operation="kms:DescribeKey")
            if facts.get("MultiRegion") or facts.get("KeySpec") != "SYMMETRIC_DEFAULT":
                self.gap("kms", region, "key_type_coverage", "The initial repair semantics require a single-Region symmetric KMS key; this key needs an additional adapter.", arn)
        for source, key, kind in self._pending_encryption:
            if key in self._kms_ids:
                self.link(source, self._kms_ids[key], kind)

    def iam(self):
        region = self.regions[0]
        client = self.client("iam", region)
        policies: dict[str, dict | None] = {}

        def managed(arn: str):
            if arn in policies:
                return policies[arn]
            metadata = self.read(client, "iam", region, "get_policy", arn, PolicyArn=arn)
            default = (metadata or {}).get("Policy", {}).get("DefaultVersionId")
            response = self.read(client, "iam", region, "get_policy_version", arn, PolicyArn=arn, VersionId=default) if default else None
            document = self.policy((response or {}).get("PolicyVersion", {}).get("Document"), "iam", region, "get_policy_version", arn) if response else None
            policies[arn] = document
            return document

        for page in self.pages(client, "iam", region, "list_roles"):
            for listed in page.get("Roles", []):
                name, arn = listed["RoleName"], listed["Arn"]
                initial = len(self.gaps)
                response = self.read(client, "iam", region, "get_role", arn, RoleName=name)
                facts = {**listed, **(response or {}).get("Role", {})}
                trust = self.policy(facts.get("AssumeRolePolicyDocument"), "iam", region, "get_role", arn)
                identity = []
                policy_arns = []
                for policy_page in self.pages(client, "iam", region, "list_role_policies", arn, RoleName=name):
                    for policy_name in policy_page.get("PolicyNames", []):
                        inline = self.read(client, "iam", region, "get_role_policy", arn, RoleName=name, PolicyName=policy_name)
                        if inline:
                            document = self.policy(inline.get("PolicyDocument"), "iam", region, "get_role_policy", arn)
                            if document is not None:
                                identity.append(document)
                for policy_page in self.pages(client, "iam", region, "list_attached_role_policies", arn, RoleName=name):
                    for attachment in policy_page.get("AttachedPolicies", []):
                        policy_arns.append(attachment["PolicyArn"])
                        document = managed(attachment["PolicyArn"])
                        if document is not None:
                            identity.append(document)
                boundary_arn = facts.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
                boundary = managed(boundary_arn) if boundary_arn else None
                coverage = {
                    "identity_policies_complete": len(self.gaps) == initial and all(policies.get(a) is not None for a in policy_arns),
                    "boundary_complete": response is not None and (not boundary_arn or boundary is not None),
                    "trust_complete": trust is not None,
                    "session_policies": "unknown", "scp": "unknown", "rcp": "unknown",
                    "active_sessions": "unknown",
                }
                principal = {"arn": arn, "account_id": self.account, "name": name, "identity_policies": identity,
                             "permissions_boundary": boundary, "trust_policy": trust, "coverage": coverage}
                self.principals.append(_jsonable(principal))
                self.add(arn, "iam_role", "global", name, {
                    **facts, "arn": arn, "identity_policies": identity, "managed_policy_arns": policy_arns,
                    "permissions_boundary": boundary, "boundary_arn": boundary_arn,
                    "trust_policy": trust, "coverage": coverage,
                }, self.tags(facts.get("Tags")), "iam:GetRole" if response else "iam:ListRoles")
        for profile_arn, instance_ids in self._profiles.items():
            name = profile_arn.rsplit("/", 1)[-1]
            response = self.read(client, "iam", region, "get_instance_profile", profile_arn, InstanceProfileName=name)
            for role in (response or {}).get("InstanceProfile", {}).get("Roles", []):
                for instance_id in instance_ids:
                    self.link(instance_id, role["Arn"], "uses_role")

    def finalize(self):
        for source, key, kind in self._pending_encryption:
            target = self._kms_ids.get(key)
            if target:
                self.link(source, target, kind)
            else:
                self.gap("kms", self.resources.get(source, {}).get("region"), "resolve_key_reference", "The referenced KMS key metadata and policy could not be collected.", source)
        for resource in self.resources.values():
            properties = resource["properties"]
            if "required_key_ids" in properties:
                properties["required_key_ids"] = sorted({self._kms_ids.get(key, key) for key in properties["required_key_ids"]})
        self.gap("organizations", None, "coverage", "Inherited organization SCPs and RCPs are not collected; their existence and effects remain unknown.")
        self.gap("sts", None, "coverage", "Existing role sessions, session policies, credential revocation effectiveness and identity-provider controls are not observable in this inventory.")
        self.gap("iam", None, "coverage", "IAM users, groups, external identities and principals outside this account are outside the role inventory.")
        self.gap("collection", None, "consistency", "AWS list/describe operations do not form an atomic snapshot; reconcile concurrent changes before execution.")
        self.gap("application", None, "recovery_validation", "Network, secrets, application consistency, approval dependencies, measured restore timing and application validation require a reviewed recovery contract.")
        return {
            "account_id": self.account, "regions": self.regions, "collected_at": self.collected_at,
            "source": "live_aws", "resources": list(self.resources.values()), "principals": self.principals,
            "relationships": self.relationships, "gaps": self.gaps,
        }


def collect_inventory(profile=None, regions=None, role_arn=None, external_id=None, progress: Progress | None = None) -> dict:
    """Collect documented-free IAM metadata; skipped or denied reads become gaps.

    The callback receives `(percent: int, message: str)` and can raise to cancel.
    Configuration/credential failures before caller identity raise safe errors.
    """
    session, partition, regions = _session(profile, regions, role_arn, external_id)
    collected_at = datetime.now(timezone.utc).isoformat()
    sts = None
    try:
        require_free_request("sts", "get_caller_identity")
        sts = guard_client(session.client("sts", region_name=regions[0], config=SDK_CONFIG), "sts")
        identity = sts.get_caller_identity()
        account = identity["Account"]
        if not re.fullmatch(r"[0-9]{12}", account):
            raise AWSCollectionError("AWS caller identity did not return a valid account ID.")
    except (BotoCoreError, ClientError, AWSRequestCostBlocked) as exc:
        raise AWSCollectionError(_safe_error(exc)) from None
    finally:
        if sts is not None:
            sts.close()
    collector = _Inventory(session, partition, account, regions, collected_at, progress)
    try:
        collector.notify(5, "AWS caller identity verified; reading account configuration.")
        for index, region in enumerate(regions):
            base = 5 + int(index * 55 / len(regions))
            for service, reader, amount in (("ec2", collector.ec2, base), ("backup", collector.backup, base + int(25 / len(regions)))):
                if service_is_allowed(service):
                    collector.notify(amount, f"Reading approved {service} configuration in {region}.")
                    reader(region)
                else:
                    collector.notify(amount, f"Skipping {service} in {region}: requests are outside the documented-free policy.")
                    collector.gap(service, region, "cost_policy", "Collection skipped by the documented-free request policy; service metadata and recovery dependencies remain unknown.")
        for index, region in enumerate(regions):
            amount = 60 + int(index * 20 / len(regions))
            if service_is_allowed("kms"):
                collector.notify(amount, f"Reading approved KMS configuration in {region}.")
                collector.kms(region)
            else:
                collector.notify(amount, f"Skipping KMS in {region}: requests are outside the documented-free policy.")
                collector.gap("kms", region, "cost_policy", "Collection skipped by the documented-free request policy; key metadata, policies, grants and encryption dependencies remain unknown.")
        collector.notify(82, "Reading IAM roles, trust, policies and permissions boundaries.")
        collector.iam()
        collector.notify(97, "Resolving encryption dependencies and documenting coverage gaps.")
        result = collector.finalize()
        collector.notify(100, "AWS configuration collection completed; review recorded coverage gaps.")
        return result
    finally:
        collector.close()
