"""SDK contract tests use botocore Stubber; no AWS account or network is used."""

import json
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import boto3
import pytest
from botocore.stub import Stubber

from app import aws_collector as aws
from app import aws_cost_guard as cost_guard
from app.schemas import InventoryPayload

ACCOUNT = "123456789012"
REGION = "us-east-1"
NOW = datetime(2026, 10, 11, tzinfo=timezone.utc)
KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/11111111-1111-1111-1111-111111111111"
VAULT_KEY = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/22222222-2222-2222-2222-222222222222"
VAULT = f"arn:aws:backup:{REGION}:{ACCOUNT}:backup-vault:Protected"
SNAPSHOT = f"arn:aws:ec2:{REGION}:{ACCOUNT}:snapshot/snap-1234567890abcdef0"
VOLUME = f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/vol-1234567890abcdef0"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/Recovery"
ALLOW = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@pytest.fixture
def sdk(monkeypatch):
    # These legacy SDK shape tests retain their full-provider coverage entirely
    # offline. This private test patch is not a production setting or parameter.
    monkeypatch.setattr(cost_guard, "REQUEST_ALLOWLIST", {
        **cost_guard.REQUEST_ALLOWLIST,
        "ec2": frozenset({"DescribeInstances", "DescribeVolumes", "DescribeSnapshots", "DescribeImages"}),
        "backup": frozenset({"ListBackupVaults", "DescribeBackupVault", "GetBackupVaultAccessPolicy", "ListRecoveryPointsByBackupVault", "DescribeRecoveryPoint", "GetRecoveryPointRestoreMetadata"}),
        "kms": frozenset({"ListKeys", "DescribeKey", "GetKeyPolicy", "ListGrants"}),
    })
    sdk_session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION)
    clients = {service: sdk_session.client(service, region_name=REGION) for service in ("sts", "ec2", "backup", "kms", "iam")}
    stubbers = {service: Stubber(client) for service, client in clients.items()}
    for stubber in stubbers.values():
        stubber.activate()

    class Session:
        def client(self, service, **kwargs):
            assert kwargs["config"].read_timeout == 20
            assert kwargs["config"].retries["total_max_attempts"] == 3
            return clients[service]

    monkeypatch.setattr(aws, "_session", lambda *_args: (Session(), "aws", [REGION]))
    stubbers["sts"].add_response("get_caller_identity", {"Account": ACCOUNT, "UserId": "AIDATEST", "Arn": ROLE}, {})
    yield stubbers, clients
    for stubber in stubbers.values():
        stubber.assert_no_pending_responses()
        stubber.deactivate()
    for client in clients.values():
        client.close()


def basic(stubbers, *, instances=None, volumes=None, snapshots=None, vaults=None, keys=None, roles=None):
    stubbers["ec2"].add_response("describe_instances", {"Reservations": instances or []}, {})
    stubbers["ec2"].add_response("describe_volumes", {"Volumes": volumes or []}, {})
    stubbers["ec2"].add_response("describe_snapshots", {"Snapshots": snapshots or []}, {"OwnerIds": ["self"]})
    stubbers["backup"].add_response("list_backup_vaults", {"BackupVaultList": vaults or []}, {})
    stubbers["kms"].add_response("list_keys", {"Keys": keys or []}, {})
    stubbers["iam"].add_response("list_roles", {"Roles": roles or []}, {})


def key_details(stubber, arn):
    key_id = arn.rsplit("/", 1)[-1]
    stubber.add_response("describe_key", {"KeyMetadata": {
        "AWSAccountId": ACCOUNT, "KeyId": key_id, "Arn": arn, "CreationDate": NOW,
        "Enabled": True, "KeyState": "Enabled", "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT", "MultiRegion": False,
    }}, {"KeyId": arn})
    stubber.add_response("get_key_policy", {"Policy": json.dumps(ALLOW)}, {"KeyId": arn, "PolicyName": "default"})
    stubber.add_response("list_grants", {"Grants": [], "Truncated": False}, {"KeyId": arn})


def test_empty_real_sdk_inventory_keeps_unknown_coverage(sdk):
    stubbers, _ = sdk
    basic(stubbers)
    progress = []
    result = aws.collect_inventory(None, [REGION], progress=lambda amount, message: progress.append((amount, message)))
    assert result["source"] == "live_aws"
    assert result["account_id"] == ACCOUNT
    assert result["resources"] == []
    assert {gap["service"] for gap in result["gaps"]} >= {"organizations", "sts", "application", "collection", "iam"}
    assert progress[0][0] == 5 and progress[-1][0] == 100
    assert all(isinstance(message, str) for _, message in progress)
    json.dumps(result)
    InventoryPayload.model_validate(result)


def test_pagination_retains_first_page_and_sanitizes_later_denial(sdk):
    stubbers, _ = sdk
    stubbers["ec2"].add_response("describe_instances", {
        "Reservations": [{"Instances": [{"InstanceId": "i-1234567890abcdef0", "State": {"Name": "running"}}]}], "NextToken": "next",
    }, {})
    stubbers["ec2"].add_client_error("describe_instances", service_error_code="UnauthorizedOperation", service_message="secret-external-id-and-token", expected_params={"NextToken": "next"})
    stubbers["ec2"].add_response("describe_volumes", {"Volumes": []}, {})
    stubbers["ec2"].add_response("describe_snapshots", {"Snapshots": []}, {"OwnerIds": ["self"]})
    stubbers["backup"].add_response("list_backup_vaults", {"BackupVaultList": []}, {})
    stubbers["kms"].add_response("list_keys", {"Keys": []}, {})
    stubbers["iam"].add_response("list_roles", {"Roles": []}, {})
    result = aws.collect_inventory(None, [REGION])
    assert len(result["resources"]) == 1
    assert any(gap["operation"] == "describe_instances" and "UnauthorizedOperation" in gap["message"] for gap in result["gaps"])
    assert "secret-external-id-and-token" not in json.dumps(result)


def test_ebs_backup_uses_snapshot_encryption_not_vault_key(sdk):
    stubbers, _ = sdk
    basic(stubbers, snapshots=[{
        "SnapshotId": "snap-1234567890abcdef0", "OwnerId": ACCOUNT, "VolumeId": "vol-1234567890abcdef0",
        "Encrypted": True, "KmsKeyId": KEY, "State": "completed", "StartTime": NOW,
    }], vaults=[{"BackupVaultName": "Protected", "BackupVaultArn": VAULT, "EncryptionKeyArn": VAULT_KEY}], keys=[{"KeyId": KEY.rsplit("/", 1)[-1], "KeyArn": KEY}, {"KeyId": VAULT_KEY.rsplit("/", 1)[-1], "KeyArn": VAULT_KEY}])
    stubbers["backup"].add_response("describe_backup_vault", {"BackupVaultName": "Protected", "BackupVaultArn": VAULT, "EncryptionKeyArn": VAULT_KEY, "Locked": True, "LockDate": NOW - timedelta(days=1)}, {"BackupVaultName": "Protected"})
    stubbers["backup"].add_client_error("get_backup_vault_access_policy", service_error_code="ResourceNotFoundException", expected_params={"BackupVaultName": "Protected"})
    point = {"RecoveryPointArn": SNAPSHOT, "ResourceArn": VOLUME, "ResourceType": "EBS", "Status": "COMPLETED", "CreationDate": NOW, "IsEncrypted": True}
    stubbers["backup"].add_response("list_recovery_points_by_backup_vault", {"RecoveryPoints": [point]}, {"BackupVaultName": "Protected"})
    stubbers["backup"].add_response("describe_recovery_point", point, {"BackupVaultName": "Protected", "RecoveryPointArn": SNAPSHOT})
    stubbers["backup"].add_response("get_recovery_point_restore_metadata", {"RecoveryPointArn": SNAPSHOT, "RestoreMetadata": {"volumeType": "gp3", "encrypted": "true"}}, {"BackupVaultName": "Protected", "RecoveryPointArn": SNAPSHOT})
    key_details(stubbers["kms"], KEY)
    key_details(stubbers["kms"], VAULT_KEY)
    result = aws.collect_inventory(None, [REGION])
    resources = {r["id"]: r for r in result["resources"]}
    point_id = f"recovery-point::{SNAPSHOT}"
    assert resources[SNAPSHOT]["type"] == "ebs_snapshot"
    assert resources[point_id]["properties"]["required_key_ids"] == [KEY]
    assert resources[point_id]["properties"]["restore_metadata_complete"] is True
    assert resources[point_id]["properties"]["encryption_association_complete"] is True
    assert {"source": point_id, "target": KEY, "kind": "encrypted_by"} in result["relationships"]
    assert {"source": point_id, "target": VAULT_KEY, "kind": "encrypted_by"} not in result["relationships"]
    assert {"source": VAULT, "target": VAULT_KEY, "kind": "vault_encryption_key"} in result["relationships"]
    assert resources[VAULT]["properties"]["lock_mode"] == "compliance"
    assert resources[VAULT]["properties"]["access_policy_complete"] is True
    assert resources[KEY]["properties"]["grants_complete"] is True
    assert not any(g["operation"] == "get_backup_vault_access_policy" for g in result["gaps"])
    InventoryPayload.model_validate(result)


def test_role_policies_trust_and_boundary_are_collected(sdk):
    stubbers, _ = sdk
    boundary_arn = f"arn:aws:iam::{ACCOUNT}:policy/RecoveryBoundary"
    managed_arn = f"arn:aws:iam::{ACCOUNT}:policy/RecoveryPolicy"
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}}]}
    role = {"Path": "/", "RoleName": "Recovery", "RoleId": "AROAABCDEFGHIJKLMNOP", "Arn": ROLE, "CreateDate": NOW, "AssumeRolePolicyDocument": quote(json.dumps(trust))}
    basic(stubbers, roles=[role])
    stubbers["iam"].add_response("get_role", {"Role": {**role, "PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary_arn}}}, {"RoleName": "Recovery"})
    stubbers["iam"].add_response("list_role_policies", {"PolicyNames": ["Inline"]}, {"RoleName": "Recovery"})
    stubbers["iam"].add_response("get_role_policy", {"RoleName": "Recovery", "PolicyName": "Inline", "PolicyDocument": json.dumps(ALLOW)}, {"RoleName": "Recovery", "PolicyName": "Inline"})
    stubbers["iam"].add_response("list_attached_role_policies", {"AttachedPolicies": [{"PolicyName": "RecoveryPolicy", "PolicyArn": managed_arn}]}, {"RoleName": "Recovery"})
    for arn in (managed_arn, boundary_arn):
        stubbers["iam"].add_response("get_policy", {"Policy": {"Arn": arn, "DefaultVersionId": "v1"}}, {"PolicyArn": arn})
        stubbers["iam"].add_response("get_policy_version", {"PolicyVersion": {"Document": quote(json.dumps(ALLOW)), "VersionId": "v1", "IsDefaultVersion": True}}, {"PolicyArn": arn, "VersionId": "v1"})
    result = aws.collect_inventory(None, [REGION])
    principal = result["principals"][0]
    assert principal["trust_policy"] == trust
    assert principal["permissions_boundary"] == ALLOW
    assert principal["identity_policies"] == [ALLOW, ALLOW]
    assert principal["coverage"]["identity_policies_complete"] is True
    assert principal["coverage"]["boundary_complete"] is True
    assert principal["coverage"]["session_policies"] == "unknown"


def test_denied_snapshot_association_stays_unknown(sdk):
    stubbers, _ = sdk
    basic(stubbers, vaults=[{"BackupVaultName": "Protected", "BackupVaultArn": VAULT}])
    stubbers["backup"].add_response("describe_backup_vault", {"BackupVaultName": "Protected", "Locked": False}, {"BackupVaultName": "Protected"})
    stubbers["backup"].add_response("get_backup_vault_access_policy", {"Policy": json.dumps(ALLOW)}, {"BackupVaultName": "Protected"})
    point = {"RecoveryPointArn": SNAPSHOT, "ResourceArn": VOLUME, "ResourceType": "EBS", "Status": "COMPLETED", "IsEncrypted": True}
    stubbers["backup"].add_response("list_recovery_points_by_backup_vault", {"RecoveryPoints": [point]}, {"BackupVaultName": "Protected"})
    stubbers["backup"].add_response("describe_recovery_point", point, {"BackupVaultName": "Protected", "RecoveryPointArn": SNAPSHOT})
    stubbers["backup"].add_client_error("get_recovery_point_restore_metadata", service_error_code="AccessDeniedException", expected_params={"BackupVaultName": "Protected", "RecoveryPointArn": SNAPSHOT})
    stubbers["ec2"].add_client_error("describe_snapshots", service_error_code="UnauthorizedOperation", expected_params={"SnapshotIds": ["snap-1234567890abcdef0"], "OwnerIds": ["self"]})
    result = aws.collect_inventory(None, [REGION])
    point = next(r for r in result["resources"] if r["type"] == "recovery_point")
    assert point["properties"]["encryption_evidence"] == "unknown"
    assert point["properties"]["encryption_association_complete"] is False
    assert point["properties"]["restore_metadata_complete"] is False
    assert any(g["operation"] == "resolve_backup_encryption" for g in result["gaps"])


def test_partial_ec2_backup_snapshot_association_is_not_complete(sdk):
    stubbers, _ = sdk
    image_arn = f"arn:aws:ec2:{REGION}:{ACCOUNT}:image/ami-1234567890abcdef0"
    basic(stubbers, snapshots=[{
        "SnapshotId": "snap-1234567890abcdef0", "OwnerId": ACCOUNT, "Encrypted": False, "State": "completed",
    }], vaults=[{"BackupVaultName": "Protected", "BackupVaultArn": VAULT}])
    stubbers["backup"].add_response("describe_backup_vault", {"BackupVaultName": "Protected", "Locked": False}, {"BackupVaultName": "Protected"})
    stubbers["backup"].add_response("get_backup_vault_access_policy", {}, {"BackupVaultName": "Protected"})
    point = {"RecoveryPointArn": image_arn, "ResourceArn": f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-1234567890abcdef0", "ResourceType": "EC2", "Status": "COMPLETED"}
    stubbers["backup"].add_response("list_recovery_points_by_backup_vault", {"RecoveryPoints": [point]}, {"BackupVaultName": "Protected"})
    stubbers["backup"].add_response("describe_recovery_point", point, {"BackupVaultName": "Protected", "RecoveryPointArn": image_arn})
    stubbers["backup"].add_response("get_recovery_point_restore_metadata", {"RestoreMetadata": {}}, {"BackupVaultName": "Protected", "RecoveryPointArn": image_arn})
    stubbers["ec2"].add_response("describe_images", {"Images": [{"ImageId": "ami-1234567890abcdef0", "BlockDeviceMappings": [
        {"DeviceName": "/dev/sda1", "Ebs": {"SnapshotId": "snap-1234567890abcdef0"}},
        {"DeviceName": "/dev/sdb", "Ebs": {"SnapshotId": "snap-2222222222abcdef0"}},
    ]}]}, {"ImageIds": ["ami-1234567890abcdef0"], "Owners": ["self"]})
    stubbers["ec2"].add_client_error("describe_snapshots", service_error_code="UnauthorizedOperation", expected_params={"SnapshotIds": ["snap-2222222222abcdef0"], "OwnerIds": ["self"]})
    result = aws.collect_inventory(None, [REGION])
    recovery = next(r for r in result["resources"] if r["type"] == "recovery_point")
    assert recovery["properties"]["snapshot_ids"] == [SNAPSHOT]
    assert recovery["properties"]["encryption_association_complete"] is False
    assert recovery["properties"]["encryption_evidence"] == "unknown"
    assert recovery["properties"]["encrypted"] is None


def test_callback_cancellation_propagates_and_closes_clients():
    closed = []
    class Client:
        def close(self):
            closed.append(True)
    class Session:
        def client(self, *args, **kwargs):
            return Client()
    class Cancelled(Exception):
        pass
    def cancel(*args):
        raise Cancelled()
    inventory = aws._Inventory(Session(), "aws", ACCOUNT, [REGION], NOW.isoformat(), cancel)
    inventory.client("iam", REGION)
    with pytest.raises(Cancelled):
        try:
            inventory.notify(5, "Reading")
        finally:
            inventory.close()
    assert closed == [True]


def test_policy_decoder_preserves_literal_percent_escapes():
    inventory = aws._Inventory(None, "aws", ACCOUNT, [REGION], NOW.isoformat(), None)
    policy = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/path%2Fitem"}]}
    assert inventory.policy(json.dumps(policy), "iam", REGION, "get_role_policy", ROLE) == policy
    assert inventory.policy(quote(json.dumps(policy)), "iam", REGION, "get_role_policy", ROLE) == policy


@pytest.mark.parametrize("regions,role,external", [
    ([], None, None), (["bad region"], None, None), ([REGION] * 9, None, None),
    ([REGION], "arn:aws:iam::123:role/x", None), ([REGION], None, "external-id"),
    ([REGION], ROLE, "has spaces"),
])
def test_invalid_configuration_never_creates_session(monkeypatch, regions, role, external):
    monkeypatch.setattr(aws.boto3, "Session", lambda **kwargs: pytest.fail("Invalid configuration must not reach the SDK"))
    with pytest.raises(aws.AWSCollectionError):
        aws._session(None, regions, role, external)


def test_profile_listing_never_resolves_credentials(monkeypatch):
    class Session:
        available_profiles = ["production", "read-only"]
        region_name = REGION
    monkeypatch.setattr(aws.boto3, "Session", lambda: Session())
    assert aws.list_profiles() == {"profiles": ["production", "read-only"], "default_region": REGION}


def test_sts_assume_role_credentials_stay_in_memory(monkeypatch):
    session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION)
    sts = session.client("sts", region_name=REGION)
    stubber = Stubber(sts)
    stubber.add_response("assume_role", {
        "Credentials": {"AccessKeyId": "ASIATESTACCESSKEY1234", "SecretAccessKey": "never-persist-this-secret", "SessionToken": "never-persist-this-token", "Expiration": NOW + timedelta(hours=1)},
        "AssumedRoleUser": {"AssumedRoleId": "AROAABCDEFGHIJKLMNOP:CloudSentinelReadOnly", "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/Recovery/CloudSentinelReadOnly"},
    }, {"RoleArn": ROLE, "RoleSessionName": "CloudSentinelReadOnly", "DurationSeconds": 3600, "ExternalId": "read-only-external-id"})
    stubber.activate()
    captured = []

    class Configured:
        available_profiles = []
        _session = session._session
        profile_name = session.profile_name
        def get_available_regions(self, service, partition_name):
            return [REGION] if partition_name == "aws" else []
        def client(self, service, **kwargs):
            assert service == "sts"
            return sts

    assumed = object()
    def factory(**kwargs):
        if not kwargs:
            return Configured()
        captured.append(kwargs)
        return assumed
    monkeypatch.setattr(aws.boto3, "Session", factory)
    result, partition, regions = aws._session(None, [REGION], ROLE, "read-only-external-id")
    assert result is assumed and partition == "aws" and regions == [REGION]
    assert captured[0]["aws_session_token"] == "never-persist-this-token"
    assert "external_id" not in captured[0]
    stubber.assert_no_pending_responses()
    stubber.deactivate()


def test_bad_profile_and_partition_rejected(monkeypatch):
    static_session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION)
    class Configured:
        available_profiles = ["read-only"]
        _session = static_session._session
        profile_name = static_session.profile_name
        def get_available_regions(self, service, partition_name):
            return [REGION] if partition_name == "aws" else ["cn-north-1"] if partition_name == "aws-cn" else []
    monkeypatch.setattr(aws.boto3, "Session", lambda **kwargs: Configured())
    with pytest.raises(aws.AWSCollectionError, match="not configured"):
        aws._session("missing", [REGION], None, None)
    with pytest.raises(aws.AWSCollectionError, match="single AWS partition"):
        aws._session(None, [REGION, "cn-north-1"], None, None)
    with pytest.raises(aws.AWSCollectionError, match="same AWS partition"):
        aws._session(None, [REGION], "arn:aws-cn:iam::123456789012:role/Recovery", None)
