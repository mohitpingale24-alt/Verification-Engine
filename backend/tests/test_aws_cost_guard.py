"""No account, paid resource, credential process or network request is used."""

from datetime import datetime, timezone

import boto3
import pytest
from botocore.stub import Stubber

from app import aws_collector as aws
from app import aws_cost_guard as guard
from app.schemas import InventoryPayload


REGION = "us-east-1"
ACCOUNT = "123456789012"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/Recovery"


def sdk_client(service, **options):
    return boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION).client(service, **options)


@pytest.mark.parametrize("service,operation", [
    ("iam", "list_roles"), ("iam", "ListRoles"), ("iam", "iam:GetRole"),
    ("sts", "get_caller_identity"), ("sts", "sts:AssumeRole"),
])
def test_only_explicit_free_requests_are_allowed(service, operation):
    guard.require_free_request(service, operation)


@pytest.mark.parametrize("service,operation", [
    ("ec2", "describe_instances"), ("backup", "list_backup_vaults"), ("kms", "describe_key"),
    ("kms", "encrypt"), ("kms", "generate_data_key"), ("backup", "start_restore_job"),
    ("iam", "put_role_policy"), ("iam", "create_role"), ("sts", "get_session_token"),
    ("iam", "get_access_key_last_used"), ("iam", "future_read_operation"),
    ("accessanalyzer", "list_analyzers"), ("iam", "kms:GetRole"), ("iam", "get-role"),
    ("unknown", "get_role"),
])
def test_writes_chargeable_unverified_reads_and_unknown_requests_fail_closed(service, operation):
    with pytest.raises(guard.AWSRequestCostBlocked, match="No request was sent"):
        guard.require_free_request(service, operation)


def test_policy_is_fixed_and_public_status_states_account_cost_limit():
    with pytest.raises(TypeError):
        guard.REQUEST_ALLOWLIST["kms"] = frozenset({"DescribeKey"})
    with pytest.raises(AttributeError):
        guard.REQUEST_ALLOWLIST["iam"].add("CreateRole")
    status = guard.policy_status()
    assert status["allowed_services"] == ["iam", "sts"]
    assert status["blocked_services"] == ["ec2", "backup", "kms"]
    assert len(status["allowed_operations"]["iam"]) == 8
    assert len(status["allowed_operations"]["sts"]) == 2
    assert "Existing AWS resources" in status["direct_api_cost_scope"]
    assert status["supported_partitions"] == ["aws"]


def test_wrapper_denies_before_retrieving_any_sdk_method():
    class Client:
        def __getattr__(self, name):
            if name == "meta":
                return None
            pytest.fail("The denied method must never be accessed")
    wrapped = guard.guard_client(Client(), "iam")
    with pytest.raises(guard.AWSRequestCostBlocked):
        wrapped.put_role_policy(RoleName="Recovery", PolicyName="Danger", PolicyDocument="{}")


def test_direct_sdk_operation_has_second_guard_before_stubber_or_network():
    client = sdk_client("kms")
    with Stubber(client) as stubber:
        stubber.add_response("generate_data_key", {"KeyId": "test-key", "CiphertextBlob": b"test", "Plaintext": b"test"}, {"KeyId": "test-key", "KeySpec": "AES_256"})
        guard.guard_client(client, "kms")
        with pytest.raises(guard.AWSRequestCostBlocked):
            client.generate_data_key(KeyId="test-key", KeySpec="AES_256")
        assert len(stubber._queue) == 1
    client.close()


def test_allowed_pagination_and_each_hidden_followup_request_is_guarded(monkeypatch):
    client = sdk_client("iam")
    with Stubber(client) as stubber:
        stubber.add_response("list_roles", {"Roles": [], "IsTruncated": True, "Marker": "next"}, {})
        stubber.add_response("list_roles", {"Roles": [], "IsTruncated": False}, {"Marker": "next"})
        wrapped = guard.guard_client(client, "iam")
        pages = iter(wrapped.get_paginator("list_roles").paginate())
        assert next(pages)["Marker"] == "next"
        monkeypatch.setattr(guard, "REQUEST_ALLOWLIST", {"sts": guard.REQUEST_ALLOWLIST["sts"]})
        with pytest.raises(guard.AWSRequestCostBlocked):
            next(pages)
        assert len(stubber._queue) == 1
    client.close()


def test_blocked_paginator_never_accesses_sdk_paginator():
    class Client:
        meta = None
        def get_paginator(self, name):
            pytest.fail("A blocked paginator must never be obtained")
    with pytest.raises(guard.AWSRequestCostBlocked):
        guard.guard_client(Client(), "ec2").get_paginator("describe_instances")


def test_collector_blocks_read_and_pages_before_client_access():
    class Client:
        def __getattr__(self, name):
            pytest.fail("A blocked SDK operation must never be accessed")
    inventory = aws._Inventory(None, "aws", ACCOUNT, [REGION], datetime.now(timezone.utc).isoformat(), None)
    assert inventory.read(Client(), "kms", REGION, "get_key_policy", "key") is None
    assert list(inventory.pages(Client(), "ec2", REGION, "describe_instances")) == []
    assert {gap["operation"] for gap in inventory.gaps} == {"get_key_policy", "describe_instances"}
    assert all("evidence remains unknown" in gap["message"] for gap in inventory.gaps)


def test_default_collection_never_creates_blocked_service_clients(monkeypatch):
    clients = {service: sdk_client(service) for service in ("iam", "sts")}
    calls = []
    with Stubber(clients["sts"]) as sts, Stubber(clients["iam"]) as iam:
        sts.add_response("get_caller_identity", {"Account": ACCOUNT, "UserId": "AIDATEST", "Arn": ROLE}, {})
        iam.add_response("list_roles", {"Roles": [], "IsTruncated": False}, {})
        class Session:
            def client(self, service, **kwargs):
                calls.append(service)
                assert service in {"iam", "sts"}, "Unverified service client must never be created"
                assert kwargs["config"].ignore_configured_endpoint_urls is True
                return clients[service]
        monkeypatch.setattr(aws, "_session", lambda *_args: (Session(), "aws", [REGION]))
        progress = []
        inventory = aws.collect_inventory(regions=[REGION], progress=lambda amount, message: progress.append(message))
        sts.assert_no_pending_responses()
        iam.assert_no_pending_responses()
    assert calls == ["sts", "iam"]
    assert inventory["resources"] == []
    assert inventory["principals"] == []
    blocked = {gap["service"] for gap in inventory["gaps"] if gap["operation"] == "cost_policy"}
    assert blocked == {"ec2", "backup", "kms"}
    assert any("Skipping" in message for message in progress)
    assert any(gap["service"] == "application" for gap in inventory["gaps"])
    InventoryPayload.model_validate(inventory)


def test_custom_endpoint_is_rejected_before_any_request():
    client = sdk_client("sts", endpoint_url="https://billing.example.test")
    with pytest.raises(guard.AWSRequestCostBlocked, match="endpoints"):
        guard.guard_client(client, "sts")
    client.close()


@pytest.mark.parametrize("endpoint", [
    "https://amazonaws.com", "https://api.aws", "https://user@sts.us-east-1.amazonaws.com",
    "https://user:password@sts.us-east-1.amazonaws.com", "https://sts.us-east-1.amazonaws.com:8443",
    "http://sts.us-east-1.amazonaws.com", "https://sts.us-east-1.amazonaws.com:invalid",
])
def test_bare_malformed_or_userinfo_endpoints_are_rejected(endpoint):
    client = sdk_client("sts")
    # Set the already constructed SDK client's endpoint directly: boto3 may
    # reject malformed URLs itself before the cost guard gets to inspect them.
    client.meta._endpoint_url = endpoint
    with pytest.raises(guard.AWSRequestCostBlocked, match="endpoints"):
        guard.guard_client(client, "sts")
    client.close()


def test_standard_https_port_remains_allowed():
    client = sdk_client("sts")
    client.meta._endpoint_url = "https://sts.us-east-1.amazonaws.com:443"
    guard.guard_client(client, "sts")
    client.close()


@pytest.mark.parametrize("region", ["cn-north-1", "us-gov-west-1"])
def test_sdk_guard_rejects_unverified_partition_even_outside_collector(region):
    client = sdk_client("sts", region_name=region)
    with pytest.raises(guard.AWSRequestCostBlocked, match="commercial AWS Regions only"):
        guard.guard_client(client, "sts")
    client.close()


def test_configured_endpoint_overrides_are_ignored(monkeypatch, tmp_path):
    config = tmp_path / "config"
    config.write_text("[default]\nregion = us-east-1\nendpoint_url = https://config.example.test\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing"))
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://environment.example.test")
    monkeypatch.setenv("AWS_ENDPOINT_URL_STS", "https://sts.example.test")
    client = sdk_client("sts", config=aws.SDK_CONFIG)
    assert client.meta.endpoint_url.endswith(".amazonaws.com")
    guard.guard_client(client, "sts")
    client.close()


def test_credential_process_is_rejected_without_executing_it(monkeypatch, tmp_path):
    marker = tmp_path / "process-executed"
    config = tmp_path / "config"
    config.write_text(f"[profile unsafe]\nregion = us-east-1\ncredential_process = touch {marker}\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing"))
    with pytest.raises(aws.AWSCollectionError, match="unsupported automatic credential source"):
        aws._session("unsafe", [REGION], None, None)
    assert not marker.exists()


@pytest.mark.parametrize("setting", [
    "role_arn = arn:aws:iam::123456789012:role/Automatic",
    "web_identity_token_file = /not-opened",
    "sso_session = corporate", "login_session = unavailable",
    "credential_source = Ec2InstanceMetadata",
])
def test_automatic_network_credential_profiles_are_rejected(monkeypatch, tmp_path, setting):
    config = tmp_path / "config"
    config.write_text(f"[profile unsafe]\nregion = us-east-1\n{setting}\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing"))
    with pytest.raises(aws.AWSCollectionError, match="unsupported automatic credential source"):
        aws._session("unsafe", [REGION], None, None)


def test_resolver_keeps_only_local_static_sources():
    session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION)
    aws._restrict_credentials(session)
    methods = {provider.METHOD for provider in session._session.get_component("credential_provider").providers}
    assert methods <= set(guard.SUPPORTED_CREDENTIAL_PROVIDERS)
    assert "custom-process" not in methods
    assert "iam-role" not in methods and "container-role" not in methods


def test_session_without_inspectable_credential_resolver_is_rejected():
    with pytest.raises(aws.AWSCollectionError, match="no inspectable credential resolver"):
        aws._restrict_credentials(object())


def test_non_botocore_session_cannot_bypass_credential_restrictions():
    class Unverified:
        _session = object()
    with pytest.raises(aws.AWSCollectionError, match="no inspectable credential resolver"):
        aws._restrict_credentials(Unverified())


def test_session_with_unsupported_credential_resolver_is_rejected(monkeypatch):
    session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION)
    get_component = session._session.get_component
    monkeypatch.setattr(session._session, "get_component", lambda name: object() if name == "credential_provider" else get_component(name))
    with pytest.raises(aws.AWSCollectionError, match="no supported credential resolver"):
        aws._restrict_credentials(session)


@pytest.mark.parametrize("region", ["cn-north-1", "us-gov-west-1"])
def test_unverified_partitions_are_rejected_before_client_creation(monkeypatch, region):
    static_session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION)
    class Session:
        available_profiles = []
        _session = static_session._session
        profile_name = static_session.profile_name
        def get_available_regions(self, service, partition_name):
            return [REGION] if partition_name == "aws" else ["cn-north-1"] if partition_name == "aws-cn" else ["us-gov-west-1"]
        def client(self, *args, **kwargs):
            pytest.fail("No AWS client can be created for an unverified partition")
    monkeypatch.setattr(aws.boto3, "Session", lambda **kwargs: Session())
    with pytest.raises(aws.AWSCollectionError, match="commercial AWS Regions only"):
        aws._session(None, [region], None, None)
