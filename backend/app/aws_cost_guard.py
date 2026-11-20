"""Fail closed before AWS requests whose direct API cost is not documented free.

The allowlist is deliberately smaller than the set of read-only AWS operations.
It is not a free-tier allowance and does not promise that an existing account's
resources or separately configured logging will stop accruing charges.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit


POLICY_ID = "documented_free_metadata_v1"
CHECKED_ON = "2026-10-11"
FREE_SERVICE_REFERENCE = "https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html"

# AWS's IAM introduction explicitly lists IAM and STS as offered at no
# additional charge. Access Analyzer features are not included. These exact
# operations cover the collector's role inventory and existing credential flow.
# Never expand this policy from an operation's name or read-only classification.
REQUEST_ALLOWLIST = MappingProxyType({
    "iam": frozenset({
        "ListRoles", "GetRole", "ListRolePolicies", "GetRolePolicy",
        "ListAttachedRolePolicies", "GetPolicy", "GetPolicyVersion", "GetInstanceProfile",
    }),
    "sts": frozenset({"GetCallerIdentity", "AssumeRole"}),
})
REFERENCE_DETAILS = MappingProxyType({
    "iam": MappingProxyType({"url": FREE_SERVICE_REFERENCE, "checked_on": CHECKED_ON}),
    "sts": MappingProxyType({"url": FREE_SERVICE_REFERENCE, "checked_on": CHECKED_ON}),
})
BLOCKED_COLLECTOR_SERVICES = ("ec2", "backup", "kms")
SUPPORTED_CREDENTIAL_PROVIDERS = ("env", "shared-credentials-file", "config-file")


class AWSRequestCostBlocked(ValueError):
    """The request is outside the fixed, documented-free operation policy."""


def _normalized_operation(service: str, operation: str) -> str:
    if not isinstance(operation, str):
        return ""
    if ":" in operation:
        prefix, operation = operation.split(":", 1)
        if prefix.lower() != service:
            return ""
    # Botocore method names and provider operation names identify the same API.
    # Other punctuation remains significant and cannot accidentally match.
    return operation.replace("_", "").lower()


def service_is_allowed(service: str) -> bool:
    return isinstance(service, str) and bool(REQUEST_ALLOWLIST.get(service.lower()))


def require_free_request(service: str, operation: str) -> None:
    service = service.lower() if isinstance(service, str) else "unknown"
    normalized = _normalized_operation(service, operation)
    approved = REQUEST_ALLOWLIST.get(service, ())
    if not normalized or normalized not in {_normalized_operation(service, item) for item in approved}:
        # Do not include request arguments, credential material or arbitrary
        # operation text in a user-facing error or persisted inventory gap.
        raise AWSRequestCostBlocked(
            f"Request blocked by {POLICY_ID}: this {service} operation is outside the documented-free "
            "IAM role metadata and STS allowlist. No request was sent; its evidence remains unknown."
        )


def policy_status() -> dict:
    """Public policy description, without SDK configuration or credentials."""
    return {
        "id": POLICY_ID,
        "checked_on": CHECKED_ON,
        "allowed_services": sorted(REQUEST_ALLOWLIST),
        "blocked_services": list(BLOCKED_COLLECTOR_SERVICES),
        "allowed_operations": {service: sorted(operations) for service, operations in REQUEST_ALLOWLIST.items()},
        "references": {service: dict(details) for service, details in REFERENCE_DETAILS.items()},
        "supported_partitions": ["aws"],
        "credential_sources": ["environment", "shared static credentials", "static profile credentials", "explicit existing STS role"],
        "endpoint_scope": "Configured endpoint overrides are ignored; only commercial AWS HTTPS endpoints are permitted.",
        "direct_api_cost_scope": (
            "Only these documented-free IAM and STS API requests are permitted. Existing AWS resources, "
            "separately configured logging and other account activity can still generate charges. "
            "EC2, Backup and KMS collection is blocked because zero-cost requests were not established; "
            "free-tier credits and request allowances are not used as a guarantee."
        ),
    }


class _CostSafeClient:
    """Gate method access and leave a second guard on every SDK request."""

    def __init__(self, client: Any, service: str):
        self._client = client
        self._service = service

    def close(self):
        return self._client.close()

    def can_paginate(self, operation: str) -> bool:
        require_free_request(self._service, operation)
        return self._client.can_paginate(operation)

    def get_paginator(self, operation: str):
        require_free_request(self._service, operation)
        # Each paginator page goes through the SDK event guard as well. A
        # paginator cannot issue an unapproved follow-up request.
        return self._client.get_paginator(operation)

    def __getattr__(self, name: str):
        # The collector needs no other SDK helpers, waiters or private methods.
        # Gate before retrieving a possibly dangerous bound SDK operation.
        require_free_request(self._service, name)
        method = getattr(self._client, name)

        def request(**params):
            require_free_request(self._service, name)
            return method(**params)

        return request


def guard_client(client: Any, service: str):
    """Wrap the SDK and reject any direct call before parameter serialization.

    The event hook also covers raw SDK clients used inside paginator objects.
    It executes before request construction/signing/transmission, including
    when tests use botocore Stubber rather than a network endpoint.
    """
    service = service.lower()
    if isinstance(client, _CostSafeClient):
        if client._service != service:
            raise AWSRequestCostBlocked("The SDK client service does not match its cost policy.")
        return client
    metadata = getattr(client, "meta", None)
    if metadata is not None:
        actual_service = metadata.service_model.service_name
        if actual_service != service:
            raise AWSRequestCostBlocked("The SDK client service does not match its cost policy.")
        if metadata.partition != "aws":
            raise AWSRequestCostBlocked("The documented-free request policy currently supports commercial AWS Regions only.")
        try:
            endpoint = urlsplit(metadata.endpoint_url)
            hostname = endpoint.hostname or ""
            verified_endpoint = (
                endpoint.scheme == "https"
                and endpoint.username is None and endpoint.password is None
                and endpoint.port in (None, 443)
                and (hostname.endswith(".amazonaws.com") or hostname.endswith(".api.aws"))
            )
        except (TypeError, ValueError):
            verified_endpoint = False
        if not verified_endpoint:
            raise AWSRequestCostBlocked("Custom or unverified AWS endpoints are outside the documented-free request policy.")

        def before_request(model, **_kwargs):
            require_free_request(service, model.name)

        metadata.events.register_first(
            f"before-parameter-build.{metadata.service_model.service_id.hyphenize()}.*",
            before_request,
            unique_id=f"cloudsentinel-{POLICY_ID}",
        )
    return _CostSafeClient(client, service)
