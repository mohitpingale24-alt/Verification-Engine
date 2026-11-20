# Connect existing AWS access within the free request policy

CloudSentinel permits only documented-free IAM role metadata and STS identity/session requests. The fixed policy `documented_free_metadata_v1`, checked on 11 October 2026, blocks every other operation before transmission. EC2, Backup and KMS collection is skipped with explicit gaps because unconditional zero request cost was not established. There is no production bypass for full collection. Analysis and hardening run locally and produce reports and proposals; they do not apply controls to AWS.

The current owner has no AWS account. No actual connection, resource creation or restore was performed. Local development, imports and [account-free validation](account-free-validation.md) continue without an account or purchase. A real inventory still requires existing authorized access or a genuine export; generated test inputs are not a substitute. Imports retain the existing supported offline analysis coverage.

## Cost scope

AWS explicitly states that IAM and STS are offered at no additional charge. This policy allows only the exact operations below, not every IAM feature or anything named `Get`, `List` or `Describe`. It does not rely on credits or free-tier quotas. [AWS service cost information](https://docs.aws.amazon.com/IAM/latest/UserGuide/introduction.html).

KMS pricing includes request charges beyond a shared allowance; no unconditional exemption was established for the collector's metadata operations. EC2 and Backup metadata reads also remain outside the allowlist because their exact zero request cost was not established. This is a conservative evidence decision, not a claim that every blocked read is billed. [KMS pricing](https://aws.amazon.com/kms/pricing/), [EC2 pricing](https://aws.amazon.com/ec2/pricing/), [Backup pricing](https://aws.amazon.com/backup/pricing/).

Existing AWS resources and separately configured logging can still incur charges. For example, additional CloudTrail management-event copies, Lake ingestion and S3 log storage have separate pricing. The request policy therefore does not guarantee a zero bill for an entire account. The connector does not create or alter logging. [CloudTrail pricing](https://aws.amazon.com/cloudtrail/pricing/).

`CSX_CLOUD_ACCESS_ENABLED=false` blocks all live collection, including queued scans. Enabling it retains the fixed cost policy. It never enables restores, resource provisioning, KMS changes or policy installation.

## Configure credentials on the server

Use existing static credentials from the server environment, shared credentials file or static AWS configuration profile. A dedicated existing role can be selected explicitly as described below. Profile names are visible in the connection screen; the browser never requests access keys.

Automatic credential processes, SSO/login, web identity, instance metadata, container metadata and profile role chains are rejected before credential resolution. This prevents ancillary requests or external programs from bypassing the request policy. In a container, mount the static credentials/configuration read-only or supply static environment credentials; workload metadata providers are not supported by this policy.

The UI can optionally assume a supplied existing IAM role ARN using the selected profile. The calling identity and role trust must authorize `sts:AssumeRole`, including the expected external ID when required. CloudSentinel creates a one-hour session in memory. It does not save temporary keys, session tokens, or external IDs with the inventory. Long scans can outlast the session; expired-token failures remain explicit collection gaps. No session refresh is implied.

Select one to eight commercial AWS Regions supported by the installed SDK. The policy currently permits only the `aws` partition; AWS GovCloud and China are rejected. Only AWS HTTPS endpoints are permitted, configured endpoint overrides are ignored, and custom endpoints are rejected. The explicit role ARN must use the same commercial partition.

## Exact permitted requests

The permitted IAM requests are `ListRoles`, `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion` and `GetInstanceProfile`. The permitted STS requests are `GetCallerIdentity` and `AssumeRole`. All unknown operations are denied before request transmission, including paginator requests. The application policy cannot be widened through a scan parameter or environment setting.

Use the following IAM read permissions and scope resource actions where AWS permits it. The role's boundary and applicable organization controls must permit the reads. Optional `sts:AssumeRole` permission is separate and should target the supplied existing role ARN.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "CloudSentinelInventoryReads",
    "Effect": "Allow",
    "Action": [
      "iam:ListRoles",
      "iam:GetRole",
      "iam:ListRolePolicies",
      "iam:GetRolePolicy",
      "iam:ListAttachedRolePolicies",
      "iam:GetPolicy",
      "iam:GetPolicyVersion",
      "iam:GetInstanceProfile"
    ],
    "Resource": "*"
  }]
}
```

`sts:GetCallerIdentity` identifies the effective account before collection. AWS documents that this operation does not require an allow permission. CloudSentinel refuses to create an inventory if caller identity or initial credential resolution fails. [AWS GetCallerIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)

## Live evidence and offline parsers

| Area | Live policy behavior |
|---|---|
| IAM | Role trust, inline/managed policy documents, default versions and boundaries. `GetInstanceProfile` is permitted if an existing reference is available; skipped EC2 collection does not discover those references. |
| STS | Effective caller account identity and optional explicitly requested existing role session. |
| EC2/EBS | No live request; cost-policy gap records missing workload, volume, snapshot and encryption associations. |
| AWS Backup | No live request; cost-policy gap records missing vault, recovery-point and restore metadata. |
| KMS | No live request; cost-policy gap records missing key state, policies, grants and encryption dependencies. |

SDK paginators traverse permitted pages. A later-page failure preserves already collected facts and records the failed operation. Each resource carries its source operation and observation timestamp. SDK clients use a five-second connection timeout, twenty-second read timeout, and at most three attempts under standard retry behavior. AWS failure messages are reduced to service error codes before storage; raw request headers, tokens and provider messages are not stored.

The broader EC2/EBS, Backup and KMS response parsers and encryption-association checks remain covered by offline SDK stubs. They do not enable those live requests. Genuine imported inventories can supply these supported fields without contacting AWS. The following identifier and dependency rules describe that offline data, not evidence collected by the restricted live connector.

An AWS Backup recovery-point ARN can equal the ARN of its underlying EBS snapshot. To keep both entities distinct, the inventory uses `recovery-point::{actual ARN}` as the recovery-point resource ID and stores the real ARN in `properties.arn` and `properties.recovery_point_arn`. Contracts and relationship endpoints refer to inventory IDs; authorization checks use the actual ARN.

## Imported encryption and restore evidence

For EC2/EBS evidence, the offline parsers distinguish underlying snapshots and their individual KMS keys from a vault's configured key, represented by `vault_encryption_key`. The latter does not prove which key encrypts an EBS recovery point. Genuine exports must retain these associations. AWS documents that EBS backups normally inherit source-volume encryption; EC2 AMIs can contain multiple snapshots with different keys. Restores can request different destination encryption. [AWS Backup encryption](https://docs.aws.amazon.com/aws-backup/latest/devguide/encryption.html), [EBS restore metadata](https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-ebs.html)

If even one required EC2 snapshot cannot be resolved, `encryption_association_complete` is false and a gap records the missing association. Partially known keys are retained as evidence, with `encryption_evidence: "unknown"`; the collector never substitutes the vault key. Restore metadata contains original configuration facts and does not prove that a requested restore is authorized, compatible, or complete. [GetRecoveryPointRestoreMetadata](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_GetRecoveryPointRestoreMetadata.html)

Vault Lock is classified from a completed `DescribeBackupVault` response: no lock, governance, compliance during grace, or immutable compliance after `LockDate`. If the response is unavailable, mode is unknown. An absent access policy is distinguished from an unreadable policy. Retention fields and the original SDK facts remain available for analysis. [AWS DescribeBackupVault](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_DescribeBackupVault.html), [Vault Lock](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html)

## Coverage that remains unknown

Every live scan explicitly records these limits:

- EC2, Backup and KMS reads are blocked under the cost policy; their workload/recovery evidence stays unknown.
- Effective inherited organization SCPs and RCPs are not collected.
- Existing STS sessions, session policies, revocation propagation and identity-provider controls are not observable from role configuration.
- IAM users/groups and external-account principals are outside the role inventory.
- Collection is a sequence of reads, not an atomic snapshot. Concurrent configuration changes require reconciliation.
- Network, secrets, application consistency, approvals, restore timing and application success require a reviewed recovery contract and measured evidence.

AWS authorization depends on identity policies, resource policies, boundaries, session policies, applicable organization controls and request context. A collected allow policy does not establish effective permission by itself. These gaps deliberately prevent broad positive guarantees when relevant evidence is missing. [AWS policy evaluation](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)

Denied or skipped list calls can hide entire sets of resources. The inventory never claims account completeness. A role-only scan cannot establish workload recovery. Imported unsupported recovery-point/key types carry additional analysis gaps. The initial recovery semantics target EC2/EBS with single-Region symmetric customer-managed keys; imported metadata for other types remains inspectable.

## Verification

The collector's automated tests use real botocore service models and `Stubber` responses without contacting AWS. They check permitted requests, blocked operations, credential/endpoint restrictions, pagination, policy decoding, caller identity, explicit role sessions, retained gaps and sanitized failures. Broader resource/encryption parsers are exercised only offline; test helpers cannot widen the production policy. A passing suite is software/SDK-contract evidence. A real permitted scan remains pending. A controlled restore drill would be separate, potentially chargeable work outside this request policy.

Run the suite from the repository root:

```sh
PYTHONPATH=backend .venv/bin/python -m pytest backend/tests/test_aws_cost_guard.py backend/tests/test_aws_collector.py -q
```
