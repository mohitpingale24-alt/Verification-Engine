from __future__ import annotations

from datetime import datetime, timezone
import math
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Login(Strict):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def email_valid(cls, value):
        value = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value):
            raise ValueError("Enter a valid email address")
        return value


class Setup(Login):
    name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=128)


class TeamMemberCreate(Setup):
    role: Literal["collaborator", "reviewer"] = "collaborator"


class ChangePassword(Strict):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class ResetMemberPassword(Strict):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)
    new_password: str = Field(min_length=12, max_length=128)


class Scan(Strict):
    profile: str | None = Field(default=None, max_length=100)
    regions: list[str] = Field(min_length=1, max_length=8)
    role_arn: str | None = Field(default=None, max_length=2048)
    external_id: str | None = Field(default=None, max_length=1224)

    @field_validator("regions")
    @classmethod
    def region_valid(cls, regions):
        if any(not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d", x) for x in regions):
            raise ValueError("Use valid AWS region names")
        return list(dict.fromkeys(regions))

    @field_validator("role_arn")
    @classmethod
    def role_valid(cls, arn):
        # Same segment rule as Principal.arn_valid (A-1): a path
        # segment is one or more name characters, joined by single
        # slashes, so an empty segment (role//x, a trailing slash as
        # in role/x/) never matches. The old class [\\w+=,.@/-]+ let
        # the slash ride inside the repetition (Addendum 378 ruling).
        segment = r"[\w+=,.@-]+"
        path = segment + r"(?:/" + segment + r")*"
        if arn and not re.fullmatch(
            r"arn:(?:aws|aws-us-gov|aws-cn):iam::\d{12}:role/" + path, arn
        ):
            raise ValueError("Use an IAM role ARN")
        return arn


class Resource(Strict):
    id: str = Field(min_length=1, max_length=2048)
    type: Literal["ec2_instance", "ebs_volume", "recovery_point", "backup_vault", "kms_key", "iam_role", "ebs_snapshot",
                  "local_directory", "local_file", "git_repository", "sqlite_database", "sqlite_table",
                  "postgres_database", "postgres_table", "container", "container_image", "log_file",
                  "release_artifact", "backup_file", "sbom_component", "service", "local_process_identity", "docker_network", "docker_endpoint", "network_interface", "local_user", "local_group"]
    account_id: str
    region: str
    name: str
    properties: dict[str, Any] = Field(default_factory=dict)
    tags: dict[str, str] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)


class Principal(Strict):
    # F-J (P1 close-out): writer-side Principal.arn format validation.
    # The projection redacts ARNs, but nothing at the writer rejected a
    # malformed one — Principal.arn was a bare str. The accepted family
    # is the IAM principal family the collectors and contracts actually
    # store: iam user / role / group / federated-user, iam root, and
    # sts assumed-role sessions, on the aws / aws-us-gov / aws-cn
    # partitions, with a 12-digit account. Anything else (another
    # service, a short account, a bare string) is rejected at import
    # with 422, before any row is written. This mirrors Scan.role_valid
    # (which validates the different role_arn field) and uses the same
    # character class for path segments.
    arn: str = Field(max_length=2048)
    account_id: str
    name: str
    identity_policies: list[dict] = Field(default_factory=list)
    permissions_boundary: dict | None = None
    trust_policy: dict | None = None
    session_policies: list[dict] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)

    @field_validator("arn")
    @classmethod
    def arn_valid(cls, arn):
        # A path segment is one or more name characters; segments are
        # joined by single slashes, so an empty segment (user//, a
        # trailing slash as in role/x/) never matches. The old class
        # [\w+=,.@/-]+ let the slash ride inside the repetition.
        segment = r"[\w+=,.@-]+"
        path = segment + r"(?:/" + segment + r")*"
        if not re.fullmatch(
            r"arn:(?:aws|aws-us-gov|aws-cn):"
            r"(?:iam::\d{12}:(?:root|user/" + path + r"|role/" + path
            + r"|group/" + path + r"|federated-user/" + path + r")"
            r"|sts::\d{12}:assumed-role/" + path + r"/" + path + r")",
            arn,
        ):
            raise ValueError("Use a valid IAM principal ARN")
        return arn


class Relationship(Strict):
    source: str
    target: str
    kind: str


class Gap(Strict):
    service: str
    operation: str
    message: str
    region: str | None = None
    resource_id: str | None = None


class InventoryPayload(Strict):
    account_id: str = Field(min_length=1, max_length=32)
    regions: list[str] = Field(max_length=50)
    collected_at: datetime
    source: Literal["live_aws", "import"]
    resources: list[Resource] = Field(max_length=100000)
    principals: list[Principal] = Field(default_factory=list, max_length=10000)
    relationships: list[Relationship] = Field(default_factory=list, max_length=500000)
    gaps: list[Gap] = Field(default_factory=list, max_length=20000)

    @model_validator(mode="after")
    def unique_ids(self):
        if len({r.id for r in self.resources}) != len(self.resources):
            raise ValueError("Resource identifiers must be unique within an inventory")
        if len({p.arn for p in self.principals}) != len(self.principals):
            raise ValueError("Principal identifiers must be unique within an inventory")
        if self.collected_at.tzinfo is None:
            raise ValueError("collected_at must include a timezone")
        return self


class ImportInventory(Strict):
    name: str = Field(min_length=1, max_length=160)
    payload: InventoryPayload


class Destination(Strict):
    account_id: str
    region: str
    network_available: bool | None = None
    provisioning_available: bool | None = None
    compatible: bool | None = None
    restore_role_arn: str | None = None
    restore_metadata: dict[str, Any] = Field(default_factory=dict)
    declared_resources: list[str] = Field(default_factory=list)


class Operation(Strict):
    principal_arn: str
    action: str
    resource_arn: str
    context: dict[str, Any] = Field(default_factory=dict)


class Validation(Strict):
    description: str = Field(min_length=1, max_length=5000)
    evidence_status: Literal["declared", "measured"] = "declared"
    measured_restore_minutes: float | None = Field(default=None, gt=0, le=100000)
    artifact_reference: str | None = Field(default=None, max_length=2048)
    required_actions: list[Operation] = Field(default_factory=list)
    repair_step_minutes: dict[str, Annotated[float, Field(gt=0, le=100000, allow_inf_nan=False)]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def measurements(self):
        if self.evidence_status == "measured" and (not self.measured_restore_minutes or not self.artifact_reference):
            raise ValueError("Measured validation requires duration and an evidence reference")
        if any(not math.isfinite(x) or x <= 0 or x > 100000 for x in self.repair_step_minutes.values()):
            raise ValueError("Repair durations must be positive finite minutes")
        return self


class ContractBody(Strict):
    name: str = Field(min_length=1, max_length=160)
    snapshot_id: str = Field(min_length=1, max_length=2048)
    workload_id: str = Field(min_length=1, max_length=2048)
    compromised_principal_arn: str = Field(min_length=1, max_length=2048)
    recovery_principal_arn: str = Field(min_length=1, max_length=2048)
    independent_recovery_principal_arn: str | None = None
    backup_ids: list[str] = Field(min_length=1, max_length=100)
    required_key_ids: list[str] = Field(default_factory=list, max_length=100)
    rpo_minutes: int = Field(ge=0, le=5256000)
    rto_minutes: int | None = Field(default=None, gt=0, le=5256000)
    incident_at: datetime
    destination: Destination
    validation: Validation
    required_operations: list[Operation] = Field(default_factory=list, max_length=200)

    @field_validator("incident_at")
    @classmethod
    def timezone_required(cls, value):
        if value.tzinfo is None:
            raise ValueError("incident_at must include a timezone")
        return value.astimezone(timezone.utc)


ContainmentOperation = Literal["iam:PutRolePolicy", "kms:EnableKey", "kms:CancelKeyDeletion"]
ObservationField = Literal[
    "keys", "deleted", "unlocked", "denied_roles", "denied_keys", "attacker_roles",
    "changed_trust", "removed_boundaries",
]
RecoveryOperation = Literal[
    "sts:AssumeRole", "kms:CancelKeyDeletion", "kms:EnableKey", "backup:StartRestoreJob",
    "backup:WaitForRestoreCompletion", "application:Validate",
]
RecoveryObservationField = ObservationField | Literal["restore_jobs", "application_validation"]


class DelayInterval(Strict):
    min_ticks: int = Field(ge=0, le=32, strict=True)
    max_ticks: int = Field(ge=0, le=32, strict=True)

    @model_validator(mode="after")
    def ordered(self):
        if self.max_ticks < self.min_ticks:
            raise ValueError("Maximum delay must be at least the minimum delay")
        return self


class RecoveryTiming(Strict):
    deadline_ticks: int = Field(ge=1, le=64, strict=True)
    sessions_valid_through_tick: int = Field(ge=0, le=64, strict=True)
    operation_delays: dict[RecoveryOperation, DelayInterval]
    observation_fields: list[RecoveryObservationField] = Field(min_length=1, max_length=10)
    restore_outcomes: list[Literal["COMPLETED", "FAILED", "ABORTED"]] = Field(min_length=1, max_length=3)
    validation_outcomes: list[Literal["passed", "failed"]] = Field(min_length=1, max_length=2)
    assumptions_reference: str = Field(min_length=1, max_length=2048)

    @field_validator("observation_fields", "restore_outcomes", "validation_outcomes")
    @classmethod
    def unique_values(cls, values):
        if len(values) != len(set(values)):
            raise ValueError("Recovery observations and declared outcomes must be unique")
        return values


class ContainmentTiming(Strict):
    tick_seconds: float = Field(gt=0, le=86400, strict=True, allow_inf_nan=False)
    horizon_ticks: int = Field(ge=1, le=32, strict=True)
    operation_delays: dict[ContainmentOperation, DelayInterval]
    observation_lag_ticks: int = Field(ge=0, le=4, strict=True)
    observation_fields: list[ObservationField] = Field(min_length=1, max_length=8)
    initial_attacker_role_arns: list[str] = Field(min_length=1, max_length=100)
    sessions_complete: bool = Field(strict=True)
    assumptions_reference: str = Field(min_length=1, max_length=2048)
    max_belief_states: int = Field(ge=1, le=10000, strict=True)
    recovery: RecoveryTiming | None = None
    recovery_containment: Literal["conservative", "strategy_specific"] = "conservative"

    @model_serializer(mode="wrap")
    def preserve_omitted_recovery_mode(self, handler):
        data = handler(self)
        # Existing frozen profiles omitted this optional selection. Preserve
        # those original assumptions rather than inserting a new declaration.
        if "recovery_containment" not in self.model_fields_set:
            data.pop("recovery_containment", None)
        return data

    @model_validator(mode="after")
    def recovery_safety_requires_workflow(self):
        if self.recovery_containment == "strategy_specific" and self.recovery is None:
            raise ValueError("Strategy-specific recovery containment requires a recovery workflow")
        return self

    @field_validator("observation_fields", "initial_attacker_role_arns")
    @classmethod
    def unique_values(cls, values):
        if len(values) != len(set(values)):
            raise ValueError("Timing observation fields and attacker roles must be unique")
        return values

    @field_validator("initial_attacker_role_arns")
    @classmethod
    def role_arns(cls, values):
        if any(len(arn) > 2048 or not re.fullmatch(r"arn:(?:aws|aws-us-gov|aws-cn):iam::\d{12}:role/[\w+=,.@/-]+", arn) for arn in values):
            raise ValueError("Initial attacker sessions must identify IAM role ARNs")
        return values


class EvidenceReviewRequest(Strict):
    comparison_snapshot_id: str = Field(min_length=1, max_length=36)
    max_snapshot_age_seconds: int = Field(gt=0, le=31536000, strict=True)


class EvidenceSourceCreate(Strict):
    name: str = Field(min_length=1, max_length=160)
    account_id: str = Field(min_length=1, max_length=32)
    regions: list[str] = Field(min_length=1, max_length=50)

    @field_validator("regions")
    @classmethod
    def explicit_regions(cls, values):
        if any(not value or len(value) > 64 for value in values) or len(values) != len(set(values)):
            raise ValueError("Choose distinct nonempty regions for this evidence source")
        return sorted(values)


class EvidenceSubmissionRequest(Strict):
    inventory_id: str = Field(min_length=1, max_length=36)
    idempotency_key: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


class EvidenceMonitorPolicy(Strict):
    interval_seconds: int = Field(ge=10, le=31536000, strict=True)
    max_snapshot_age_seconds: int = Field(ge=1, le=31536000, strict=True)
    enabled: bool = Field(strict=True)


class EvidenceMonitorCreate(EvidenceMonitorPolicy):
    source_id: str = Field(min_length=1, max_length=36)


class Bounds(Strict):
    attack_depth: int = Field(default=3, ge=0, le=6)
    recovery_depth: int = Field(default=8, ge=1, le=16)
    max_states: int = Field(default=20000, ge=100, le=200000)
    timeout_seconds: int = Field(default=60, ge=1, le=300)
    containment_timing: ContainmentTiming | None = None
    strategy_certificate: bool = Field(default=False, strict=True)

    @model_serializer(mode="wrap")
    def preserve_omitted_certificate_request(self, handler):
        data = handler(self)
        if "strategy_certificate" not in self.model_fields_set:
            data.pop("strategy_certificate", None)
        return data

    @model_validator(mode="after")
    def certificate_requires_joint_recovery(self):
        if self.strategy_certificate and (self.containment_timing is None or self.containment_timing.recovery is None):
            raise ValueError("Strategy certificates require configured containment and common recovery")
        return self


class CertificateVerification(Strict):
    certificate: dict[str, Any] | None = None


class Analyze(Strict):
    contract_id: str
    bounds: Bounds = Field(default_factory=Bounds)


class RecoverabilityJob(Strict):
    contract_id: str
    bounds: Bounds = Field(default_factory=Bounds)
    harden: bool = Field(default=False, strict=True)


class PolicySynthesisProposal(Strict):
    """P5 propose body (design §11.1): the inventory and the contracts
    whose recovery plans must survive. The synthesis runs as a job."""
    inventory_id: str
    contract_ids: list[str] = Field(min_length=1, max_length=50)
    bounds: Bounds = Field(default_factory=Bounds)


class PolicySynthesisPreview(Strict):
    """P5 what-if preview body: the synthesis inputs as the caller
    already holds them (graph response, correlate_exposure output,
    plan sets, candidate controls). Synchronous; the endpoint caps
    the deadline at PREVIEW_DEADLINE_SECONDS and the result is
    labelled ``not re-verified``."""
    graph: dict[str, Any]
    findings: dict[str, Any]
    plan_sets: list[dict[str, Any]]
    controls: list[dict[str, Any]]
    trusted_principals: list[str] | None = None
    deadline_seconds: float | None = Field(default=None, ge=0.1, le=10)


class Harden(Strict):
    analysis_id: str
    controls: list[str] | None = Field(default=None, max_length=100)
    weights: dict[str, float] | None = None

    @field_validator("weights")
    @classmethod
    def positive_weights(cls, value):
        if value is not None and any(not math.isfinite(v) or v <= 0 or v > 1000000 for v in value.values()):
            raise ValueError("Control costs must be positive finite numbers")
        return value

class PolicyRecheck(Strict):
    """Hypothetical updated facts, never a replacement for saved evidence."""
    snapshot: dict[str, Any]
    contract: dict[str, Any]
    bounds: dict[str, Any]
    dependency_mode: Literal['complete', 'physical_predicates'] = 'complete'


class OperationalLabJob(Strict):
    authorize_disposable_failure: Literal[True]
    adapter: Literal["sqlite", "postgres"] = "sqlite"


class LocalLabJob(Strict):
    authorize_disposable_failure: Literal[True]
    harden: bool = Field(default=False, strict=True)
    # M7 (Mac merge): lab adapter + failure scenario. "postgres" runs the
    # Postgres recovery lab and is gated by Settings.local_postgres_lab
    # (CSX_LOCAL_POSTGRES_LAB=1); anything else is a 422 here and the
    # worker refuses it as an unsupported adapter.
    adapter: Literal["sqlite", "postgres"] = "sqlite"
    scenario: Literal["data_deletion", "backup_integrity_failure",
                      "wrong_business_data", "backup_unavailable"] = "data_deletion"


    @field_validator("authorize_disposable_failure", mode="before")
    @classmethod
    def explicit_lab_authorization(cls, value):
        if value is not True:
            raise ValueError("Explicit disposable exercise authorization is required")
        return value


DataSourceKind = Literal["local_directory", "git_repo", "sqlite_db", "postgres_db", "container_env",
                         "app_logs", "release_artifacts", "backup_repo", "sbom_import",
                         "cloud_import", "vuln_intel", "mac_listeners", "mac_process_identity", "mac_docker_network", "mac_interfaces", "mac_local_directory", "mac_service_identity"]


class DataSourceCreate(Strict):
    kind: DataSourceKind
    name: str = Field(min_length=1, max_length=160)
    path: str | None = Field(default=None, max_length=4096)
    dsn: str | None = Field(default=None, max_length=4096)
    docker_network_id: str | None = Field(default=None, min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")
    schedule_seconds: int = Field(default=0, ge=0, le=31536000)
    enabled: bool = Field(default=True, strict=True)

    @model_validator(mode="after")
    def connection_shape(self):
        needs_path = {"local_directory", "git_repo", "sqlite_db", "app_logs", "release_artifacts",
                      "backup_repo", "sbom_import", "cloud_import"}
        if self.kind in needs_path and not self.path:
            raise ValueError("A path is required for this data source kind")
        if self.kind == "postgres_db" and not self.dsn:
            raise ValueError("A connection string is required for a PostgreSQL data source")
        if (self.kind == "mac_docker_network") != (self.docker_network_id is not None):
            raise ValueError("Supply a full network ID only for a Mac Docker network source")
        pathless = {"container_env", "vuln_intel", "mac_listeners", "mac_process_identity", "mac_docker_network", "mac_interfaces", "mac_local_directory", "mac_service_identity"}
        if self.kind in pathless and (self.path or self.dsn):
            raise ValueError("This data source kind takes no path or connection string")
        if self.schedule_seconds != 0 and self.schedule_seconds < 60:
            raise ValueError("Scheduled synchronization needs at least 60 seconds between runs")
        return self


class DataSourceUpdate(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    schedule_seconds: int | None = Field(default=None, ge=0, le=31536000)
    enabled: bool | None = Field(default=None, strict=True)

    @field_validator("schedule_seconds")
    @classmethod
    def schedule_floor(cls, value):
        if value is not None and value != 0 and value < 60:
            raise ValueError("Scheduled synchronization needs at least 60 seconds between runs")
        return value


class PgDestinationCreate(Strict):
    """Approve one PostgreSQL destination (migration 0014).

    ``host`` is a hostname or IP literal as the operator wrote it; the
    server resolves it at approval time, derives its kind
    (localhost/private/public) from the resolved addresses, and
    snapshots those addresses for connect-time rebinding checks.
    """
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=5432, ge=1, le=65535)
    label: str | None = Field(default=None, max_length=160)
    notes: str | None = Field(default=None, max_length=1000)


class SbomScanCreate(Strict):
    source_id: str | None = Field(default=None, min_length=1, max_length=36)
    target: str = Field(min_length=1, max_length=4096)
    offline: bool = Field(default=False, strict=True)


class IncidentCreate(Strict):
    kind: str = Field(min_length=1, max_length=32)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    title: str = Field(min_length=1, max_length=500)
    message: str = Field(default="", max_length=2000)
    source_id: str | None = Field(default=None, min_length=1, max_length=36)
    resource_id: str | None = Field(default=None, min_length=1, max_length=64)
    details: dict[str, Any] = Field(default_factory=dict)


class ContainmentPolicyCreate(Strict):
    contract_id: str = Field(min_length=1, max_length=36)
    name: str = Field(min_length=1, max_length=160)
    operations: list[str] = Field(default_factory=list, max_length=200)


class CollectionRootCreate(Strict):
    path: str = Field(min_length=1, max_length=4096)


class IncidentStatusUpdate(Strict):
    status: str = Field(pattern="^(open|investigating|contained|resolved)$")


class IncidentEvidenceAttach(Strict):
    kind: str = Field(pattern="^(telemetry|sbom_scan|analysis|inventory|data_source|note)$")
    reference: str = Field(default="", max_length=1024)
    note: str = Field(default="", max_length=2000)


class IncidentRecoveryDecision(Strict):
    alternative_id: str = Field(min_length=1, max_length=500)
    rationale: str = Field(min_length=1, max_length=2000)
    source: str = Field(default="analysis", pattern="^(analysis|lab)$")


class VulnerabilityReview(Strict):
    note: str = Field(default="", max_length=2000)


class VulnerabilityIncidentCreate(Strict):
    title: str = Field(default="", max_length=500)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    message: str = Field(default="", max_length=2000)


class RecoverySelectionCreate(Strict):
    source: str = Field(pattern="^(analysis|lab)$")
    analysis_id: str | None = Field(default=None, min_length=1, max_length=36)
    lab_run_id: str | None = Field(default=None, min_length=1, max_length=36)
    contract_id: str | None = Field(default=None, min_length=1, max_length=36)
    alternative_id: str = Field(min_length=1, max_length=500)
    rationale: str = Field(default="", max_length=2000)


class RecoverySelectionApprove(Strict):
    """Task A2B: approve a selection, optionally covering ONE archive
    fallback with the approval. ``fallback_alternative_id`` is a
    ``release@point`` lab pair the restore may fall back to when the
    approved alternative fails; any other fallback stays blocked
    unless a separate approved selection names it."""
    fallback_alternative_id: str | None = Field(default=None, min_length=1, max_length=500)


class ReleaseReject(Strict):
    reason: str = Field(default="", max_length=2000)



class ExposureCutSets(Strict):
    advisory_id: str = Field(min_length=1, max_length=128)
    max_set_size: int = Field(default=3, ge=1, le=3, strict=True)


class DefensiveCounterfactual(Strict):
    remove_edge_ids: list[str] = Field(min_length=1, max_length=50)

    @field_validator("remove_edge_ids")
    @classmethod
    def validate_edge_ids(cls, values: list[str]) -> list[str]:
        if any(not value or len(value) > 36 for value in values):
            raise ValueError("Each edge identifier must contain 1 to 36 characters")
        return values
