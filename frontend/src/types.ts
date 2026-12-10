export type RecordValue = Record<string, unknown>;
export interface Session {
  authenticated: boolean;
  setup_required: boolean;
  csrf_token?: string;
  user?: { id: string; email: string; name: string; role?: string; created_at?: string };
}
export interface Resource {
  id: string; type: string; account_id: string; region: string; name: string;
  properties: RecordValue; tags?: RecordValue; evidence?: unknown;
}
export interface Principal {
  arn: string; account_id: string; name: string; identity_policies: RecordValue[];
  permissions_boundary?: RecordValue; trust_policy?: RecordValue;
  session_policies?: RecordValue[]; coverage?: RecordValue;
}
export interface InventoryPayload {
  account_id: string; regions: string[]; collected_at: string; source: string;
  resources: Resource[]; principals: Principal[];
  relationships: { source: string; target: string; kind: string }[];
  gaps: { service: string; region?: string; operation: string; message: string; resource_id?: string }[];
}
export interface Snapshot {
  payload_view?: "configuration" | "summary";
  id: string; name: string; account_id: string; regions: string[]; source: string;
  created_at: string; resource_count: number; gap_count: number; payload?: InventoryPayload;
}
export interface Operation { principal_arn: string; action: string; resource_arn: string; context?: RecordValue }
export interface Contract {
  id?: string; name: string; snapshot_id: string; workload_id: string;
  compromised_principal_arn: string; recovery_principal_arn: string;
  independent_recovery_principal_arn?: string; backup_ids: string[]; required_key_ids: string[];
  rpo_minutes: number; rto_minutes?: number; incident_at: string;
  destination: { account_id: string; region: string; network_available?: boolean; provisioning_available?: boolean; compatible?: boolean; restore_role_arn?: string; restore_metadata?: RecordValue; declared_resources?: string[] };
  validation: { description: string; evidence_status: 'declared' | 'measured'; measured_restore_minutes?: number; artifact_reference?: string; required_actions?: RecordValue[]; repair_step_minutes?: Record<string, number> };
  required_operations: Operation[]; version?: number; created_at?: string; updated_at?: string;
}
export interface Job {
  id: string; kind: string; status: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
  progress: number; message: string; created_at: string; started_at?: string; finished_at?: string;
  result_id?: string; error?: string; analysis_id?: string; cancel_requested?: boolean;
}
export interface Finding {
  id: string; title: string; severity: string; resource_ids: string[]; explanation: string; evidence: unknown;
}
export type ContainmentOperation = 'iam:PutRolePolicy' | 'kms:EnableKey' | 'kms:CancelKeyDeletion';
export type ObservationField = 'keys' | 'deleted' | 'unlocked' | 'denied_roles' | 'denied_keys' | 'attacker_roles' | 'changed_trust' | 'removed_boundaries';
export type RecoveryOperation = 'sts:AssumeRole' | 'kms:CancelKeyDeletion' | 'kms:EnableKey' | 'backup:StartRestoreJob' | 'backup:WaitForRestoreCompletion' | 'application:Validate';
export type RecoveryObservationField = ObservationField | 'restore_jobs' | 'application_validation';
export type RestoreOutcome = 'COMPLETED' | 'FAILED' | 'ABORTED';
export type ValidationOutcome = 'passed' | 'failed';
export type RecoveryContainmentSafety = 'conservative' | 'strategy_specific';
export interface RecoveryTiming {
  deadline_ticks: number; sessions_valid_through_tick: number;
  operation_delays: Partial<Record<RecoveryOperation, { min_ticks: number; max_ticks: number }>>;
  observation_fields: RecoveryObservationField[]; restore_outcomes: RestoreOutcome[];
  validation_outcomes: ValidationOutcome[]; assumptions_reference: string;
}
export interface ContainmentTiming {
  tick_seconds: number; horizon_ticks: number;
  operation_delays: Partial<Record<ContainmentOperation, { min_ticks: number; max_ticks: number }>>;
  observation_lag_ticks: number; observation_fields: ObservationField[];
  initial_attacker_role_arns: string[]; sessions_complete: boolean;
  assumptions_reference: string; max_belief_states: number;
  recovery?: RecoveryTiming | null;
  recovery_containment?: RecoveryContainmentSafety;
}
export interface StrategyCertificate extends RecordValue {
  schema_version: number; kind: string; engine_version: string;
  inputs_sha256: { snapshot: string; contract: string; bounds: string }; root_node_id: string; nodes: RecordValue[];
}
export interface StrategyCertificateEvidence {
  status: 'available' | 'unavailable' | 'incomplete'; reason?: string;
  node_count: number; edge_count: number; certificate_sha256?: string;
  certificate?: StrategyCertificate;
  verification?: RecordValue & {
    status: 'verified' | 'invalid' | 'unsupported' | 'unknown';
    verified: boolean; model_policy_verified: boolean;
    live_cloud_verified: false; provider_conformance_verified: false; reason?: string;
  };
}
export interface TimedContainmentResult extends RecordValue {
  status?: string; model_status?: string; model_winning?: boolean; synthesis_complete?: boolean;
  evaluated_belief_states?: number; evaluated_world_transitions?: number; maximum_belief_size?: number;
  horizon_ticks?: number; tick_seconds?: number;
  unknown_reasons?: string[]; duration_seconds?: number; profile?: ContainmentTiming;
  actual_aws_mode_b_verified?: boolean; recovery_strategy_verified?: boolean; overall_restore_deadline_verified?: boolean;
  goal?: 'containment' | 'containment_and_validated_recovery'; timing_scope?: string;
  handoff_durability?: {
    enabled: boolean; mode?: RecoveryContainmentSafety; criterion: string; scope: string;
    checks_all_repairable_keys?: boolean; recovery_prefix_containment_checked?: boolean;
    deleted_or_unknown_keys_resurrected: boolean;
  };
  model_recovery_strategy_verified?: boolean; model_overall_restore_deadline_verified?: boolean;
  strategy_certificate?: StrategyCertificateEvidence;
  recovery_workflow?: RecordValue & {
    containment_safety?: {
      mode: RecoveryContainmentSafety; enabled: boolean; criterion: string;
      evaluated_checks: number; rejected_effects: number; unknown_checks: number;
    };
  };
}
export interface ContainmentStrategy extends RecordValue {
  atomic_model_status?: string; timed_model?: TimedContainmentResult;
}
export interface AnalysisResult {
  status: 'holds_within_bounds' | 'violation' | 'unknown'; summary: RecordValue;
  coverage: { component: string; status: string; details: unknown }[];
  findings: Finding[];
  recovery_plans: { backup_id: string; steps: unknown[]; feasible: boolean | null; unmet: unknown[]; freshness: unknown; rto?: unknown; evidence_level?: string }[];
  attack_sequences: { steps: unknown[]; outcome: unknown }[];
  strategy: ContainmentStrategy; hardening: RecordValue; bounds: RecordValue; evidence: RecordValue;
}
export interface Analysis {
  id: string; contract_id: string; snapshot_id: string; status: string; created_at: string;
  summary: RecordValue; result?: AnalysisResult; contract_version?: number; contract_snapshot?: Contract;
}
export interface Audit {
  id: string; action: string; created_at: string; actor?: string; actor_email?: string;
  user_id?: string; resource_type?: string; resource_id?: string; details?: RecordValue;
  [key: string]: unknown;
}
export interface Overview {
  counts?: Record<string, number>;
  latest_snapshots?: Snapshot[]; latest_runs?: Analysis[]; latest_jobs?: Job[];
  coverage?: RecordValue; coverage_summary?: RecordValue;
  [key: string]: unknown;
}
export interface DataSource {
  id: string; kind: string; name: string;
  status: 'ok' | 'error' | 'unsupported' | 'never_synced' | 'paused';
  enabled: boolean; schedule_seconds: number | null;
  last_success_at: string | null; last_error: string | null;
  // Migration 0014: true while a postgres source's destination is not
  // authorized by the allowlist (revoked after creation or never approved).
  destination_revoked?: boolean;
  coverage: { resources?: number; kinds?: string[]; [k: string]: unknown };
  config_summary: Record<string, unknown>;
  created_at: string; updated_at: string;
}
export interface PgDestination {
  id: string; host: string; port: number; kind: 'localhost' | 'private' | 'public';
  resolved_addresses: string[]; resolved_address_count: number;
  label: string | null; approved_by: string; approved_at: string;
  revoked_at: string | null; revoked_by: string | null; notes: string | null;
  created_at: string;
}
export interface PgDestinationAudit {
  id: string; destination_id: string | null; actor: string | null;
  action: string; detail: Record<string, unknown>; created_at: string;
}
export interface CollectionRoot {
  id: string; path: string; created_by?: string; created_at?: string;
}
export interface CollectionRun {
  id: string; source_id: string; status: 'succeeded' | 'failed' | 'running';
  started_at: string; finished_at: string | null;
  // Counts are nullable at runtime: failed/partial runs may carry no counts.
  discovered: number | null; new_count: number | null; changed_count: number | null; removed_count: number | null;
  inventory_id: string | null;
  summary: { reassessment_needed?: boolean; contract_ids?: string[]; errors?: string[]; unsupported?: string[] };
  error: string | null;
}
export interface CollectedResource {
  id: string; source_id: string; kind: string; external_id: string; name: string;
  content_sha256: string; first_seen_at: string; last_seen_at: string;
  last_change: 'new' | 'changed' | 'unchanged' | 'removed';
  details: Record<string, unknown>;
}
export interface TelemetryEvent {
  id: string; source_id: string | null;
  kind: 'log' | 'auth' | 'db_observation' | 'integrity' | 'health' | 'recovery' | 'worker';
  resource_id: string | null; message: string;
  details: Record<string, unknown>; created_at: string;
}
export interface SbomFinding {
  advisory_id: string; component_name: string; component_version: string;
  severity: string; fixed_version: string | null; summary: string;
}
export interface SbomScan {
  id: string; source_id: string | null; target: string; tool: string;
  tool_version: string | null; status: 'queued' | 'running' | 'completed' | 'unknown' | 'failed' | 'cancelled';
  component_count: number | null; finding_count: number | null;
  advisory_fetched_at: string | null; advisory_stale: boolean;
  sbom_sha256: string | null; created_at: string;
  findings?: SbomFinding[];
}
export interface LiveEnvironment {
  id: string | null; status: 'running' | 'stopped';
  started_at: string | null; stopped_at: string | null;
  transaction_count: number | null; order_count: number | null; payment_count: number | null; auth_event_count: number | null;
  last_tick_at: string | null;
  health: { status: string; last_check: string | null } | null;
  db_path: string | null; log_path: string | null;
}
export interface SbomComponentRow {
  id: string; scan_id: string; scan_target: string | null; scan_status: string | null;
  name: string; version: string; ecosystem: string; purl: string | null;
  digest: string | null; canonical_id: string | null; finding_count: number;
  stale: boolean; created_at: string;
}
export interface VulnerabilityRow {
  id: string; scan_id: string; scan_target: string | null; scan_status: string | null;
  advisory_id: string; component_name: string; component_version: string;
  severity: string; fixed_version: string | null; summary: string; created_at: string;
  reviewed_by: string | null; reviewed_at: string | null; review_note: string | null;
  incident_ids: string[];
}
export interface IncidentRow {
  id: string; source_id: string | null; kind: string; severity: string;
  status: 'open' | 'investigating' | 'contained' | 'resolved';
  title: string; message: string; resource_id: string | null;
  finding_id: string | null; details: RecordValue; created_at: string;
  resolved_at: string | null;
}
export interface ReleaseRebuildRow {
  id: string; release_version: string; source_digest: string | null;
  artifact_digest: string | null; image_id: string | null; status: string;
  sbom_scan_id: string | null; approved: boolean; error: string | null;
  detail: RecordValue; created_at: string; finished_at: string | null;
}
export interface LabReleaseRow {
  version: string; integrity: string; schemas: number[]; imports: string[];
  expected: string | null; observed: string;
  runtime_comparison?: { runtime: string; matches: number; high_critical: number; report_sha256: string; database_built: string }[];
  advisory?: { findings: { id: string; severity: string; component: string; installed: string; fixed_versions: string[]; source_url?: string }[]; version?: string; collected_at?: string } | null;
}
export interface RecoverySelectionRow {
  id: string; source: 'analysis' | 'lab'; analysis_id: string | null;
  lab_run_id: string | null; contract_id: string | null; alternative_id: string;
  status: 'selected' | 'approved'; rationale: string | null;
  created_by: string; created_at: string; approved_by: string | null;
  approved_at: string | null; detail: RecordValue;
}
export interface RecoveryExecutionRow {
  id: string; selection_id: string; adapter: 'sqlite' | 'postgres';
  status: 'evaluating' | 'approved' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'blocked' | 'unsupported';
  progress: number; current_operation: string | null;
  started_at: string | null; finished_at: string | null; duration_ms: number | null;
  data_loss: RecordValue; validation: { passed: boolean } | null; error: string | null;
  created_by: string; created_at: string; approved_by: string | null; approved_at: string | null;
  detail?: RecordValue;
}
