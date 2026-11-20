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
  result_id?: string; error?: string; analysis_id?: string;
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
