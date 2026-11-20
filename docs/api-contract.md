# CloudSentinel application contract

The application uses `/api`, same-origin cookie sessions, JSON requests/responses, and durable jobs. Identifiers are UUID strings. Times are ISO 8601 UTC strings. No account data is seeded.

## Authentication

- `GET /api/auth/session` -> `{authenticated, setup_required, user?, csrf_token?}`.
- `POST /api/auth/setup` -> `{email,password,name}` creates the first local administrator, returns session shape and sets HttpOnly cookie.
- `POST /api/auth/login` -> `{email,password}` returns session shape.
- `POST /api/auth/logout` expires the session. Authenticated mutations send `X-CSRF-Token` from session response.

## Inventory

- `GET /api/overview` -> counts, latest snapshots/runs/jobs and coverage summary.
- `GET /api/aws/profiles` -> `{profiles:[string], default_region?, cloud_access_enabled:bool, cloud_cost_policy:object}` (names only; credentials are not resolved).
- `POST /api/jobs/scan` -> `{profile?:string, regions:[string], role_arn?:string, external_id?:string}` -> job object. Only permitted IAM/STS requests run. Credentials come from supported static sources on the server; requests cannot supply access keys. The job records the fixed cost policy. Disabled cloud access rejects new scans and prevents queued scans from contacting AWS.
- `POST /api/inventories/import` -> `{name,payload:InventoryPayload}` -> saved snapshot. Actual exported configurations can be imported.
- `GET /api/inventories` -> `{items:[{id,name,account_id,regions,source,created_at,resource_count,gap_count}]}`.
- `GET /api/inventories/{id}` -> snapshot metadata plus `payload`.
- `DELETE /api/inventories/{id}` -> 204; refuse deletion if referenced by a contract or analysis.

InventoryPayload: `{account_id,regions,collected_at,source,resources,principals,relationships,gaps}`.
Resource: `{id,type,account_id,region,name,properties,tags?,evidence?}`. Types: `ec2_instance`, `ebs_volume`, `recovery_point`, `backup_vault`, `kms_key`, `iam_role`, `ebs_snapshot`.
Principal: `{arn,account_id,name,identity_policies:[policy_doc],permissions_boundary?:policy_doc,trust_policy?:policy_doc,session_policies?:[policy_doc],coverage?:object}`.
Relationship: `{source,target,kind}`. Kinds include `encrypted_by`, `backed_up_by`, `stored_in`, `attached_to`.
Gap: `{service,region?,operation,message,resource_id?}`. Missing AWS permissions and unknown encryption associations remain gaps.

## Recovery contracts

- `GET /api/contracts` -> `{items:[contract objects]}`.
- `POST /api/contracts` and `PUT /api/contracts/{id}` -> contract body; GET/DELETE by id.

Contract body: `{name,snapshot_id,workload_id,compromised_principal_arn,recovery_principal_arn,independent_recovery_principal_arn?,backup_ids:[recovery_point_id],required_key_ids:[kms_key_id],rpo_minutes,rto_minutes?,incident_at,destination:{account_id,region,network_available?:bool|null,provisioning_available?:bool|null,compatible?:bool|null,restore_role_arn?:string,restore_metadata?:object,declared_resources?:[string]},validation:{description,evidence_status:'declared'|'measured',measured_restore_minutes?:number,artifact_reference?:string,required_actions?:[{principal_arn,action,resource_arn,context?}],repair_step_minutes?:object},required_operations:[{principal_arn,action,resource_arn,context?}]}`.

Contract responses include `id`, `version`, `created_at`, and `updated_at`. Each analysis job freezes the contract body and version when queued. Later edits never alter existing evidence. Maximum attack depth is 6, recovery depth 16, states 200,000, and job time 300 seconds. Account-specific values have no seeded defaults.

Contract updates may send `If-Match: <loaded version>`. Stale edits and concurrent writes return 409 rather than silently replacing a newer version. The dashboard uses this check automatically.

## Analysis and jobs

- `POST /api/jobs/analyze` -> `{contract_id, bounds?:{attack_depth:3,recovery_depth:8,max_states:20000,timeout_seconds:60,containment_timing?:object|null}}` -> job.
- `POST /api/jobs/harden` -> `{analysis_id,controls?:[control ids],weights?:object}` -> job.
- `GET /api/jobs` -> `{items:[jobs]}`; `GET /api/jobs/{id}` -> job.
- `POST /api/jobs/{id}/cancel` -> job. Cancellation cannot change a completed result.
- `GET /api/analyses` -> `{items:[{id,contract_id,snapshot_id,status,created_at,summary}]}`.
- `GET /api/analyses/{id}` -> metadata plus `result`.
- `GET /api/analyses/{id}/export` -> downloadable JSON evidence report.
- `GET /api/audit?limit=100` -> `{items:[audit records]}`.
- `GET /api/health` -> `{status,version,mode:'free_aws_metadata'|'free_local',cloud_access_enabled:bool,cloud_cost_policy:object}` (public, no account details).

Job: `{id,kind,status:'queued'|'running'|'succeeded'|'failed'|'cancelled',progress:0..100,message,created_at,started_at?,finished_at?,result_id?,error?}`.

Analysis engine interface: `analyze_inventory(snapshot:dict, contract:dict, bounds:dict) -> dict`.
Result: `{status:'holds_within_bounds'|'violation'|'unknown',summary:object,coverage:[{component,status,details}],findings:[{id,title,severity,resource_ids,explanation,evidence}],recovery_plans:[{backup_id,steps,feasible,unmet,freshness}],attack_sequences:[{steps,outcome}],strategy:object,hardening:object,bounds:object,evidence:object}`.
Engine hardening interface: `synthesize_hardening(snapshot,contract,bounds,controls=None,weights=None)->dict` using the same result shape plus hardening details. Engine does not access the database or AWS.

Optional `containment_timing` supplies `tick_seconds`, `horizon_ticks`,
`operation_delays:{operation:{min_ticks,max_ticks}}`, `observation_lag_ticks`,
`observation_fields`, `initial_attacker_role_arns`, `sessions_complete`,
`assumptions_reference`, `max_belief_states`, and optional `recovery`. All fields
except `recovery` are required when the profile is supplied. Unsupported fields, operations, role forms and coerced
timing integers are rejected. The profile is frozen with the job, passed through
the isolated worker and included in the saved export. See [timing input ranges
and semantics](timed-containment.md).

Optional `containment_timing.recovery` supplies the joint recovery workflow:

| Field | Required value |
|---|---|
| `deadline_ticks` | Strict integer 1–64; absolute ticks from `inventory.collected_at`, including containment and recovery |
| `sessions_valid_through_tick` | Strict integer 0–64 declaring recovery credential validity through that absolute tick |
| `operation_delays` | Object of ordered `{min_ticks,max_ticks}` strict integers 0–32 for `sts:AssumeRole`, `kms:CancelKeyDeletion`, `kms:EnableKey`, `backup:StartRestoreJob`, `backup:WaitForRestoreCompletion`, `application:Validate` |
| `observation_fields` | Nonempty unique physical fields supported by containment, plus `restore_jobs` and `application_validation` |
| `restore_outcomes` | Nonempty unique array of `COMPLETED`, `FAILED`, `ABORTED` |
| `validation_outcomes` | Nonempty unique array of `passed`, `failed` |
| `assumptions_reference` | Nonempty string, at most 2,048 characters |

Every recovery field is required if the nested profile is supplied. Delay
operations may be omitted; needing an undeclared interval produces an unknown
analysis. The dashboard omits entirely blank pairs and rejects partially
filled pairs. Neither the API nor dashboard supplies successful outcome or
timing defaults. Omitting `recovery` retains containment-only semantics.
Both job and application-validation observations must be declared to establish
success; a common available actor also needs `backup:DescribeRestoreJob`
permission. That polling check is separate from the six allowed delay keys.

`strategy.timed_model` always exists on new engine results. Without a profile,
its status is `not_configured`; with one, it remains `conditional_unverified`.
`model_status` reports `winning_within_model`, `no_winning_strategy` or
`unknown` separately from the atomic game. It includes the policy, belief/physical
transition counts, truncation metadata, assumptions and unknown reasons.
`actual_aws_mode_b_verified`, `automatically_executable`,
`recovery_strategy_verified` and `overall_restore_deadline_verified` are false.

With a recovery profile, `goal` is `containment_and_validated_recovery`; otherwise
it is `containment`. Only a complete joint model win sets
`model_recovery_strategy_verified` and
`model_overall_restore_deadline_verified` true. `timing_scope` describes that
conditional scope, and `recovery_workflow` includes the common policy,
observations, possible worlds, unknown reasons, source profile and export
truncation metadata. Its root labels distinguish selected containment leaves
from recovery leaves evaluated for rejected or unresolved choices. Existing
actual AWS and restoration verification fields remain false.

The workflow enters after all possible worlds are contained and pending
containment effects have drained. It retains the current observation and
remaining response budget; it receives no fresh state/time budget. Each branch
has one serialized restore job, automatic environment completion and reviewed
application validation. Every declared outcome must succeed by the absolute
deadline. Retries, renewal and initial in-flight jobs are outside this fragment.
`contract_rto_comparison` adds incident-to-inventory time to the declared
deadline and compares it with a requested RTO; this model comparison does not
replace the measured restoration evidence gate.

AWS collector interface: `collect_inventory(profile,regions,role_arn=None,external_id=None,progress=None) -> InventoryPayload` and `list_profiles()->dict`. Live collection uses the fixed `documented_free_metadata_v1` policy checked on 2026-10-11. It permits only IAM `ListRoles`, `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion`, `GetInstanceProfile`, and STS `GetCallerIdentity`, `AssumeRole`. Unknown operations are blocked before transmission; SDK paginator requests are guarded too. EC2, Backup and KMS produce `cost_policy` gaps without live requests. The broader SDK parsers remain available for offline software checks, with no production cost bypass.

`cloud_cost_policy` exposes `id`, `checked_on`, `allowed_services`, `blocked_services`, exact `allowed_operations`, source `references`, `supported_partitions`, `credential_sources`, `endpoint_scope`, and `direct_api_cost_scope`. Only the commercial `aws` partition and AWS HTTPS endpoints are permitted; configured endpoint overrides are ignored. Authentication accepts static environment/shared-file/config credentials and an optional explicit existing STS role. Automatic credential processes, SSO, web identity, instance/container metadata and profile role providers are rejected before credential resolution. No account or resources are created. IAM/STS API fee scope does not guarantee zero charges from existing resources or separately configured account logging. [Policy details](aws-connection.md).

No UI action applies a security control to AWS. Analysis and hardening jobs produce reviewable evidence and proposed controls; execution is a separate later integration.

Engine 1.3.2 timed results include `handoff_durability:{enabled,criterion,scope,deleted_or_unknown_keys_resurrected}`. Joint handoff requires effective attacker-role denial or no supported attack in current and all-repairable-keys-Enabled states. This conservative condition includes unselected alternatives; negative conclusions do not prove impossibility for every strategy-specific repair path. The nested result, frozen profile and criterion are retained in saved analyses and exports. Actual AWS execution flags remain false.


## Collection pagination (13 October 2026)

Authenticated GET `/inventories`, `/contracts`, `/jobs`, `/analyses` and `/audit`
accept `limit` (1–500) and an opaque collection-scoped `cursor`. Responses retain
`items` and add `next_cursor`, `has_more` and `limit`. Default sizes are 200,
except audit at 100. Follow `next_cursor` until null; no total collection cutoff
is applied. Invalid/cross-collection cursors return 422. Ordering is descending
creation time with descending ID ties, including contracts. Editing does not
reorder contracts. Deleting the cursor's row does not break continuation.
Pages do not form an atomic snapshot; newer inserts appear on refresh. The
frontend loads all pages and refuses incomplete/failed traversals.


## Recovery containment selection (engine 1.4.0)

`bounds.containment_timing.recovery_containment` accepts `conservative` (default)
or `strategy_specific`. The latter requires `recovery` and checks attacker
quiescence through every actual recovery effect prefix, independent of remaining
attack budget. Failed handoffs may be followed by additional containment search.
Omitted legacy selections stay omitted in frozen profiles; explicit selections
are persisted and exported. Explicit results add handoff mode, all-key/prefix
flags and `recovery_workflow.containment_safety` check counters. The prefix flag
requires at least one executed check and does not imply completed synthesis.
See [exact behavior, comparison and limits](recovery-safety.md).


## Selected-policy certificates (engine 1.5.0)

Analysis bounds accept optional strict boolean `strategy_certificate` (off by
default, omitted from serialized legacy bounds when not supplied). `true`
requires `containment_timing.recovery`. Available captures appear in
`result.strategy.timed_model.strategy_certificate`, with complete graph,
counts/hash/limits and a separate worker verification result. Hardening requests
drop the flag because candidate facts differ from the original assessment.

- `GET /api/analyses/{id}/certificate` downloads the exact available certificate.
- `GET /api/analyses/{id}/certificate/bundle` downloads exactly
  `{schema_version:1, analysis_id, certificate, expected_inputs:{snapshot,contract,bounds}}`.
  Facts come from the saved inventory, frozen contract and recorded bounds.
- `POST /api/analyses/{id}/certificate/verify` accepts `{}` or
  `{certificate:object}`. It always uses saved server facts. Expected-input or
  verification-result fields are forbidden. It audits the outcome and does not
  overwrite the saved assessment. Authentication and CSRF are required.

Missing assessments return 404; saved-certificate requests without an available
certificate return 409. Capture is limited to one second, 20,000 nodes, 100,000
edges and 16 MiB canonical JSON; it exports no partial graph. Worker/API replay
uses two seconds/20,000 states and the default graph/byte caps. Requests retain
25 MiB body admission. Independent results distinguish verified, invalid,
unsupported and unknown. Only verified enables independent model flags;
cloud/provider/authenticity flags stay false. [Schema, verifier fragment and
offline bundle instructions](strategy-certificates.md).


## Evidence freshness and drift reviews (reviewer 1.0.0)

- Authenticated `POST /api/analyses/{id}/evidence-reviews` accepts exactly
  `{comparison_snapshot_id,max_snapshot_age_seconds}`. The latter is a required
  strict integer from 1 to 31536000; there is no assumed age policy. CSRF required.
- Authenticated `GET` on the same route returns cursor-paginated review history
  (`limit` 1–500); cursors are scoped to the assessment.
- Authenticated `GET /api/analyses/{id}/evidence-reviews/{review_id}/export` returns
  the saved review, full expected inputs and `report_sha256` content check.

A review record contains `id`, `analysis_id`, `comparison_snapshot_id`,
`contract_version`, `checked_at`, `status` and `report`. Reports freeze the server
clock, age declaration, contract body/version, comparison inventory reference,
full fingerprints, reasons, original model window, independent replay and
bounded drift summary. Migration 0002 persists this history. Referenced comparison
inventories cannot be deleted. Later contract edits never rewrite a review.

`status` is `evidence_matches`, `reanalysis_required` or `unknown`. Each check
replays the original certificate against original inputs; changes, stale facts,
invalid policies and elapsed original windows cannot match. Review work shares
two seconds and 20000 independent states. Summary disclosure is bounded to 100
identifiers with complete counts. Client clocks, expected facts and claimed
results are forbidden. Missing records return 404, missing complete certificates
409 and invalid declarations 422. No result approves execution, authenticates
facts or verifies the live cloud. [Exact rules and export reproduction](evidence-reviews.md).


Certificate verification version 1.1.0 additionally reports
`validation_observation_semantics: completion_only` and supports nonzero/uncertain
application-validation delays in its existing fragment. A pending check retains
`not_started` until an outcome arrives, while pending events block resubmission;
all completion branches and deadlines remain mandatory. Schema, capture limits,
external input hashes and API routes are unchanged. Saved verification results
are not upgraded in place. [Version behavior and validation](delayed-validation.md).


Certificate verifier 1.2.0 adds shared physical-key replay. After strict source
validation it reports `reference_fragment` (`shared_physical_key` or
`distinct_physical_keys`), `physical_key_count`, `backup_count` and
`backup_key_slots`. Input schema, capture limits, saved-fact API binding and
routes are unchanged. Two selected backups sharing a key map to `[0,0]`;
ambiguous topology is refused. Historical saved verification results are never
rewritten. [Semantics and finite profile ranges](shared-key-certificates.md).


Verifier 1.3.0 adds `reference_fragment: acquired_attacker_roles` with
`tracked_role_count`, `initial_attacker_role_count` and
`possible_attacker_role_count`. Original schemas, capture limits and server-held
recheck inputs are unchanged. Protected-role overlap, unresolved caller/trust
routes are unsupported when the policy relies on their closure.
Complete old/authority validators share one local timeout; a timeout never
triggers a fallback. [Exact semantics](authority-certificates.md).


Verifier 1.4.0 adds `reference_fragment: shared_key_and_acquired_attacker_roles`
for two explicitly mapped backups sharing one physical key with bounded acquired
attacker-role authority. It returns both physical-key metadata (`physical_key_count: 1`,
`backup_count: 2`, `backup_key_slots: [0,0]`) and validated tracked/initial/possible
role counts. Schemas, routes, capture limits and original server-held input binding
are unchanged. Source-role denial preserves held sessions; each backup retains
its own deletion state. Only an unsupported shared constructor can try the complete
combined constructor under the remaining deadline; a timeout cannot trigger it.
Saved results retain their recorded verifier versions. New workers, explicit
rechecks, offline replay and evidence reviews use 1.4.0.
[Exact scope and limits](combined-certificates.md).


## Submitted evidence and scheduled review (20 October 2026)

Migration 0003 adds named account/region sources, immutable accepted submissions,
revisioned monitor settings and per-job run links. Sources and submissions are
explicit; the service does not select a global latest inventory or collect from
AWS. All routes require a session; mutations also require CSRF.

- `GET/POST /api/evidence-sources`: create with `{name,account_id,regions}`.
- `GET/POST /api/evidence-sources/{id}/submissions`: submit
  `{inventory_id,idempotency_key}`. Repeated identical requests return the
  original submission with `replayed: true`; rebinding a key returns 409.
- `GET/POST /api/analyses/{id}/evidence-monitors`: create with exactly
  `{source_id,interval_seconds,max_snapshot_age_seconds,enabled}`. Interval
  is a strict integer 10–31536000; age is a strict integer 1–31536000; enabled
  is an explicit boolean. The source must match the original inventory scope.
- `PUT /api/evidence-monitors/{id}` changes interval, age and enabled only,
  requiring the current revision in `If-Match` (428 missing, 400 malformed,
  409 stale). Pausing does not cancel captured pending work.
- `GET /api/evidence-monitors/{id}/runs` returns captured policy, source
  submission, actual job state and optional review/result reference.

All collections retain existing scoped cursor pagination. Review jobs use
`kind: evidence_review` and expose `analysis_id` for result navigation. Source
sequence, checked clock, claimed outcomes and job pointers are server-controlled.
A run freezes full inputs/contract/policy at scheduling and independently reviews
them at worker execution time. Existing evidence-review exports retain the
exact comparison contract and original timing anchor.
[Full schemas, semantics and deployment limits](evidence-monitoring.md).

## Team access

`GET /api/team/access` returns the signed-in user's `can_manage_team` capability.
Owner-only `GET /api/team` uses standard scoped pagination. `POST /api/team`
requires `{name,email,password}` and returns safe account metadata (201); duplicate
email returns 409. `POST /api/team/{id}/revoke` invalidates the password and removes
sessions (204), preserves attribution, and refuses the owner (409). All mutations
require CSRF. See [permissions and lifecycle](team-access.md).


### Password management

`POST /api/auth/password` requires `{current_password,new_password}`, signed-in
CSRF authentication and current-password verification. It returns 204 and clears
all sessions; wrong current password is 403, same/short new password is 422.
Owner-only `POST /api/team/{id}/password` takes `{new_password}`, restores a
revoked collaborator if necessary and ends sessions (204). Owner targets return
409 and missing accounts 404. Concurrent credential changes can return 409.
Both routes share the existing per-client request rate limit.


### Reviewer role

`POST /api/team` additionally accepts `role: collaborator | reviewer`, defaulting
to collaborator for existing clients. Session and team responses include the
persisted role. Ownership remains separate in the workspace record. Reviewers
receive 403 on all authenticated shared mutation routes, but can use
`POST /api/auth/password` and `POST /api/auth/logout`. Reads and saved downloads
remain available. Migration 0004 preserves existing accounts as collaborators.


## Shared input capabilities

Authenticated `GET /api/capabilities` returns version 1, schema-derived resource
kinds, integer analysis defaults/minima/maxima and full input JSON schemas. The
assessment dialog consumes the four main exploration bounds. This catalog
states accepted input declarations; it does not certify provider behavior or
invent support for additional actions. Timing and contract UI parity remain work.


### Timing capability consumption — 23 October 2026

The version-1 catalog additionally publishes the standalone DelayInterval schema.
The assessment dialog reads numeric fields from ContainmentTiming, RecoveryTiming
and DelayInterval. It validates metadata before enabling submission and uses the
same limits for input attributes and request checks, including exclusiveMinimum.
No timing assumptions are automatically populated. This is additive metadata;
the accepted analysis schema and engine semantics are unchanged.


### Operation capability consumption — 23 October 2026

The assessment reads operation_delays.propertyNames.enum from the published
ContainmentTiming and RecoveryTiming schemas. Both displayed delay rows and
submitted delay maps follow those lists. There is no client operation fallback,
and each supplied operation starts with an empty delay declaration. Invalid
metadata prevents the capability load from enabling assessment submission.
Observation and outcome lists are not migrated in this increment.

## Bounded workspace search — 23 October 2026

GET inventories, contracts, jobs, analyses and audit accept `q` (up to 200
characters). Search is case-insensitive literal substring matching. Inventories
search name/ID/account; contracts search name/ID/workload; analyses search
ID/status/contract/inventory and contract name; jobs search ID/kind/status/message;
audit searches action/target/ID. Jobs and analyses also accept exact `status`.
Continuation cursors are bound to the normalized query and status, and cannot be
reused for a different filter. No result truncation occurs: clients follow
next_cursor or use the dashboard's Previous/Next controls. Pages are not an atomic
snapshot of concurrent edits. Substring filtering may scan records; composite
creation/ID indexes support ordering but are not full-text indexes.

The capability catalog now includes standalone Validation with schema-visible
repair-duration bounds. The assessment consumes observation/outcome enums as
well as operation lists. Contract limits are checked before save and again by
the authoritative API.


## Local import preflight — 25 October 2026

Authenticated `POST /api/inventories/validate` accepts the same `{name,payload}`
document as saving an inventory, checks the authoritative ImportInventory model,
and returns `{valid, errors, error_count, summary, scope}`. It creates no inventory,
job or audit row. Each error includes `path`, `message` and `code`; at most 100
errors are returned with the total count disclosed. Input values are omitted.
Normal session, CSRF, role and body-size protections remain in force. Malformed
JSON receives the normal API error; schema-invalid documents return a diagnostic
report. A valid summary counts resources, principals, relationships and gaps,
not verified evidence or safe recovery. Save validates again independently.
The capabilities catalog includes InventoryPayload and ImportInventory schemas.
