# Verification and evidence contract

CloudSentinel imports user-supplied configuration or reads permitted AWS role metadata. Live access uses an exact IAM/STS request allowlist; EC2, Backup and KMS requests are blocked and retained as cost-policy evidence gaps. Their SDK parsers are checked offline, not evidence of enabled live collection. The policy has no production bypass and does not rely on shared free-tier allowances. It does not guarantee that existing resources or separately configured logging produce no account charges. [Connection policy and primary sources](aws-connection.md).

The owner has no AWS account. No actual connection, resource creation, restore or policy installation was performed. The application starts without account data and persists imported/collected snapshots, reviewed recovery contracts, analysis jobs and evidence reports. The analysis engine's existing supported offline coverage is unchanged.

## Runnable analysis

The public interfaces are `analyze_inventory(snapshot, contract, bounds)` and `synthesize_hardening(snapshot, contract, bounds, controls=None, weights=None)` in `backend.app.engine`. Both return JSON-compatible result dictionaries. The engine has no network or database access. Its input accepts a bare inventory payload or a saved snapshot with a `payload` field.

Mode A uses finite breadth-first attack exploration, followed by complete finite repair-and-restore exploration for each reached state. Authorization is recomputed after every role-policy, key-policy, trust, or boundary transition. Zero attack actions and every explored attack prefix are included. Every result exports its depth/state/time bounds, completed coverage, operation scope, input hashes, evidence gaps, and engine version.

Version 1.1.3 indexes observed relationships and resource ARN lookups, and reuses identical policy decisions only with their complete policy-mutation and typed request-context keys. Per-backup restore checks also include the current dependency-key states and reachable actor set. These optimizations do not remove attack operations, opposing branches or repair transitions.

Recoverability is existential over selected alternatives. Internal attack/game guards may stop after one complete plan whose feasibility, freshness and requested timing evidence pass. A missing or unknown alternative cannot itself provide that witness. Negative/unknown conclusions still examine every alternative. Initial reports and default `Model.plan_recovery` queries return every plan; a separate internal capability cache cannot satisfy a complete public query. State counts record work actually expanded, so they need not equal earlier versions that expanded every alternative at each successful internal guard. Depth bounds and the adversarial quantifiers remain unchanged.

The cloud operation library covers role assumption; single-Region symmetric AWS-origin KMS key disable, schedule deletion, cancellation, and enabling; supported recovery-principal-denying key-policy changes; AWS Backup recovery-point deletion and removable Vault Lock configuration; a deny-all inline role-policy template; a role-trust extension template; and removal of a role permissions boundary. The repair library includes acquiring an authorized trusted role, cancelling key deletion, enabling a disabled key, submitting a Backup restore with an actual execution role and restore metadata, waiting for completion, and the declared application validation step. The waiting/validation steps are modeled dependencies, never fabricated live job results.

## Independent local evidence

The separate checker in `backend/validation/reference.py` imports no application authorization or search code. It uses independent unconditional policy evaluation, numeric product states, repair BFS and a bottom-up game table. Its closed fragment includes one same-account/same-Region EBS Backup alternative, one account-root-delegating symmetric key, a vault and three IAM roles. It rejects policy conditions/variables, boundaries, grants, organization/session policy layers, role assumption and arbitrary policy mutation, alternate restore modes, RTO and additional dependencies.

Forty-two generated cases across fourteen families agree with the application for Mode A and atomic Mode B. Twelve hand-checked obligations and unsupported-input refusals supplement that comparison. Every case retains inputs, hashes, bounds, independent results, application evidence and source fingerprints in [the reference report](../artifacts/validation/reference.json). Agreement within this fragment does not establish a formal composition proof or AWS correspondence.

The wider [joint checker](../artifacts/validation/joint-recovery-20261011.json) agrees on 194 cases across 17 families, with hand-derived obligations, retained source/input/report hashes and zero false wins in that matrix. It independently tabulates containment, key repair, delayed recovery-role acquisition, two distinct backup alternatives and asynchronous observed recovery using shared time/actions across handoff. Its structural validator and unconditional policy matcher are shared with the earlier independent reference; its joint transition model and graph solver import no application engine code. Strict refusals prevent unsupported facts from being projected away. The [account-free scope](account-free-validation.md) and [conditional composition note](joint-composition.md) distinguish these finite comparisons from an implementation proof or live provider evidence.

Engine 1.3.2 retains the premature-handoff correction introduced in 1.3.1 and exposed by these checks: key repair can reopen an attacker action hidden by the current disabled state. Joint recovery now requires effective role denies or absence of supported attacks in the current and all-repairable-keys-Enabled projection. Deleted and unknown keys are not resurrected. This conservative sufficient condition includes unused alternatives, so a negative result concerns the strengthened handoff objective, not every strategy-specific recovery path. Containment-only and Mode A retain their separate scopes.

The separate [preservation report](../artifacts/validation/conservation-20261011.json) compares 1.1.3 with a verified archived 1.1.2 source package: 76 complete recovery cases, 76 internal capability/cache-isolation cases, 15,936 permission decisions, 12 typed-context guards and 12 complete analysis/containment policies match. Negative/unknown exports, assumptions and evidence boundaries remain intact; both limit guards pass. A preserved engine is a regression baseline, not independent semantic ground truth. Larger model coverage and a general composition proof remain pending.

The cost checker enumerates all forty subsets across eight small weighted cases, including ties, separate attack paths and required operations. It agrees with Z3/CEGIS selection. It shares candidate generation, policy application and Mode A evaluation, so its independence concerns optimization enumeration only. Unknown cheaper subsets block minimum-cost claims. See [the cost report](../artifacts/validation/hardening.json) and [account-free validation](account-free-validation.md) for reproduction and boundaries.

Extensions of the prior independent joint graph compare acquired attacker-role
authority and physical shared-key dependencies. The [authority matrix](../artifacts/validation/authority-recovery-20261011.json)
has 105 cases across 11 families, all agreeing, including retained sessions after
parent denial, hidden/chained acquisition and delayed target-denial effects.
The [shared-key matrix](../artifacts/validation/shared-key-recovery-20261011.json)
has 151 supported comparisons across eight families, all agreeing, plus four
unsupported structural refusals. One refusal has an informational application
win through another fully known alternative; it is not a supported disagreement.
All 155 shared-key hand obligations pass. Both extensions share the independent
graph and validators; neither is a second independent solver implementation.
Thirty-seven additional engine regressions cover protected-role overlap,
retained sessions, trust/boundary transitions and key aliases. Arbitrary
authority mutations still need an independent oracle.

Engine 1.3.2 changes only permission-view cache retention to bounded least-recently-used
eviction with the same exact policy-state keys. [Current joint measurements](../artifacts/validation/joint-scaling-20261011.json)
complete all 24 fresh processes with the same bounds and every initial plan
retained. The three 1,000-distinct-key runs complete near 2.31 seconds; their
archived 1.3.1 counterparts returned unknown. These direct solver measurements
exceed the app's 100-backup admission limit and do not qualify end-to-end app
capacity. [Matched measurement scope](scalability.md) and
[complete-result conservation](../artifacts/validation/joint-cache-conservation-20261011.json)
retain the evidence; archived-engine agreement is regression evidence only.

The actions contain actual resource IDs and ARNs from the inventory. Scheduling deletion produces `PendingDeletion`; cancellation produces `Disabled`; enabling is a separate authorized action. Administrative KMS actions cannot be performed directly across accounts. A recovery role can assume an authorized role in the key-owning account when supported caller and trust permissions establish that ability. Waiting for the key's eventual destruction is outside this untimed action library, so disabling a key never means immediate key destruction.

Mode A assumes containment has completed externally, without repairing resources for free. It does not prove that the response team can establish containment while an attacker acts. Mode B computes an inventory-derived conditional policy using the adversarial game described below. Its real-cloud flag remains `winning: false`: IAM effectiveness, compromised-session enumeration, policy observation, and operational timing evidence must be established before publishing a winning AWS strategy. Changing a trust policy is not represented as terminating an existing session.

## Computed containment policy

Mode B is a finite, fully observable, defender-first alternating game. Defender actions are generated from actual current trusted-principal authorization: an effective deny-all inline policy on an acquired attacker role, cancellation of pending KMS deletion, and enabling a disabled key. The acting recovery identity cannot restrict itself. The model recomputes authority after each action. It does not manufacture an administrator, assume a permission exists, or publish a fixed response sequence.

Every initial state, post-defender state, and attacker successor must satisfy the complete repair-and-restore oracle. After each defender action, the attacker may wait or choose every supported authorized destructive/authority-changing action. Waiting consumes a response round but no attacker action. The attacker action budget is `attack_depth`; the defender response budget is `recovery_depth`. The latter remains separate from each recovery-oracle depth. A terminal state has an effective deny on every acquired attacker role, or complete supported-policy evidence establishes that every such role has no operation in the finite action library. Recovery must still be executable at that terminal state.

The solver selects a defender action only if all modeled attacker responses permit eventual containment while preserving recovery. Memoized backward recursion distinguishes a completed model win, a completed absence of a winning strategy, and unknown authority/semantics/budget exhaustion. If no attacker move can be established but its policy coverage is incomplete, missing defender candidates or response exhaustion remain unknown: they cannot establish either existing containment or the absence of a strategy. A known destructive branch can still establish failure within the model. Missing declared/collected incident principals, workload, or collection time blocks a positive atomic result. Mode A and Mode B share the same state limit and wall-clock deadline; the game cannot silently obtain a fresh verification budget. Model A's result remains separately labeled even when the game cannot complete.

The report exposes `atomic_model_status: winning_within_model | no_winning_strategy | unknown` and an actual computed flat policy graph with principals, target resources, authorization/service-state guards, successor observations, and attacker branches. Display/export is capped at 500 nodes and 5000 edges, with omitted-target/edge counts and separate synthesis/graph completion metadata. Graph truncation does not imply incomplete synthesis, but prevents independently replaying the whole policy from that truncated export. There is no recursive embedded-state output.

The game assumes each policy write has completed and is effective for existing and future sessions before the following attacker turn. This is an explicit abstraction, not an AWS propagation guarantee. Initial role sessions are the incident contract's declared sessions; additional supported role assumptions are discovered in the game. Actual complete session enumeration, propagation observations, partial observability, uncontrollable delays, API failures, and the total containment RTO require additional operational evidence. The game uses action bounds rather than a total-time guarantee. `actual_aws_mode_b_verified` therefore remains false even for a computed model win.

## Delayed containment and partial observation

Engine 1.3.2 optionally computes `strategy.timed_model` from the frozen
`bounds.containment_timing` profile. It explores delayed accepted operations,
mixed zero-time/delayed arrival intervals, every modeled attacker response,
and timestamped observations up to the supplied lag. A response must be
uniformly executable across the entire set of indistinguishable worlds.
Recovery capability is checked after every intermediate effect. Waiting
consumes elapsed ticks; pending effects must drain before containment ends.
Missing needed timing, conflicting recovery trust and search exhaustion stay
unknown. All stages share the analysis deadline and state budget.

An independent numeric belief graph and backwards table agrees on 83 generated
timing cases. Separate hand-checked regressions include role acquisition hidden
from the responder. This establishes consistency in a closed local fragment,
not AWS correspondence. With containment alone, pointwise recovery plans can
differ between hidden states. An optional `containment_timing.recovery` profile
now requires one common recovery strategy after every possible world is
contained and all containment effects have drained. Recovery receives the
remaining response budget and elapsed time, with no fresh hidden-state
observation or search budget at the phase boundary.

The serialized recovery fragment includes delayed role credentials, key
repairs, one accepted restore job with autonomous asynchronous completion,
and a separately timed application check. It universally branches over all
supplied restore and validation outcomes. A complete model winner must observe
the same completed job and passed validation before the absolute deadline.
Current service-role dependencies are checked at completion separately from
the submitting actor's StartRestoreJob/PassRole authority. Named nonservice
dependency actors must have available credentials. Job observations require
a common actor authorized for DescribeRestoreJob; unsupported observation or
session availability remains unknown. Known failure refutes a universal
strategy even if another outcome cannot be observed.

The recovery profile declares credential availability rather than proving
actual session lifetimes. Application validation is a reviewed contract
abstraction; its supplied outcomes do not establish real application health.
Retries, parallel restores, initial in-flight operations, credential renewal
and unmodeled residual attacks are outside this fragment. Actual AWS flags
remain false; model recovery and deadline flags are conditional. A requested
RTO comparison also includes elapsed time between the incident reference and
inventory collection, and retains the separate measured-evidence gate.

The independent asynchronous recovery checker imports no application solver
and agrees on 60 cases across 12 families, with zero false wins. It covers an
already-contained harmless attacker, one enabled-key EBS Backup alternative,
delay intervals, observed completion, stale validation, finite deadlines,
credential/read assumptions, declared failures and action budgets. This
does not independently validate all joint containment/repair branches. See
[the full timing scope](timed-containment.md), [containment report](../artifacts/validation/timing-20261011.json)
and [recovery report](../artifacts/validation/recovery-20261011.json).

## Supported IAM fragment

The evaluator handles normalized IAM role principals, collected identity documents, wildcard action/resource patterns, explicit denies, `Action`/`NotAction`, `Resource`/`NotResource`, supported role trust, session-policy intersection, and permissions-boundary intersection. Action matching is case insensitive; resource matching is case sensitive. Supported conditions on known scalar request-context values are `StringEquals`, `StringNotEquals`, `StringEqualsIgnoreCase`, `StringLike`, `StringNotLike`, their ARN equivalents, `Bool`, `Null`, and numeric equality/order comparisons. `IfExists` forms are supported only when context explicitly establishes presence or absence; omitted collection evidence remains unknown.

KMS authorization requires the observed key policy. A same-account key-policy grant to the exact role can grant access directly; an account-root delegation requires an applicable identity allow. Supported cross-account cryptographic use requires both identity and key-policy permission. Explicit denies remain effective. The complete grant list must establish that no grant is present; nonempty grants require a future grants adapter and return unknown. An identity allow alone never establishes KMS permission. Restore decryption is checked for the actual Backup execution role, rather than assuming that the human submitting a restore performs the encryption operation.

The trust evaluator requires an applicable identity allow and role trust. Direct same-account role-trust grants without a matching identity allow receive unknown because their boundary/session treatment needs a separate supported fragment. Exact AWS role principals, account-root delegation, and supported service principals are modeled. Arbitrary principal wildcard patterns, IAM user/session principals, federation, `NotPrincipal`, policy variables, set conditions, network/date conditions, and unmodeled context return unknown when relevant. SCP/RCP presence/effect, missing session policies, or uncollected boundaries cannot be ignored. Even a request with no observed allow returns unknown when a missing policy layer could contain one.

Each relevant principal must carry coverage evidence: `identity_policies_complete: true`, `boundary_complete: true`, `trust_complete: true` for assumption/service trust, and `session_policies`, `scp`, and `rcp` marked `absent`/`not_applicable` with external evidence or supported complete session documents. Present complete SCP/RCP documents are outside the current evaluator. The live collector deliberately records Organizations/session uncertainty and skips EC2/Backup/KMS under the cost policy. Role metadata alone cannot establish workload recovery; a genuine export and reviewed evidence must supply missing supported dependencies.

## Recovery evidence requirements

An AWS Backup recovery point must have its observed status, actual ARN, creation time, vault association, encryption status, and underlying encryption-key associations. Its association to the declared workload must be established by the observed source resource ARN or a `backed_up_by` relationship; an unrelated backup cannot establish workload recovery. EBS backups are the supported complete recovery family. EC2 points currently report unknown because AMI activation/registration and the complete backing-volume lifecycle require additional operation adapters. Direct EBS snapshot restoration is also an additional adapter; snapshot deletion is modeled as a destructive action but `CreateVolume` recovery is not substituted for an undeclared Backup workflow.

Locked vaults prevent deletion even during compliance grace time. Governance locks and compliance locks before their recorded `LockDate` may first be removed by an authorized principal; immutable compliance locks after that date cannot. Missing lock facts remain unknown. Generic Backup `EncryptionKeyArn` metadata is not accepted as a replacement for observed EBS ciphertext dependencies: vault encryption and underlying workload encryption are different relationships.

The application contract must supply the destination account/Region, restore role ARN, actual destination restore metadata (or collected metadata), reviewed compatibility, network, and provisioning dependencies, and a nonempty `validation.required_actions` list describing the execution role's actual provisioning/restore permissions. Each required action is checked with its principal, target ARN, and supported context. EBS metadata must identify a destination Availability Zone. The Backup service must be authorized by the restore role's collected trust policy, and a reachable trusted principal must have `backup:StartRestoreJob` and `iam:PassRole` to that role with `iam:PassedToService` context.

RPO is calculated against the declared incident reference time. A present recovery point can fail RPO. A recovery point created after the incident has unknown cleanliness; the engine does not claim that its contents are safe. RTO is separately reported. Actual restore-and-validation duration and an artifact reference are required for an observation-based timing estimate; every repair/role-assumption step needs supplied timing evidence. An observed duration is conditional evidence, not a guaranteed future bound. Missing timing returns unknown when an RTO requirement is requested.

## Hardening verification

Hardening enumerates real permission restrictions for selected backup deletion, removable vault locks, key administration, recovery-authority modification, and role assumption. Proposed restrictions merge into an existing permissions boundary; they retain its earlier restrictions and include explicit self-protection against the target role replacing/removing that boundary. Installation requires independently authorized administrative authority and a later reviewed execution integration. Nothing is installed by this application.

Z3 weighted MaxSMT minimizes positive control costs. CEGIS repeatedly proposes a candidate and runs the entire selected bounded analysis again. Rejected candidates are excluded exactly, avoiding an unsound assumption that controls always interact monotonically. Every declared `required_operations` request must remain authorized. A verified candidate requires a completed Mode A result and completed required-operation checks. Unknown candidates stop optimization because skipping an unverified cheaper candidate would invalidate a minimum-cost claim. Optimality concerns only the enumerated control set and selected finite operation model; it is never a global AWS optimum or a proof of deployability. Hardening has one shared deadline, positive finite weights, a finite candidate limit, and a refinement limit.

## Verification performed

Run `.venv/bin/python -m pytest backend/tests/test_engine.py -q` from the repository root. The tests use AWS-shaped unit fixtures inside the test module; they are not populated application snapshots. They check authorization precedence, action/resource matching, supported and unsupported conditions, missing policy coverage, key-policy gating, immutable/grace vault behavior, repairable key states, cancellation followed by enabling, cross-account restrictions, derived role sessions, changing recovery authority, missing restore metadata/role, freshness, measured RTO limits, explicit search exhaustion, multiple independent attacks in hardening, weights, legitimate-operation preservation, unchanged input snapshots, and boundary self-protection. Containment checks include an authorized computed restriction, absence of invented responder permissions, all attacker wait/destruction branches, ordering-sensitive success, two independently destructive sessions that defeat every response order, unknown authority, and the shared verification budget. Small finite weighted alternatives have predeclared expected minimum costs.

Passing these tests establishes application-level consistency of the supported implementation. It does not establish exhaustive AWS conformance, an independently proved formal composition theorem, live restoration, clean backup content, full-cloud threat coverage, or measured scalability across large accounts. Required next evidence includes provider sandbox positive/negative operation conformance, broader independent transition/game coverage and implementation refinement, actual EBS restore and application validation artifacts, controlled timing observations, and scaling measurements. These remain explicit report limitations.

## Primary semantics references

AWS describes policy-layer evaluation and explicit-deny precedence in [Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html) and key-policy delegation in [KMS key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html).

[CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html) documents that cancellation leaves the key disabled and that direct cross-account use is unavailable. [ScheduleKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_ScheduleKeyDeletion.html) describes the delayed deletion request.

[AWS Backup Vault Lock](https://docs.aws.amazon.com/aws-backup/latest/devguide/vault-lock.html) describes deletion protection, governance removal, compliance grace time, and immutable lock behavior. [Backup restoration](https://docs.aws.amazon.com/aws-backup/latest/devguide/restoring-a-backup.html) describes restore metadata, execution roles, asynchronous restore jobs, and the absence of a restore-time SLA. [AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) describes caller/trust permissions and session-policy intersection.


## Explicit recovery safety (17 October 2026)

Engine 1.4.0 adds selected-strategy prefix containment with conservative default
compatibility. The [new finite report](../artifacts/validation/recovery-closure-20261017.json)
retains 148 supported objective comparisons and four source refusals separately;
all supported labels and conditional flags agree. Thirteen generated safe cases
avoid hypothetical unused-key enabling, while 18 unsafe current-only ablation
positives are rejected. The reference reuses the independent joint graph, and
arbitrary authority mutation remains outside its fragment. Persisted job/export,
mode validation, zero-check evidence and dashboard checks cover the public flow.
[Behavior, experiment design and exclusions](recovery-safety.md) remain distinct
from provider evidence and a general proof. Earlier reports retain their dated
engine/source versions and are historical evidence.


## Complete selected-policy replay (17 October 2026)

Engine 1.5.0 optionally captures the entire selected joint policy, separately
from display truncation. The independent numeric verifier replays that supplied
graph without synthesis, binds external expected inputs and checks exact opposing
branch coverage, executable common actions, budgets and observed validated
recovery. It reuses the previous independent reference and has a strict smaller
fragment; nonzero application-validation delays are explicitly unsupported.
Successful replay is conditional model evidence and cannot authenticate a
producer, establish fresh real infrastructure facts or verify AWS behavior.

All 2,875 backend tests pass, including 256 certificate tests (43 real CLI
subprocess checks). All 12 frontend tests and the production build pass. The
retained experiment verifies 25 selected policies and rejects 559 corruptions
across 23 mutation families. Capture limits, strict schemas, hash pinning,
unsupported cases, time/state exhaustion, saved worker/API exports and normal
workspace isolation are checked separately. The browser download is replayed
with bundled and separately read expected facts, and an uploaded mutation is
rejected without overwriting the saved conclusion. See
[full semantics and limits](strategy-certificates.md),
[experiment](../artifacts/validation/strategy-certificates-20261017.json),
[browser record](../artifacts/validation/strategy-certificates-ui-20261017.json)
and [build record](../artifacts/validation/strategy-certificates-build-20261017.json).


## Evidence freshness and drift (17 October 2026)

On-demand evidence reviews replay the original certificate and compare complete
saved inputs under a required age policy and one server clock reading. Full
hashes include timestamps and unknown fields; new evidence never resets original
model deadlines. Persisted API/export checks include a contract change during
replay, all age/status boundaries, exact expected-input reproduction and
assessment-scoped pagination. Six migration checks cover prior-row preservation,
idempotence, ORM schema agreement and protected foreign keys.

The retained 48-case rules experiment has 48 predeclared agreements (4 matching,
35 reanalysis, 9 unknown). This is not another independent model oracle. The
browser-submitted changed policy/coverage case requires reanalysis even though
the original policy replays successfully. Its full downloaded export reproduces
all non-duration fields. See [scope and rules](evidence-reviews.md),
[retained cases](../artifacts/validation/evidence-reviews-20261017.json),
[browser record](../artifacts/validation/evidence-reviews-ui-20261017.json) and
[final build](../artifacts/validation/evidence-reviews-build-20261017.json).


## Delayed application-validation certificates (17 October 2026)

Verifier 1.1.0 adds a certificate-specific independent numeric enqueue variant
matching the producer's completion-only observations. It retains all delayed
outcomes, pending queues, stale history and time/action limits. It does not
normalize certificate observations. The full backend suite passes 3,121 tests,
including 132 new verifier and eight application checks; all production engine source
hashes remain unchanged. The retained 77-policy experiment (52 delayed / 25 zero-delay)
rejects 1,747 corruptions;eight negative cases retain six losing / two unknown results, unavailable capture
and rejected rebound policies. These are closed-fragment checks.

The actual saved 18-node/23-edge delay 1–3 / lag-one job verifies in the worker, API and
externally pinned CLI. An invented running observation is rejected without
rewriting saved evidence. The original expired window still requires reanalysis.
No new visual check was completed because browser access was disabled; earlier
UI records retain their dated versions. [Full semantics and evidence](delayed-validation.md).


## Shared physical-key certificates (17 October 2026)

Verifier 1.2.0 independently replays two backup alternatives sharing one key,
with strict original topology validation, separate backup deletion and unchanged
prefix safety, delayed effects and observed validation. There are 224 new pure
verifier tests and 11 application integrations; all 3356 backend tests pass.
Production engine and historic numeric reference hashes are preserved.
[Full scope](shared-key-certificates.md),
[retained experiment](../artifacts/validation/shared-key-certificates-20261017.json)
and [build evidence](../artifacts/validation/shared-key-certificates-build-20261017.json)
separate complete policy replay, adversarial graph corruption, structural
refusal, actual negative outcomes and legitimately valid alternate-input cases.
Generated saved-job/API/CLI checks stay outside the normal workspace. No provider,
authenticity, execution or new visual-validation claim is made.


## Acquired attacker-role certificates (17 October 2026)

Verifier 1.3.0 composes independently encoded held-role authority with recovery
prefix safety and completion-only validation. The full generated authority
matrix, hidden/chained acquisition, retained sessions, trusted-role overlap,
unknown caller authority, exact deny targets, original time/action budgets and
complete opposing branches are checked. New public tests exercise worker
persistence, downloads, immutable exports, API rechecks, external CLI pinning,
coherent session-history tampering and review drift. The actual isolated saved
27-node/40-edge policy retains three held sessions after source denial; erasing
them fails verification. [Scope, denominators and final validation](authority-certificates.md).


## Combined shared-key and acquired-role certificates (17 October 2026)

Verifier 1.4.0 composes retained attacker-role authority with shared physical-key
identity, recovery-prefix safety and completion-only validation. Every backup
retains its own deletion bit and restore choice while common key state is stored
once. Tests cover held/hidden/chained sessions, zero attack budget, both safety
objectives, uncertain validation, both backup deletion alternatives, protected
authority and complete original source validation. Six handwritten controllers
verify without synthesis.

The retained experiment keeps 99 policies, 2791 corruptions across 34 families,
12 negative cases, six source refusals and 120 alternate-input rebindings with
separate denominators. A separate read-only audit regenerated every mutation
and alternate-input descriptor/hash and replayed all certificates; all eight
backup-deletion cases preserve both single-backup deletion observations.
The actual 29-node/44-edge saved policy verifies through worker/API/export/CLI
and rejects altered held sessions. [Exact evidence and finite limits](combined-certificates.md).
No provider, authenticity, execution or new visual-validation claim is made.


Final combined-milestone checks pass **3813 backend tests** and **20 frontend
checks**, with **106 new verifier tests** and **16 new application tests**.
All source/input/policy hashes and corruption/rebinding reproductions pass.
The restarted normal workspace is empty, and the isolated QA service is stopped.


## Submitted evidence and scheduled reviews — 20 October 2026

Migration 0003 retains explicit evidence sources, immutable idempotent inventory
submissions, revisioned monitor settings and persistent run history. The worker
freezes a selected source head and original inputs/current contract/policy at
queue time, then uses execution time for independent review. Missed intervals
coalesce, active jobs block duplicate scheduling, and existing job ownership,
cancellation and lease rules prevent partial review publication. Pausing stops
future jobs without changing already captured work.

The dashboard uses actual sources, submissions, settings and complete histories.
An isolated background-worker flow follows two accepted source updates, checks
export hashes and reproduces both review conclusions, preserves the original
assessment and deadline, and pauses the monitor. No AWS request, paid service
or generated normal-workspace input is used. Work browser access remains
disabled and is not retried; component/build evidence is separate from visual QA.
[Full behavior and validation](evidence-monitoring.md).

This is durable local submitted-evidence monitoring, not authenticated continuous
cloud acquisition. The existing reviewer, verifier 1.4.0, engine 1.5.0 and earlier
numeric references are unchanged. Workflow completion remains **12/18 gates**.
SQLite concurrency is checked; PostgreSQL runtime/global queue reservation,
provider conformance, real restores, refinement and production load remain open.


Final monitoring verification passes **3933 backend tests** and **30 frontend
checks**, including 120 new backend cases and ten new frontend checks. The
production dashboard build passes. Migration 0003 is active in the normal
service; all ten workspace collections remain empty, and the isolated QA service
is stopped. The SQLite manual-producer queue race is fixed and tested, including
a negative control that detects removal of the reservation. Engine/reference
and original reviewer/verifier hashes are unchanged.

## PostgreSQL queue admission — 20 October 2026

The existing **3933 backend tests** pass with a common admission reservation for
manual jobs and scheduled reviews. **11 additional PostgreSQL 16.15 checks**
exercise migration 0003, public analysis/hardening admission after input reads,
competition with schedulers at 49/50 active jobs, same-monitor deduplication,
different-monitor competition, rollback release and actual evidence-worker
completion. Test connections deliberately default to REPEATABLE READ; application
connections must override that to READ COMMITTED. All generated facts are loaded
into temporary test schemas. No cloud operation is used.

[Admission semantics](postgres-job-admission.md) and the
[retained validation](../artifacts/validation/postgres-job-admission-20261020.json)
describe the checks. The unchanged dashboard assets are served by the restarted
local application; all ten normal workspace collections remain empty. Prior
frontend/component/build evidence remains separate from this backend change.
Browser access remains disabled. Hosted deployment, sustained load, heartbeat
latency under contention and actual provider/restore correspondence remain open.
