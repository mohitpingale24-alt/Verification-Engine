# Delayed containment and uncertain observations

Engine 1.4.0 provides an optional discrete-time containment game and an
optional common recovery workflow. It computes a
response from the saved inventory, recovery contract and explicit timing
profile. The dashboard accepts that profile when an assessment is queued;
the durable job freezes it, and the result exports it with its policy graph.
There are no account, role, delay or timing-evidence defaults in this form.

The earlier atomic game remains separately available. Delayed containment is
reported at `strategy.timed_model`. Its `model_status` is
`winning_within_model`, `no_winning_strategy` or `unknown`. All results remain
`conditional_unverified` for actual AWS behavior. An omitted profile reports
`not_configured` and cannot imply successful timed containment.

## Timing and observation inputs

`bounds.containment_timing` has the following fields. Numeric bounds limit
local analysis complexity; they are not measurements of provider behavior.

| Field | Meaning and accepted range |
|---|---|
| `tick_seconds` | Supplied positive finite seconds per tick, at most 86,400 |
| `horizon_ticks` | Containment deadline in 1–32 ticks |
| `operation_delays` | Minimum/maximum ticks until `iam:PutRolePolicy`, `kms:EnableKey` or `kms:CancelKeyDeletion` becomes effective; each interval is 0–32 and ordered |
| `observation_lag_ticks` | Maximum age of a timestamped observation, 0–4 ticks |
| `observation_fields` | Nonempty unique selection of `keys`, `deleted`, `unlocked`, `denied_roles`, `denied_keys`, `attacker_roles`, `changed_trust`, `removed_boundaries` |
| `initial_attacker_role_arns` | Collected IAM role identities already held by the attacker; the contract's compromised role is also always included |
| `sessions_complete` | Explicit completeness assumption for the initial attacker role/session list |
| `assumptions_reference` | Reference to supplied measurements or a reviewed assumption document |
| `max_belief_states` | Maximum number of possible worlds in any one belief, 1–10,000 |
| `recovery` | Optional recovery workflow profile; omit it to retain containment-only analysis |

Missing intervals matter when an operation is needed. A harmless attacker can
be contained without issuing a write; a complete deny-only strategy does not
need unused key-repair timing. A needed operation with no declared interval
leaves that candidate unknown. No alternate fully verified choice means an
unknown conclusion. Invalid inputs, incomplete initial policy/session
coverage, missing roles and overlap between attacker and trusted recovery
authority cannot establish a positive conclusion.

### Optional common recovery inputs

`bounds.containment_timing.recovery` adds the following explicit assumptions.
There are no default delays, successful outcomes, credential lifetimes or
evidence references. Entirely blank operation pairs in the dashboard are
omitted; a partially filled pair is rejected.

| Field | Meaning and accepted range |
|---|---|
| `deadline_ticks` | Absolute deadline for observed completed restoration and passed validation, 1–64 ticks from `inventory.collected_at` |
| `sessions_valid_through_tick` | Declared validity limit for modeled recovery sessions, an absolute tick in 0–64; renewal is not modeled |
| `operation_delays` | Ordered intervals of 0–32 ticks for `sts:AssumeRole`, `kms:CancelKeyDeletion`, `kms:EnableKey`, `backup:StartRestoreJob`, `backup:WaitForRestoreCompletion`, and `application:Validate` |
| `observation_fields` | Nonempty unique selection of the eight physical fields above plus `restore_jobs` and `application_validation` |
| `restore_outcomes` | Nonempty unique selection of `COMPLETED`, `FAILED`, `ABORTED`; every declared outcome is explored |
| `validation_outcomes` | Nonempty unique selection of `passed`, `failed`; every declared outcome is explored |
| `assumptions_reference` | Nonempty reference of at most 2,048 characters supporting recovery delays, observations, outcomes and session lifetime |

The recovery solver needs both `restore_jobs` and `application_validation` to
establish observed success. A common available actor must separately be
authorized for `backup:DescribeRestoreJob`; declaring an observation does not
grant that permission. `backup:WaitForRestoreCompletion` is a duration for an
automatic environment event, not an API request issued by the responder.
`application:Validate` represents the reviewed application-check contract,
not an IAM service action. Named nonservice actors in its required operations
must have available credentials in every relevant world.

## What the scheduler checks

The initial inventory is assumed to be the exact physical state at tick zero.
Each possible world contains its resource/authority state, accepted pending
operations, remaining attacker actions, and observation history. The
responder's belief contains every world compatible with its observations and
previous requests. Pending completion and remaining attacker action budgets
are hidden even when all physical state fields are observed.

For each tick:

1. The responder chooses one uniformly authorized operation for the entire
   belief, or waits. A pending request on the same resource prevents another
   overlapping defender request on that resource.
2. The environment chooses every permitted zero-time effect. For an interval
   such as `[0,1]`, both immediate and delayed delivery must be checked.
3. The attacker waits or performs one authorized atomic operation. A pending
   deny leaves its target able to act until the deny becomes effective.
4. Time advances. The environment chooses each eligible delayed delivery and
   every order of simultaneous arrivals. Delivery is mandatory at the supplied
   maximum. Accepted writes remain pending if their issuer later loses access.
   A queued key repair whose expected service state changed completes without
   an effect; it cannot resurrect a deleted key or overwrite an incompatible
   state.
5. The responder receives a projection of a physical state at any known
   timestamp within the declared lag. All worlds producing that same visible
   timestamp and projection are merged before the next decision.

Recovery capability is checked initially, after each immediate effect, after
each attacker operation and between every delayed effect. Attacker waits
consume time without consuming attack depth; defender waits consume time
without consuming response actions. `recovery_depth` bounds issued defender
actions separately from each recovery query. A candidate must succeed for
every attacker, effect-arrival and observation branch. A role acquired in
only some hidden worlds can still be denied by one uniformly permitted
request in all those worlds.

Containment ends only when every possible world has executable recovery
capability, every acquired attacker role is effectively denied or provably
lacks a supported operation, and pending effects have drained. Exhausting the
attacker action budget alone does not prove containment. An unresolved deadline
establishes the absence of a winning strategy only within this bounded action
library. State, wall-clock or belief limits return unknown.

Mode A, atomic containment and delayed containment share one analysis state
budget and wall-clock deadline. The delayed solver receives no fresh budget.

## Common recovery after effective containment

With a recovery profile, containment succeeds only if its selected leaves
also admit a common recovery policy. Entry requires that every possible world
is contained and every pending containment effect has drained. The solver
carries the existing observation into recovery; changing phases does not
reveal hidden state. The workflow uses the remaining response actions and the
same state and wall-clock budgets. Time already spent containing counts
towards the absolute overall deadline.

Recovery requests are serialized and each branch has at most one restore job.
The default conservative joint handoff also checks durable authority. A currently disabled key
cannot establish containment if enabling it could reopen an attacker action.
The model requires effective attacker-role denies or no supported attack in
both the current state and a conservative projection with every
Disabled/PendingDeletion key Enabled. Deleted and unknown keys are not
resurrected. The projection includes keys for unused backup alternatives, so
`no_winning_strategy` concerns this strengthened objective rather than every
possible strategy-specific repair path. `handoff_durability` exports the exact
criterion and limitation. Future recovery actions that change physical policies
or resources must extend this closure check.

Engine 1.4.0 additionally offers explicit `recovery_containment: strategy_specific`.
This checks current containment at entry and every actual recovery effect prefix,
including cancellation, enabling and zero-delay/delayed outcomes, without
hypothetically enabling unused alternatives. A failed early recovery handoff can
lead to further containment search. The default preserves the earlier condition.
[Recovery safety](recovery-safety.md) records the 148 agreeing finite comparisons,
13 safe admissions, 18 unsafe ablation positives rejected and exact scope.

A uniform action must be authorized and executable in every world compatible
with the current observation. Role credentials become available only after
the modeled `sts:AssumeRole` effect. Key repairs, submission, asynchronous
completion and validation use their supplied delay intervals. An accepted
restore completes through environment events, including when the responder
waits; it does not recheck the submitter's restore-submission permissions.
Execution-role and runtime dependencies remain checked separately.

Success requires completed restoration and passed application validation in
every possible physical world, observations confirming both, no pending
recovery effects, and elapsed time within the declared deadline. Every
supplied restore and validation outcome is universal: an allowed failed or
aborted outcome defeats the finite guarantee. A known failing branch defeats
a candidate even if another branch is unknown. Missing needed delay bounds,
required observations, polling coverage or credential availability produce
unknown rather than an assumed success.

The fragment excludes retries, credential renewal, initial in-flight restore
jobs and new attacker operations after effective containment. Declaring only
successful outcomes is a supplied assumption, not evidence of a guaranteed
provider restore. Broader workflows and actual provider behavior remain
unverified.

## Evidence and limits

The flat policy graph records observations, a common responder choice,
possible physical worlds, pending effects and successor observation branches.
It exports at most 250 nodes and 1,500 edges, with explicit truncation counts.
Each node displays at most 16 possible worlds; `world_evidence_complete` and
omitted-world counts distinguish that display limit from completed synthesis.
Rejected choices retain compact reasons and witnesses rather than recursive
subtrees. Example environment outcomes illustrate edges; they are not an
exhaustive replay trace. A truncated export cannot independently replay the
entire computed policy.

Without `recovery`, the recovery guard proves that each possible actual state has some recovery
plan. Different hidden states may require different plans. This does not yet
prove one recovery strategy chosen solely from available observations.
The horizon bounds
containment; it does not include completed restoration and application
validation. Existing RTO observations retain their separate conditional scope.

With `recovery`, `goal` is `containment_and_validated_recovery` and
`recovery_workflow` retains the common policy and its observation branches.
`model_recovery_strategy_verified` and
`model_overall_restore_deadline_verified` become true only for a complete
joint win. Without it, `goal` is `containment` and those model flags remain
false. Actual execution fields `actual_aws_mode_b_verified`,
`recovery_strategy_verified`, `overall_restore_deadline_verified` and
`automatically_executable` always remain false. A local model win is still
reported as `conditional_unverified`.

The recovery graph separately exports at most 250 nodes, 1,500 edges, 16 worlds
per node and 16 roots. Truncation and omitted counts are explicit. The
`root_selection` field distinguishes leaves of the selected containment policy
from recovery leaves evaluated for rejected or unresolved choices; the latter
must not be presented as the selected strategy.

Tick zero is the inventory collection timestamp. When an RTO is declared,
`contract_rto_comparison` compares incident-to-inventory elapsed time plus the
declared recovery deadline against that RTO. An unavailable or invalid time
origin leaves this comparison unknown. `model_rto_verified` additionally
requires a complete joint win and a deadline comparison that meets the RTO.
The comparison stays separate from the existing measured-restore evidence
gate and establishes no operational RTO guarantee.

The model does not include initial in-flight cloud operations, attacker API
latency, provider-verified session expiry, physical key destruction, unrelated
service timers or arbitrary concurrent requests. Its initial
session completeness, exact snapshot, attacker rate, timestamped observations
and effect-delay intervals are supplied assumptions. Supporting all of these
against actual AWS behavior remains a workflow gate.

The independent joint checker agrees on 194 generated cases across 17 families,
including delayed recovery-role acquisition, two backup alternatives, repair
races and shared handoff budgets. This expands the earlier separate timing
and recovery checks; it remains a closed finite fragment. See
[the report](../artifacts/validation/joint-recovery-20261011.json),
[validation scope](account-free-validation.md) and
[conditional composition obligations](joint-composition.md).

Extensions of that same independent graph now check 105 acquired-attacker-role
cases and 151 supported shared-key comparisons, all agreeing. Four shared-key
structural refusals remain separate; the extensions are not a second independent
graph implementation. Retained sessions, chained/hidden acquisition, delayed
denials and one physical state shared by dependent backups are covered in their
declared fragments. Arbitrary policy/trust/boundary changes and live provider
behavior remain outside those comparisons. Thirty-seven additional engine
regressions check related authority/dependency edges. See
[extended validation scope](account-free-validation.md).

IAM checks temporary-credential permissions per request, and changed policies
can affect existing sessions after propagation. AWS describes that propagation
as potentially taking minutes. [IAM temporary credential controls](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html)
and [IAM eventual consistency](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html#troubleshoot_general_eventual-consistency)
do not supply a guaranteed maximum for these local intervals.

[KMS consistency](https://docs.aws.amazon.com/kms/latest/developerguide/accessing-kms.html#programming-eventual-consistency)
also permits delayed visibility. [CancelKeyDeletion](https://docs.aws.amazon.com/kms/latest/APIReference/API_CancelKeyDeletion.html)
leaves a key disabled, and [DescribeRestoreJob](https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_DescribeRestoreJob.html)
distinguishes submitted/running restoration from completed restoration and
validation. None of those operations is executed by this analysis.

## Local independent validation

```sh
.venv/bin/python scripts/validate_timing.py
```

The retained [timing report](../artifacts/validation/timing-20261011.json)
compares 83 generated inputs across nine families with an independently
implemented numeric reference. That reference builds the reachable belief
graph and tabulates outcomes backwards by elapsed time. It imports no
application solver and shares only the separately implemented atomic reference
permission/recovery fragment. All 83 labels agree; 35 atomic wins become
losses once timing is considered, and the comparison has no false wins.

The independent fragment contains one attacker role, one initially enabled
symmetric key and one EBS Backup alternative. It checks mixed-zero intervals,
destructive and repairable attacks, deadlines, stale/partial observations,
action/repair bounds, missing authority/timing/coverage and belief limits.
Separate hand-checked regressions cover hidden acquisition of a second role,
conflicting trust and extra initially acquired roles. The acquired-role and shared-key extensions above add joint coverage. Arbitrary
mutation, broader asynchronous concurrency and provider evidence remain pending.
Generated inputs belong only to verification reports and temporary tests; the
normal application workspace receives no test inventory or recovery evidence.

```sh
.venv/bin/python scripts/validate_recovery.py
```

The [common recovery report](../artifacts/validation/recovery-20261011.json)
compares the joint model with an independent numeric reference for a closed
single-backup, single-key fragment. Its attacker is already contained, the key
starts enabled and the recovery principal is directly available. It excludes
role acquisition and key repairs. It checks submission and automatic
completion, observed validation, absolute deadlines, outcome failures, stale
observations, credential lifetime assumptions and missing timing or polling
permission. Additional engine regressions cover hidden repair decisions,
assumed-role availability and the shared analysis budget. Agreement in this
fragment does not establish correspondence with AWS, arbitrary recovery
workflows or complete evidence replay after export truncation.
