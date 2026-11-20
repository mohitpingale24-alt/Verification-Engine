# Validation without an AWS account

The account owner currently has no AWS account. CloudSentinel can continue to be
built and checked locally with the installed open-source dependencies. Account
creation, purchases and cloud resources are not prerequisites for these checks.
Live inventory, provider conformance and actual restoration remain separate,
pending evidence gates.

The normal application workspace remains empty. Generated configurations belong
only to automated checks and their evidence reports. They are not an inventory
of a real account and are never inserted into the normal application database.
API and interface checks may use an isolated temporary test database that is
kept separate from normal workspace storage.

## Independent reference checks

```sh
.venv/bin/python scripts/validate_reference.py
```

The reference checker uses a deliberately smaller, closed operation and policy
fragment than the application engine. It independently evaluates the supported
permissions and explores repair, attack and alternating containment choices.
Its state representation and game algorithm are separate from the application
solver. Unsupported inputs are rejected rather than assumed safe.

Agreement applies only to the declared test fragment. It does not validate all
IAM forms, every engine transition, AWS behavior, propagation delays, session
enumeration, real backup contents, real restoration, or an operational RTO.
The reproducible report retains the generated inputs, hashes, bounds, reference
labels, application labels and disagreements.

[The reference report](../artifacts/validation/reference.json) currently checks
42 generated configurations across 14 families. Each configuration compares
both post-containment recovery (Mode A) and the alternating containment game
(Mode B). It includes direct restoration, disabled/pending/deleted keys,
repair-depth boundaries, responder authority, missing repair permission,
vault-lock ordering, RPO, destination prerequisites, restore submission,
execution-role permissions, service trust, explicit denies and action/resource
matching. The independently computed attack witness and recovery steps are
retained beside the application result. Source fingerprints identify both
implementations.

The reference fragment has exactly one same-account, same-Region EBS Backup
alternative, one root-delegating symmetric key, one vault and three roles.
It excludes arbitrary policy mutation, role assumption, boundaries, conditions,
grants, organization/session layers, additional dependencies and RTO. A numeric
product state, independent policy matcher and bottom-up game table check the
application's separate state representation and recursive game search.

## Delayed containment checks

```sh
.venv/bin/python scripts/validate_timing.py
```

[The timing report](../artifacts/validation/timing-20261011.json) retains 83
generated inputs, their assumption profiles, hashes and independent labels.
The reference builds a numeric belief graph and computes outcomes backwards
by tick, separately from the application's recursive solver. All 83 labels
agree across nine families; 35 atomic wins become losses with delayed effects.
Tests also cover hidden role acquisition, conflicting trust, strict profile
inputs and frozen persisted job/export behavior. No profile is inserted into
the normal workspace. [Timing scope](timed-containment.md) distinguishes the
containment-only guarantee from the optional common recovery model and actual
provider correspondence.

## Common recovery workflow checks

```sh
.venv/bin/python scripts/validate_recovery.py
```

[The recovery report](../artifacts/validation/recovery-20261011.json) records agreement on all 60 generated cases across 12 families, with zero false wins. It retains
generated inputs, explicit delay/outcome/session assumptions and independent
labels for a closed one-key, one-backup recovery fragment. The application
checks a common policy across hidden states, automatic restore completion,
observed passed application validation and an absolute deadline from the
inventory collection timestamp. Every declared restore and validation outcome
is explored. Missing required observations, intervals, polling authority or
credential availability remain unknown; a known failing outcome refutes a
candidate even if another branch is unknown.

The reference starts with an already-contained harmless attacker, an enabled
key and a directly available recovery principal. It excludes role acquisition,
key repairs and retries, so it does not independently qualify the full joint
containment/recovery transition library.

The independent reference uses a numeric workflow state and separately builds
and solves its observation graph. Engine regressions additionally exercise
hidden repair choices, assumed-role availability, remaining response actions
and shared state/time budgets. Schema tests reject coerced timing integers,
unsupported operations and implicit success assumptions. An isolated API
check queues the nested profile, executes the durable worker and verifies that
the saved result and downloadable export preserve the exact assumptions.

Only a complete joint model win verifies the model's common recovery strategy
and overall deadline. Actual AWS, restoration and operational RTO verification
stay false. Session lifetimes and outcome sets are declarations; application
validation is a contract abstraction. The current fragment excludes retries,
credential renewal, initial in-flight jobs, multiple concurrent restore jobs
and new attacker operations after effective containment. Broader independent
workflow coverage and actual provider experiments remain pending.

## Wider joint containment and recovery

```sh
.venv/bin/python scripts/validate_joint_recovery.py
```

[The joint report](../artifacts/validation/joint-recovery-20261011.json) compares
194 generated cases across 17 families with a separate numeric world/event
model, reachable belief graph and backwards table. All application labels,
hand-derived obligations and conditional model flags agree, with zero false
wins in this matrix. Six cases deliberately have unknown conclusions. Inputs,
reasons, individual hashes, complete source manifests and a report-payload hash
are retained. No account access or application database write is involved.

The matrix contains 81 cases with two backup alternatives, 81 with a delayed
recovery helper role, 69 that explore a nonzero containment-to-recovery handoff,
and 38 with multiple possible hidden worlds. These counts overlap. It checks
distinct alternative keys, deletion/repair races, PendingDeletion to Disabled
to Enabled, delayed role credentials, common backup choices, stale observations,
universal outcomes and one shared action bound and absolute deadline.

Widening the checks exposed a model flaw: a Disabled/PendingDeletion key could
hide an attacker action during containment, then recovery could enable the key
and reopen that action. Engine 1.3.1 introduced durable containment; current 1.3.2 retains it at the joint
handoff. It tests denied attacker roles or absence of supported attacks both
now and with every modeled repairable key Enabled. Deleted and unknown keys
are not resurrected. This is a conservative sufficient condition, including
unused alternatives, rather than an exhaustive strategy-specific impossibility
test. Containment-only results retain their separate pointwise scope.

The oracle shares only the earlier independent unconditional policy matcher
and per-alternative structural validator. Its joint state representation,
event transitions, observation merging and solver are separate from production
code. It supports one or two same-account EBS alternatives with distinct
root-delegating keys, one attacker, one responder, a Backup execution role and
an optional recovery helper. Unsupported policies, conditions, trust, coverage,
mapping and timing forms are explicitly refused as unknown.

Attacker role acquisition, arbitrary policy/trust/boundary mutation, removable
vault locks, shared-key redundancy, retries, credential renewal, destruction
timers and broader concurrency are outside this oracle. Separate engine
regressions cover additional edges, but are not independent provider evidence.
The 35 edge regressions include 16 repair/authority obligations; nine
metamorphic checks cover identity relabeling, ordering and display text.
Persistent API/export checks retain the corrected winning and rejected results.

The [conditional composition note](joint-composition.md) states the finite
handoff obligations and an induction argument. It does not prove the Python
implementation, every supported input or AWS correspondence. Formal refinement,
wider authority coverage, live restore evidence and production capacity remain
pending. Prior independent reports were archived before refreshing their
source fingerprints for engine 1.3.2. The prior 1.3.1 reports and source package
remain archived.

## Acquired attacker roles and shared keys

```sh
.venv/bin/python scripts/validate_authority_recovery.py
.venv/bin/python scripts/validate_shared_key_recovery.py
```

The [authority report](../artifacts/validation/authority-recovery-20261011.json)
retains 105 cases across 11 families. All application/reference labels,
hand-derived obligations and conditional flags agree, with zero false wins
in this matrix. Thirty cases contain multiple hidden worlds. A numeric held-role
mask distinguishes acquired sessions from their source role: denying a parent
cannot erase an already acquired role. Cases cover chained acquisition,
initially held roles, missing helper-denial permission, delayed denial races,
harmless roles, exact caller/trust grants and explicit denies. Acquired trusted
response/restore authority and ambiguous direct-trust routes remain explicitly
unknown; they are not simplified into successful containment. Denying a target
role restricts its operations even when an additional session can be acquired.

The [shared-key report](../artifacts/validation/shared-key-recovery-20261011.json)
retains 155 hand-derived cases across eight families: 56 shared-key, 56 distinct-key
and 43 single-backup cases. One physical slot per unique key ensures a key effect
changes every dependent backup. Backup deletion still affects only that backup.
Four paired groups distinguish shared dependencies from independent alternatives.
All **151 supported, completed comparisons** agree, including conditional flags,
with zero false wins. Four unsupported structural refusals are reported separately.
One refusal has an informational application win because another fully known
distinct alternative is sufficient; that is not a supported solver disagreement
or a proven loss. Eight cases contain hidden beliefs.

These extensions reuse the prior independent numeric joint graph and structural/
unconditional policy validators. They add separately encoded acquired authority
and physical key topology, but are **not a second independent graph implementation**.
Original policy/trust/coverage facts are validated before structural projection;
unsupported facts cannot disappear merely to fit the fragment. Reports retain
inputs, reasons, source manifests and payload hashes. No AWS call or normal
application data write occurs. Thirty-seven additional engine regressions cover
protected-role overlap, retained sessions, boundary/trust effects and shared key
aliases; those are implementation checks, not independent provider evidence.

Arbitrary policy/trust/boundary mutation remains outside the extended oracles,
as do removable vault locks, key destruction timers, greater-than-one backup
redundancy objectives, retries, credential renewal and broader concurrency.
Provider correspondence, formal refinement and production qualification remain
pending.

## Cost selection

Run the exhaustive finite-cost check with:

```sh
.venv/bin/python scripts/validate_hardening.py
```

[The saved cost report](../artifacts/validation/hardening.json) compares the
optimizer with every subset of each selected small control set. Cases vary
weights, ties, two distinct attacks and mandatory legitimate operations. A
cheaper unknown subset prevents a minimum-cost conclusion. This checker is
independent of Z3 and CEGIS selection order, but deliberately shares candidate
generation, boundary application, permission checks and Mode A semantics.
It checks optimizer selection; it is not a second AWS semantic oracle.
The retained run covers eight cost cases and all 40 subsets, with no disagreement.

## Scaling measurements

```sh
.venv/bin/python scripts/benchmark_joint_recovery.py
.venv/bin/python scripts/compare_joint_scaling.py
.venv/bin/python scripts/compare_joint_cache.py
.venv/bin/python scripts/benchmark_engine.py --repetitions 3 \
  --output artifacts/validation/scalability-new-run.json
```

Engine 1.3.2 completes 24 fresh-process generated joint measurements using the
unchanged three-second/20,000-state limits. The three 1,000-distinct-key cases
now complete at a median 2.312 seconds; the archived 1.3.1 runs returned unknown.
All initial plans remain exported. Shared-key cases through 1,000 backups also
complete. Inputs, bounds and hashes match the archived measurements. A bounded
least-recently-used permission-view cache fixes rebuilding work without changing
the search graph. Batches are sequential, so no randomized timing or speedup
ratio claim is made. [Current scope and retained evidence](scalability.md).

The [cache conservation report](../artifacts/validation/joint-cache-conservation-20261011.json)
matches every remaining output field in 460 archived/current comparisons,
including 20 identical timed unknowns. It omits only the engine version and
three process-duration fields; modeled time, budgets, plans, policies and
conditional/provider flags remain exact. Full outputs, inputs and source/archive
hashes are retained. Both engines use the same hashed current schema because
the baseline archive contains engine files only. This is a production regression
comparison, not another independent oracle or a timing benchmark.

The benchmark generates explicitly labeled model inventories, runs each case
in a fresh local process, and measures elapsed time, peak process memory and
actual engine outcomes. Relevant recovery alternatives and unrelated account
resources are varied separately. Bounds, hashes, engine/runtime/platform
versions and incomplete outcomes are retained with each measurement.

These measurements describe this machine and finite action library. Growing
attack choices can exhaust the state or time budget. An unknown result at that
limit is recorded as incomplete analysis, never as successful protection.
The benchmark does not establish hosted capacity, multi-user throughput,
PostgreSQL performance or real cloud restore duration.

[The 33 historical version 1.1.3 runs](../artifacts/validation/scalability-20261011-113.json)
use three repetitions per performance case. Version 1.1.3 completes 1,000
recovery alternatives in a median 1.548 seconds, covering every one-action
attack prefix and retaining all initial plans. Bound guards still return
unknown. [The paired baseline comparison](../artifacts/validation/scalability-comparison-20261011.json)
uses identical inputs and bounds; its 100-alternative case is 38.2 times faster.
These are historical 1.1.3 measurements; delayed-model capacity has not been
qualified. The earlier 1.1.2 deadline evidence remains retained separately. See
[methods and limits](scalability.md) for memory, source fingerprints and scope.

```sh
.venv/bin/python scripts/compare_engine.py \
  --baseline artifacts/validation/baselines/engine-1.1.2.zip \
  --output artifacts/validation/conservation-new-run.json
```

[The historical 1.1.3 preservation report](../artifacts/validation/conservation-20261011.json)
checks complete plans, existential capability guards and later complete exports,
changing permissions/context, and full analysis/game outputs against verified
earlier source. This regression baseline supplements the independently
implemented oracle; it cannot establish provider conformance.

## Remaining evidence

Actual AWS validation can proceed later with an existing authorized account or
a genuine exported inventory. It still needs an application owner's reviewed
recovery contract, complete relevant authorization evidence, and isolated
provider/restore experiments. Local test results do not substitute for those
facts. The connector remains available for future authorized read-only use.
