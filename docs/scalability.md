# Local engine scalability measurements

Engine **1.3.2** completes all 24 fresh-process joint containment/recovery
measurements at 1, 10, 100 and 1,000 backup alternatives, with both shared and
distinct keys. Three 1,000-distinct-key runs complete in 2.307–2.318 seconds
under the unchanged three-second and 20,000-state bounds; every initial plan
is retained. The archived 1.3.1 runs returned unknown for those three cases.
These are favorable generated local models, not production capacity or AWS
timing evidence.

The fix changes only bounded permission-view retention: a 32-entry cache now
evicts its least recently used view instead of permanently retaining its first
32 probes. Its exact role/key-policy, trust and boundary state keys remain
unchanged. Cold policy probes can no longer prevent a frequently used view
from being cached. No action, successor, adversarial branch or search limit
was removed. Regression checks exercise eviction, authority and unchanged
input policies directly.

Current evidence:

- [24 current joint measurements](../artifacts/validation/joint-scaling-20261011.json).
- [24 matched before/after measurements](../artifacts/validation/joint-scaling-comparison-20261011.json),
  [archived 1.3.1 measurements](../artifacts/validation/archive/engine-1.3.1/joint-scaling-20261011.json)
  and [archived engine source](../artifacts/validation/baselines/engine-1.3.1.zip).
- [Complete-result cache preservation](../artifacts/validation/joint-cache-conservation-20261011.json)
  compares the archived and current engines separately from timing measurements.

All 460 full output comparisons match: 194 prior joint cases, 155 shared-key
cases, 105 acquired-role cases and six generated shared/distinct-key sizes
through 100. Twenty timed unknowns remain identical. The only excluded output
paths are `/evidence/engine_version`, `/summary/duration_seconds`,
`/strategy/duration_seconds` and `/strategy/timed_model/duration_seconds`;
all modeled ticks, budgets, policies, complete plans, flags and other fields
are compared exactly. Raw outputs and source/input/archive hashes are retained.
The flat engine archive omits schemas, so both engines use the identical hashed
current schema dependency. This is regression evidence, not independent truth.

Recorded current medians, with three fresh processes per row:

| Backup topology | Alternatives | Key count | Engine seconds | Peak MiB | Joint model wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| Distinct keys | 1 | 1 | 0.0422 | 38.6 | 3 / 3 |
| Shared key | 1 | 1 | 0.0431 | 38.6 | 3 / 3 |
| Distinct keys | 10 | 10 | 0.0462 | 39.6 | 3 / 3 |
| Shared key | 10 | 1 | 0.0436 | 39.7 | 3 / 3 |
| Distinct keys | 100 | 100 | 0.0919 | 43.7 | 3 / 3 |
| Shared key | 100 | 1 | 0.0478 | 39.6 | 3 / 3 |
| Distinct keys | 1,000 | 1,000 | 2.3122 | 214.9 | 3 / 3 |
| Shared key | 1,000 | 1 | 0.1043 | 49.8 | 3 / 3 |

The benchmark models zero-delay containment, complete observations, successful
restore/validation outcomes and one attacker action. Bounds, generator inputs,
source/input/report hashes and process peak memory are retained. All runs keep
every initial plan, leave inputs unchanged and keep actual AWS flags false;
they write no application data. Large distinct-key outputs retain substantial
memory. The incomplete baseline has a median 3.520-second engine call including
result construction after timeout, versus the current completed 2.312 seconds.
Because completed work differs, no speedup ratio or reduced-memory claim is
made. The batches ran sequentially, not in randomized/interleaved order.
Only summaries and complete-result hashes are retained for these timing runs,
not complete policy traces. The benchmark calls the solver directly; the public
contract currently admits at most 100 selected backups, so the 1,000-backup
measurement is beyond that admission limit and is not end-to-end app capacity.

```sh
.venv/bin/python scripts/benchmark_joint_recovery.py
.venv/bin/python scripts/compare_joint_scaling.py
.venv/bin/python scripts/compare_joint_cache.py
```

Deeper attacks, negative searches, nonzero propagation/observation delays,
large hidden beliefs, concurrency and hosted PostgreSQL workloads remain
unqualified. The three-second budget is a search bound, not an end-to-end
service guarantee. Exhaustion continues to return unknown.

## Historical atomic-model measurements

On 11 October 2026, engine **1.1.3** completed the 1,000-alternative generated
workload within the unchanged three-second and 20,000-state bounds. All three
runs covered 1,001 attack prefixes and retained all 1,000 initial recovery plans.
The preceding 1.1.2 engine returned unknown at its deadline. These are local
finite-model measurements, not AWS conformance or production qualification.

The following evidence remains historical 1.1.3 atomic-model measurement. It
does not measure the current joined belief game; the current local benchmark
above has its own declared fragment and source fingerprints.

Retained evidence:

- [Historical 1.1.3: 33 fresh-process measurements](../artifacts/validation/scalability-20261011-113.json).
- [Twelve old/current pairs, 24 fresh processes](../artifacts/validation/scalability-comparison-20261011.json).
- [Full-plan, permission and game preservation checks](../artifacts/validation/conservation-20261011.json).
- [Historical 1.1.2 measurements](../artifacts/validation/scalability-20261011.json)
  and [verified source archive](../artifacts/validation/baselines/engine-1.1.2.zip).

## What changed

Relationship lookups use construction-time indexes with the original edge
order and duplicate behavior. Resource ARN lookup preserves direct identifiers
and first-match aliases. Authorization reuse includes all role-policy, key-policy,
trust and boundary mutations plus the exact typed request context; a context
change cannot borrow another request's permission. Restore-check reuse includes
the current dependency keys and reachable trusted actor set.

The recovery objective is an OR over alternatives. Internal guards can stop once
one complete, fresh, authorized repair/restore witness passes the requested
timing evidence. A failed or unknown alternative is never a witness. Negative
and unknown conclusions still inspect every selected alternative. Initial
reports and complete recovery requests still list every plan, using a separate
cache from private capability witnesses.

No attack operation, role, key, repair successor or opposing game branch is
removed. Search counters measure work actually expanded; earlier versions
expanded every alternative at each successful internal guard. The 1,000-case
Mode A counter is now 3,002 expanded nodes, including all 1,001 attack prefixes,
one complete initial-plan query and 1,000 existential guard queries. Those queries
check 2,000 recovery alternatives in total. The smaller count comes from proving
the existing OR predicate efficiently, with unchanged action-depth quantifiers.

## Run a new comparison

The commands below use the currently installed engine and new filenames so
the historical reports remain intact. Exact reproduction of the old report
requires its recorded 1.1.3 source fingerprint.

```sh
.venv/bin/python scripts/benchmark_engine.py \
  --sizes 1 10 100 1000 --repetitions 3 \
  --attack-depth 1 --recovery-depth 8 --depth-sweep 2 3 \
  --timeout-seconds 3 --max-states 20000 \
  --output artifacts/validation/scalability-new-run.json

.venv/bin/python scripts/compare_scalability.py \
  --baseline artifacts/validation/baselines/engine-1.1.2.zip \
  --output artifacts/validation/scalability-comparison-new-run.json

.venv/bin/python scripts/compare_engine.py \
  --baseline artifacts/validation/baselines/engine-1.1.2.zip \
  --output artifacts/validation/conservation-new-run.json
```

Source/input hashes identify each historical measurement. The measured 1.1.3 engine digest is
`e7f367b9447b24648636bec79a54d1df3a0301a597a8771fb267bca70fd25f70`.
All measured workers matched stable engine sources and left their inputs
unchanged. The paired benchmark alternates baseline/current execution order
and verifies identical snapshot and contract hashes for each pair.

## Workloads and method

`recovery_candidates` grows EBS Backup alternatives and their independently
encrypted keys around one generated workload. A compromised role can disable
each selected key; recovery can repair it and restrict the compromised role.
Vault Lock is immutable. `unrelated_inventory` retains one attacked alternative
and adds the stated number of unrelated volumes and IAM roles.

All facts are explicitly generated model inputs: complete policy coverage,
absent organization/session/grant layers, full-width volume/snapshot identifiers,
UUID keys, declared Availability Zone/type/64-GiB restore metadata and declared
destination/application prerequisites. No account was accessed, restore executed,
policy installed or application database written.

Measurements used macOS 26.6.2, arm64, ten logical CPUs and Python 3.12.10.
Each performance case has three fresh-process repetitions. Engine wall time
includes normalization, Mode A, recovery and atomic Mode B; memory is process
peak resident memory, including imports, generated inputs and result construction.
Darwin bytes and Linux KiB are normalized to bytes. A parent watchdog covers
work outside search deadline checks; no process needed watchdog termination.

## Results

Recorded 1.1.3 medians; bounds are one attacker action, eight recovery actions,
20,000 shared expanded nodes and three seconds. Each row's Mode A result is
holds within those modeled bounds; actual AWS verification remains false.

| Family | Size | Resources / principals | Engine seconds | Peak MiB | Attack prefixes | Initial plans |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Recovery alternatives | 1 | 4 / 3 | 0.0010 | 29.8 | 2 | 1 |
| Recovery alternatives | 10 | 22 / 3 | 0.0028 | 29.7 | 11 | 10 |
| Recovery alternatives | 100 | 202 / 3 | 0.0321 | 33.7 | 101 | 100 |
| Recovery alternatives | 1,000 | 2,002 / 3 | 1.5483 | 191.4 | 1,001 | 1,000 |
| Unrelated inventory | 1 | 5 / 4 | 0.0010 | 29.8 | 2 | 1 |
| Unrelated inventory | 10 | 14 / 13 | 0.0013 | 30.2 | 2 | 1 |
| Unrelated inventory | 100 | 104 / 103 | 0.0036 | 30.3 | 2 | 1 |
| Unrelated inventory | 1,000 | 1,004 / 1,003 | 0.0236 | 36.7 | 2 | 1 |

The paired comparison measures 100 relevant alternatives at 1.2020 seconds
before and 0.0315 seconds after, a **38.2-fold median speedup** for completed
analyses with the same conclusion. With 1,000 unrelated resources and roles,
the paired medians are 0.2564 and 0.0237 seconds, a 10.8-fold speedup.

For 1,000 relevant alternatives, paired current runs complete at a median
1.5640 seconds; all baseline runs return unknown at their deadline. A speedup
ratio is deliberately omitted because baseline and current completion differ.
The current completed workload peaks near 192 MiB, above the incomplete
baseline's roughly 120 MiB. These are different amounts of completed work;
no reduced-memory claim is made for that case.

Ten-alternative sweeps at attack depths two and three complete all 56 and 176
attack prefixes. Destructive key-policy authority still yields a violation.
Both the two-state and 0.01-second guard cases still return unknown with explicit
limit reasons. Successful performance cases also complete the atomic containment
model; their real AWS containment flag remains false.

## Correctness and remaining limits

Preservation checks match 76 complete recovery cases, 76 private capability
queries with subsequent complete-export checks, 15,936 permission decisions,
12 typed-context guards and 12 complete analysis/game policies. Failed and
unknown plans, witnesses, assumptions, input evidence and claim boundaries remain
intact. Both limit-refusal checks pass. The independent closed-fragment oracle
separately agrees on 42 configurations. Agreement with an archived engine is
regression evidence, not independent AWS ground truth or a general proof.

The larger test is limited to one attacker action and a favorable recovery
structure with independent keys. Deeper attack branching, shared-key repair
chains, expensive negative searches, timing races, API concurrency, collection
throughput and PostgreSQL/hosted load remain unqualified. Memory still grows
with stored states and full reports. Bound exhaustion must remain unknown.
