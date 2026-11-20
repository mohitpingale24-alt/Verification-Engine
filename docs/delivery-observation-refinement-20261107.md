# One-tick recovery delivery and observation correspondence

7 November 2026. This extends implementation evidence from physical key effects
to serialized restore/validation scheduling and stale observations. All 540
frozen supported comparisons agree on complete mapped successor groups and
refusal flags. Production code was unchanged in this step.

## Scope and relation

The fragment has a harmless attacker, one enabled physical key, one eligible
backup, fixed authorized restore/validation actors, fixed execution dependencies,
and at most one pending recovery event. It covers start, automatic completion,
validation and wait. New requests are checked against production candidates.
Pending events represent previously accepted requests, whose authority is not
rechecked as if they were new submissions.

These are constructed local information states at ticks two and three. They
exercise transition correspondence; they are not asserted to be reachable
from every complete containment policy. Requests use three remaining response
actions. The phase deadline stays outside this local transition relation and
is enforced by the caller's `RecoveryGame.solve`. This experiment does not
replace that caller or establish whole-policy correctness.

The production event records an earliest and latest delivery tick. The
[independent kernel](../backend/validation/delivery_kernel.py) instead commits
to one permitted absolute tick, hidden from the observer. It imports only the
standard library and uses no production transition code or earlier reference
transition implementation.

For a production successor at time `t`, define its concretization `gamma` by
replacing each pending interval `[e,l]` with all committed ticks

```text
{ d | max(t+1,e) <= d <= l }
```

A pending event must have at least one such tick. An event already delivered
has no pending commitment. Preserve current restore/validation states and the
complete retained history of those fields. Physical state and available actors
are checked unchanged by the adapter. The backup ID is constant in this
one-backup fragment, so its status plus that fixed ID determines the job.

The compared result is

```text
(observation -> (next tick, remaining actions, set of committed worlds),
 unresolved flag, known-failure flag)
```

Observations retain their timestamp and both configured fields. Equal visible
observations do not imply equal current physical states. Comparison includes
every mapped hidden world, future delivery commitment and history within each
group. It does not equate a production interval object with a single committed
event or equate the number of raw production worlds with committed worlds.

## One-step correspondence argument

Assume finite inclusive integer intervals, the serialized event discipline,
complete declared completion outcomes, fixed execution dependencies and the
same polling/session assumptions on both sides. Assume the input worlds and
histories satisfy the relation above. New actions must be uniformly admissible
and have a remaining response action. This is a mathematical argument for the
defined fragment, not a machine-checked proof of arbitrary Python behavior.

For a newly issued event, the production scheduler enumerates immediate delivery
when the minimum delay is zero and a pending alternative when the maximum is
positive. These alternatives partition all committed times into delivery now
and delivery later. For an existing pending event, the next tick partitions its
committed times into arrival at that tick and retention beyond it. The earliest
bound prevents early delivery and the latest forces delivery. Applying `gamma`
to the retained production event gives exactly the remaining committed times.

A start effect creates a running job and schedules a completion relative to
the start's actual delivery tick. Repeat the same partition for completion,
including zero-delay completion at that tick. This fragment has no unbounded
automatic event chain. Completion and validation enumerate all declared
outcomes. Thus expansion of the production delivery relation and settlement
of committed events produce the same set of current frames and residual
commitments, with the same preserved histories.

If any frame has failed or aborted restoration, or failed validation, both
relations reject the universal transition before observation. Otherwise, an
expired session or an absent common polling permission leaves observation
unresolved under the declared rule. These are distinct outcomes. A passing
physical outcome cannot hide a different failing one, and missing polling
does not imply physical restore failure.

For successful observable transitions, append the current frame, retain the
last `lag+1` frames, and expose each retained timestamped projection. Both
representations generate the same projections and union precisely the worlds
consistent with each one. Because grouping is a set union, concretization of
the interval worlds commutes with grouping. Each ordinary transition advances
one tick. A request spends one action, wait spends none. Therefore the complete
mapped one-step results are equal under the assumptions.

Induction could lift this correspondence along a fixed policy only after
establishing related initial states, uniformly corresponding policy choices,
goal checks and closure of the relation over every reachable state. This finite
matrix alone does not discharge those obligations for the full application.

## Implementation mapping

| Obligation | Implementation point | What is checked |
| --- | --- | --- |
| Authorized new requests | `RecoveryGame.candidates` | Each issued fixture action is a real common candidate before the comparison. |
| Immediate and delayed alternatives | `enqueue`, `deliver` | Committed absolute ticks match the interval scheduler's complete next-step alternatives. |
| Automatic completion and outcomes | `_effect` | Start schedules completion from its actual arrival tick; declared outcomes agree. Fixed runtime dependencies are assumed usable here. |
| Failure and observation eligibility | `_transition`, `poll` | Failure precedence, session expiry and polling absence remain distinct and match the independent rule. |
| Histories and hidden state | `_transition` | Appended/truncated histories, timestamped stale observations and all members of each belief group agree after concretization. |
| Time and action accounting | `_transition` | Each child advances one tick and subtracts exactly one action for a request. |

These functions are in
[`backend/app/engine/common_recovery.py`](../backend/app/engine/common_recovery.py).
The adapter in [the runner](../scripts/validate_delivery_refinement.py) converts
the production output into the committed-world representation. It constructs
its input frames separately from the kernel's initial-state routine.

## Frozen experiment and results

The matrix crosses three delay profiles, six execution stages, observation
lags zero through two, two starting ticks and five outcome/credential variants.
Stages are issuing start, pending start, pending completion, issuing validation,
pending validation and idle wait. Variants are successful outcomes, possible
restore failure, possible validation failure, expired observation credentials
and absent polling permission.

| Result category | Cases |
| --- | ---: |
| Complete mapped correspondence | 540 / 540 |
| Observable successor groups returned | 264 |
| Known failing outcome | 78 |
| Observation unresolved | 198 |

The 264 observable cases produce 684 observation groups and 960 committed-world
memberships across those groups. Of the groups, 132 contain different current
physical restore/validation states behind the same observation. These are
different measures, not additional independent case counts.

The [supported manifest](../artifacts/validation/delivery-refinement-supported-cases-20261107.json)
has case digest `0c233c603f6133accfd664033e376a7a26d7226ca55dc07d7800d52a41e1a49f`.
The [retained result](../artifacts/validation/delivery-refinement-supported-20261107.json)
includes every expected and actual mapped group, inputs hashes, case parameters
and source fingerprints.

An [initial run](../artifacts/validation/delivery-refinement-20261107.json) also
agreed, but review found that some manually constructed pending windows exceeded
their configured delay profile. Its agreement is not counted as supported-input
evidence. The corrected generator explicitly permits a positive maximum delay
for pre-existing pending events and uses the same declared window on both sides.
The initial [kernel](../artifacts/validation/delivery-kernel-pilot-20261107.py),
[runner](../artifacts/validation/delivery-runner-pilot-20261107.py) and
[manifest](../artifacts/validation/delivery-refinement-cases-20261107.json) remain
retained. This is a development refinement experiment, not an untouched
held-out evaluation.

```sh
.venv/bin/python scripts/validate_delivery_refinement.py \
  --manifest artifacts/validation/delivery-refinement-supported-cases-20261107.json \
  --output artifacts/validation/delivery-refinement-new.json
```

The runner rejects changed cases and refuses to overwrite an existing output.

## Tests and claim limits

The [new test file](../backend/tests/test_delivery_refinement.py) contains 547
tests, including the 540-case matrix. Additional checks cover declared pending
windows, stale observations retaining current physical truth, and failure
precedence over expired credentials. Deliberate counterfactual implementations
that discard stale branches, discard a failing outcome, or force an early
arrival are all detected as mismatches. An import check keeps the kernel
independent of application and existing reference code.

All 653 focused tests passed across the new suite, common recovery, composition
contracts, joint recovery edges and the existing external recovery model.
No new full-backend total is inferred. The previous full run remains 4,427
passed with 11 optional PostgreSQL tests skipped.

This result addresses a bounded part of composition obligation R3 and its
time/action correspondence. It covers no active attacker, shared-key repair,
arbitrary policy conditions, multiple pending recovery events, dynamic execution
authority or unmodeled observation routes. It does not independently validate
the entire initial-state constructor, synthesis search or deadline/goal logic.
Those refinements, novelty assessment and provider correspondence remain open.
Historical gate 17 stays open and the workflow remains 12 of 18.
