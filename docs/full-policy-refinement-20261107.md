# Complete-policy refinement experiment for active containment

Follow-up: [source validation and selected-state correspondence](policy-state-correspondence-20261107.md)
now independently decodes the closed input family and compares all 338 selected
hidden beliefs. The original experiment and its limitations below are retained
as the record of what was measured at that stage.

7 November 2026. Eight complete production policies agree with a new independent
interpreter and the existing numeric replay checker. The new interpreter visits
338 policy nodes, checks all 538 observation branches and accepts 78 observed
validated terminal nodes across those policies. These are eight cases, not 538
independent experiments. All 1,386 focused tests pass, including 57 new tests.

This extends the [one-step delivery argument](delivery-observation-refinement-20261107.md)
to selected finite policies with active containment, shared physical dependencies
and retained attacker authority. It is scoped experimental refinement evidence
and a conditional policy-lifting argument. It does not establish arbitrary-input
implementation refinement, research novelty or AWS correspondence. Gate 17
remains open and the historical workflow remains **12/18**.

## Defined fragment and trusted input mapping

The [independent kernel](../backend/validation/policy_kernel.py) imports only
`dataclasses`, `collections` and `json`. It imports neither production transitions
nor earlier reference transitions. The [runner](../scripts/validate_policy_refinement.py)
uses the existing fixture builder to construct source inputs, production to
synthesize a certificate, and the existing checker for a third verdict. These
orchestration dependencies are not dependencies of the new semantic kernel.

The closed input family has one workload, two alternative backups, one shared
physical key or two distinct keys, an attacker parent role and a child role,
and fixed trusted responder/service roles. Initially keys are enabled. The
parent is held; the child is either already held or can be acquired by the
parent through an explicit unconditional trust and permission pair. Each
undenied held attacker role can disable enabled keys. Only the parent can
acquire the child. No other attacker operation is authorized.

The responder can deny the two attacker roles and enable keys. It has fixed
restore, pass-role and polling permissions. Restore execution dependencies
are fixed and covered; trusted roles cannot be acquired or modified by the
attacker. The finite controller can deny, enable, wait, enter recovery, start
one selected restore, validate and terminate. The two backups are alternatives
for a single restore, not a multi-workload restoration sequence.

Positive cases cross shared/distinct keys, child initially absent/held, and
immediate/fresh versus delay `[0,1]` with observation lag one. Attack budget is
one, shared response budget eight, containment horizon four, absolute recovery
deadline twelve, and credentials valid through tick thirty-two. Positive cases
declare only successful completion and validation; an omission control adds a
possible restore failure. No expiry or unresolved authorization is hidden by
this abstraction: those conditions are outside this closed family.

`inputs` constructs both the source and `Spec` from these parameters. It is a
trusted fixture compiler, **not a general IAM-to-Spec validator**. Source hashes
bind the policy to the supplied inputs; a hash alone cannot prove that an
arbitrary `Spec` faithfully describes them. The frozen manifest contains source
digests, Specs and omission-control certificate digests, and the runner refuses
changed cases. The experiment's trust boundary includes this compiler and its
static authorization/dependency mapping. An independently checked general
source abstraction remains an implementation-refinement obligation.

## State relation and invariants

A concrete kernel world is `(frame, remaining attacks, committed events,
history)`. Its frame records physical key booleans, held and denied role masks,
selected backup, restore status and validation status. An information state is

```text
(absolute tick, remaining response actions, phase, set of worlds, last observation)
```

Map production physical key IDs to the same ordered key slots. Map the two
attacker roles to held/denied bits, without clearing a held bit when the parent
is denied. Fixed protected identities, immutable backup facts and fixed
authorization context are parameters, not omitted mutable fields. Each backup
indexes its actual physical encryption-key slot: shared backups use `(0,0)`.
Map job/validation fields, remaining actions, actual tick, retained history and
last timestamped observation without resetting or replacing them.

For a production event still pending after tick `t`, replace its interval
`[earliest, latest]` with every hidden committed tick `d` satisfying
`max(t+1, earliest) <= d <= latest`. Take all combinations for pending events.
The relation is equality of these sets after concretization, not equality of
raw world counts. The observer never sees the committed choice. The prior
one-step experiment directly compared such successor sets; this experiment
compares complete policy acceptance and branch coverage, **not every production
intermediate belief against its concretization**.

The invariants are:

1. Physical key identity and all current hidden worlds are retained behind
   each observation. Stale observations do not overwrite current state.
2. Held roles persist. A denial removes effective authority, not session
   possession. The parent cannot retroactively revoke its child's session.
3. Every recovery world has no enabled modeled attacker action (`Q`), checked
   independently of the spent attack budget and before/after every effect.
4. Handoff drains pending containment effects and preserves time, action budget,
   history and the last actual observation. It supplies no new information.
5. Success requires completed restore and passed validation in every world,
   no pending effects, a matching successful observation, and the original
   deadline. All opposing observations must have continuations.

The pointwise containment recoverability guard `G` is invariant in this family:
backups and trusted execution authority are immutable; the only damage is
disabling a repairable key; the responder retains permission to re-enable it.
One enabled/repaired alternative is sufficient. Denying an attacker role does
not deny a protected actor. This is a static argument for the generated family,
not a replacement for production `plan_recovery` on arbitrary inventories.
Timed feasibility and the shared response budget are checked by the selected
policy, separately from this capability guard.

## Transition correspondence and conditional policy lifting

Assume the input mapping above is faithful, the declared operation/outcome
library is complete for the claim, integer event intervals are exhaustive, and
the compared implementations terminate without resource cutoffs.

For containment, both semantics first issue a common authorized request and
consider immediate delivery. They then permit attacker wait or one enabled
attack while budget remains, deliver due effects at the next tick, append
history, and group every allowed timestamped observation. `attacks` explicitly
enumerates disable and parent-to-child acquisition. Deny and enable effects
act on physical slots. Pending same-target requests are excluded. Distinct
pending deny/enable effects commute in this family, and `G` holds throughout;
therefore the kernel's deterministic order for simultaneously due effects
does not omit a distinct resulting frame or unsafe intermediate prefix.
This reasoning does not cover noncommuting IAM/trust edits.

For recovery, at most one request is pending. Restore start schedules completion
relative to its actual delivery time; zero-delay completion is processed at
that same tick. Every declared outcome is included. Any restore/validation
failure defeats the universal action. `Q` is checked at every intermediate
effect, so an enable that reopens a retained child's authority is rejected,
even with no remaining attacker budget. Recovery has no attacker turns; this
is justified only by `Q` and its preservation, as in the composition theorem.
It is not concurrent active attack/recovery after an unsafe handoff.

Partitioning committed choices into immediate, next-tick and later arrivals
gives the same interval-event alternatives under the stated relation. Taking
observation projections and unions then groups precisely the worlds consistent
with each observation. Requests consume one action, waits consume none, and
ordinary edges advance exactly one tick. Handoff changes phase only and retains
all information. The terminal test is the same observed universal goal.

**Conditional lifting statement.** Suppose the initial beliefs are related;
for each selected action their complete observation-indexed successors are
related and their guards agree; and handoff/terminal tests agree. Then a finite
selected policy accepted by the kernel establishes the same security and
observed recovery guarantee in the related production model, within this
fragment and the original bounds.

**Argument.** Associate the root with its reconstructed initial belief.
Induct along reachable policy edges. Exact matching of observation branch sets
prevents an opposing successor from being omitted, invented or replaced with
a more informed per-world choice. The same observation history selects one
action for the entire belief. The transition premise relates every successor;
handoff preserves the relation and introduces no information or budget.
For termination use rank `2*(deadline-tick)+(1-phase)`, where containment is
phase zero and recovery phase one. Each ordinary edge decreases rank by two;
handoff decreases it by one. Phase never reverses. Nonterminal cycles therefore
cannot satisfy the checked metadata, and all leaves must pass the observed
goal within the deadline. Guard preservation supplies `G` throughout containment
and `Q` at all recovery prefixes. Induction yields the stated guarantee.

This is a mathematical argument conditional on correspondence, not a
machine-checked proof of the Python implementation. Eight policy verdicts
support those premises within the tested family; they do not discharge them
for every reachable state of a wider model. The checker requires identical
incoming reconstructed tokens at a merged node, so it may reject a graph that
merges different but behaviorally equivalent beliefs. No claim of completeness
for all valid graph representations or equivalence of synthesis searches is made.

## Implementation map

| Obligation | New kernel | Production implementation |
| --- | --- | --- |
| Initial state and dependency identities | `Spec`, `root`; runner `inputs` | `analysis.Model`, inventory construction, `synthesize_timed_containment` initialization |
| Attacker moves and retained role authority | `attacks`, `_safe` | `Model.attacks`, `recovery_containment_status` |
| Common containment requests and effects | `advance`, `_action`, `_settle` | `timed.py` nested `candidates`, `issue`, `effect`, `deliver`, `transition` |
| Safe, drained handoff | `advance` enter-recovery branch | `timed.py` nested `solve`, `RecoveryGame.enter` |
| Delayed restore/validation and prefix safety | `_settle`, `advance` | `RecoveryGame.enqueue`, `effect`, `_effect`, `deliver`, `_transition`, `containment` |
| Timestamped observation grouping | `observation`, `advance` | `timed.py` nested `transition`, `RecoveryGame._transition` |
| Observed goal, time and budget | `advance`, `check` | `RecoveryGame.solve`, selected certificate capture |
| Whole-policy traversal and opposing branches | `check` | Existing `verify_strategy_certificate` supplies an additional independent replay comparison |

The production files are [timed.py](../backend/app/engine/timed.py),
[common_recovery.py](../backend/app/engine/common_recovery.py),
[containment.py](../backend/app/engine/containment.py) and
[analysis.py](../backend/app/engine/analysis.py). No production code changed.

## Frozen evidence and counterexamples

| Evidence | Result |
| --- | ---: |
| Production winning policy / new interpreter / existing replay | 8/8 agree |
| Reconstructed policy nodes / observation edges / terminal nodes | 338 / 538 / 78 |
| Missing branch, wrong action, wrong budget, invented terminal | 32/32 rejected by both checkers |
| Whole policies accepted under deliberately weakened semantics | 5/5 |
| Same five policies checked with the declared complete semantics | 5/5 rejected by the new interpreter |
| Existing replay on those omission controls | 4 invalid, 1 unsupported |
| New tests / complete focused regression selection | 57 / 1,386 passed |

The five omission controls remove a retained child session, split a shared
encryption dependency, force immediate effects, discard stale observations,
or discard a possible restore failure. Their policies are generated by a fixed
small controller under the weakened model and are bound to the actual declared
source inputs. Each really verifies under the weakened semantics before being
rejected under the correct semantics; these are semantic false-approval controls,
separate from damaged certificate records.

The shared-key control retains a second unused physical key while both backups
depend on the first. The weakened model incorrectly assigns the second backup
to the unused key. It selects that backup when the actual shared key is disabled.
The new checker rejects the unusable backup. The existing checker excludes
unused resources and returns `unsupported`, with reason
`Every original resource/relationship must belong to the validated slices`.
That outcome is explicitly **not counted as verdict agreement or detection**.
The eight positive cases remain within both checkers' supported scope.

The [final manifest](../artifacts/validation/policy-refinement-final-cases-20261107.json)
has case digest `b316e02054a25ee0db099463e69fd0f7720de1a300738ff0ade08455928d3b02`.
The [final report](../artifacts/validation/policy-refinement-final-20261107/report.json)
records all statuses, reasons, counters and source fingerprints. Its directory
also retains the eight complete certificates and inputs and all five omission
certificates with actual/weakened Specs.

The [initial pilot](../artifacts/validation/policy-refinement-20261107/report.json)
used wildcard responder denial permissions, outside the existing replay's
supported fragment. All eight were unsupported there, despite production/new
kernel agreement; they are excluded from supported agreement counts. Its
[runner](../artifacts/validation/policy-refinement-20261107/pilot-runner.py) and
[manifest](../artifacts/validation/policy-refinement-cases-20261107.json) are retained.
The corrected [intermediate report](../artifacts/validation/policy-refinement-supported-20261107/report.json)
verified the eight cases before the five omission controls were added. The
final report supersedes it. These are development cases, not held-out evaluation.

Reproduce into a new directory:

```sh
.venv/bin/python scripts/validate_policy_refinement.py \
  --manifest artifacts/validation/policy-refinement-final-cases-20261107.json \
  --output-dir artifacts/validation/policy-refinement-new

.venv/bin/python -m pytest -q \
  backend/tests/test_policy_refinement.py \
  backend/tests/test_delivery_refinement.py \
  backend/tests/test_common_recovery.py \
  backend/tests/test_composition_contract.py \
  backend/tests/test_joint_recovery_edges.py \
  backend/tests/test_external_recovery_model.py \
  backend/tests/test_certificate_authority.py \
  backend/tests/test_certificate_shared_keys.py \
  backend/tests/test_certificate_delayed_validation.py
```

The last full backend result remains 4,427 passed and 11 optional PostgreSQL
checks skipped; this turn establishes only the focused total above. General
authorization/initial-state correspondence, noncommuting authority changes,
broader operation and failure coverage, provider observations, novelty and
capacity qualification remain open. The prior conservative-projection closure
result keeps its own fixed-context premises; this strategy-specific experiment
does not silently expand that theorem.
