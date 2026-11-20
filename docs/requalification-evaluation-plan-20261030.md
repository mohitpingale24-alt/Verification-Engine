# Fixed requalification evaluation plan — 30 October 2026

## Scope fixed before measured results

The first implementation is a conservative predicate-cache experiment. It may
reuse previously computed physical-state safety, containment or repair checks
from a freshly verified baseline within the same process. It must reconstruct
the complete updated model and replay every selected policy node and opposing
branch. This is not the full proposed algorithm for reusing entire proof
obligations, and it is not a live evidence freshness or execution authorization
gate.

The case generator is `backend/validation/requalification_cases.py`, version
1.0.0. It imports only existing numeric reference fixture constructors. It never
calls either replay implementation or a synthesis function to choose cases.
`requalification_case_manifest()` exposes deterministic input hashes and the
fixed split. Retain that manifest before running either evaluated method.

## Structural split

| Split | Base | Structure |
| --- | --- | --- |
| Development | single_direct | One backup/key, direct recovery, dangerous initial attacker |
| Development | distinct_alternatives | Two independent backup/key alternatives |
| Development | recovery_helper | Legitimate recovery helper acquisition |
| Held out | shared_held_delayed | Two backups sharing one key, two held attacker roles, delayed validation and stale observations |
| Held out | shared_hidden_acquisition | Shared key, hidden derived-role acquisition during delayed denial, delayed validation and stale observations |

Each base receives the same 12 declared changes: unchanged input, display-label
changes, contract-description changes, removal of restore authority, initial key
state change, an added failing validation outcome, a newly trusted hostile role,
an unsupported policy condition, incomplete principal coverage, a recorded
inventory gap, a changed collection timestamp, and a removed certificate branch.
There are 60 cases: 36 development and 24 held out. Each returned case is a fresh
copy; the runner may not mutate the generator's baseline data.

The combined held-out construction derives from the earlier retained shared-key
and acquired-role experiments. It is held out from this prototype's development
families, not an externally collected or historically unseen dataset. Do not
describe it as an independent external benchmark. Once measured, these cases are
no longer unseen; any subsequent result-driven tuning needs a newly frozen
validation split before a further generalization claim.

## Methods and fair questions

1. **Full selected-policy replay:** retain the old selected actions/branches,
   bind the candidate document to the updated input, and reconstruct every
   branch without reusable predicate caches. Hash replacement is transport
   preparation only; success requires full independent replay.
2. **Conservative predicate reuse:** initialize from a completely verified old
   certificate, validate the updated input and model dependencies, then replay
   the entire graph with eligible internal predicate caches. Imported JSON
   flags, counters or cached results cannot authorize reuse.
3. **Full resynthesis and replay:** search for a policy under the updated input
   and independently replay any captured policy. This asks whether a replacement
   policy exists, which differs from whether the old policy remains valid.
4. **Unsound negative control:** approve reuse when selected resource/action
   identifiers are unchanged without checking global authority or successors.
   Report its false approvals against full replay; never expose this method as
   an application feature.

The clock case is a separate refusal test. A new collection time must not start
a new execution window. If the conservative session explicitly requires
reanalysis for clock changes, report that refusal separately from retrospective
full-model replay; it is not a verdict disagreement between equivalent questions.
If a source timed profile cannot be supported safely, refusal is preferable to
silently treating a changed relative deadline as the original absolute deadline.

The `missing_branch` case tells the runner to remove the first outgoing branch
from the first node with branches. Apply the same corruption to the full-replay
candidate and to the baseline supplied to the reuse session. A corrupted
baseline must not initialize reusable evidence. It is a validity negative
control, not a workload-performance measurement.

## Acceptance and retention

Retain every attempted base and change, including synthesis failures, missing
certificates, unsupported cases, timeouts and refusals. Do not discard a base
because the old producer cannot capture its policy. Categories describe the
input intervention, not oracle verdicts. In particular, a new hostile role may
be supported or refused depending on the structural family.

Require zero false approvals against complete full replay for comparable cases,
and identical replay verdicts where both methods complete under the same input,
policy and limits. An unchanged source must not be modified in place. Semantic
dependency changes must invalidate affected cache reuse; unsupported policy or
coverage facts must remain unsupported/unknown, never verified. Missing branch
corruption must be rejected. Every verified replay must cover all supplied
reachable nodes and independently reconstructed opposing branches.

Report separate counts for development/held-out, verified/invalid/unsupported/
unknown, clock refusals, actual reused predicate lookups, independently recomputed
predicates, replayed nodes/edges and baseline preparation cost. Report unchanged
and descriptive-change results separately from semantic-change fallbacks.

Use identical Python, source versions, resource limits and hardware for paired
runs. Measure baseline session preparation separately from subsequent replay;
also report end-to-end cost including preparation. Alternate full/reuse order
across repeated runs. Keep individual wall-clock measurements and memory/counter
definitions. A single observed timing is diagnostic only. A useful speedup is
not assumed; equal cost, slowdown or excessive fallback are valid results.

The result establishes only behavior on generated finite cases. It does not
prove general dependency completeness, real cloud correspondence, actual
restoration, originality, publication readiness or production capacity.

## Reporting correction after the first retained run

The first run, `artifacts/validation/requalification-20261030.json`, is retained
with its original failed status. All 60 cases completed, with no false approvals
or comparable-verdict disagreements. Its runner incorrectly treated any
unverified resynthesized certificate as an experiment failure: five were
`unsupported`, and none was `invalid`. The production search supports some
policy forms outside the narrower independent reference fragment.

The corrected runner reports replacement certificate verdicts separately.
`invalid` remains an experiment failure; `unsupported` and `unknown` remain
unverified outcomes and never count as independently verified replacement
policies. This correction changes reporting, not cases, inputs, selected-policy
verdicts, reuse eligibility or clocks. The subsequent run is a corrected
replication of already seen cases, not a newly unseen held-out test. The initial
run overlapped regression tests; use its timings only diagnostically. The
corrected measurement is run separately after the test processes finish.
