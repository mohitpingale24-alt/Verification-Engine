# P4 remainder: R2/R3 design — refinement obligations and temporal fragments

**Scope.** This document is the design half of the P4 remainder for
CloudSentinel-X 4.0 (branch `codex/cloudsentinel-v4`, commit `17524095`,
migration head `0023`). It does two things the P4 semantic audit
(`~/workspace/v4-work/p4-semantic-audit.md`, 627 lines) identified as
missing:

- **R2 remainder** (audit §5, risk R2): machine-checkable refinement
  obligations — template-change detection, invalidation of dependent
  results, and mandatory requalification triggers. The refinement
  fingerprint (`backend/validation/refinement_scope.py`) is a *change
  detector*, not a proof; this section says exactly what it detects,
  what it cannot detect, and what must happen when it fires.
- **R3 remainder** (audit §5, risk R3; audit §3, CTL/LTL row): the
  temporal fragments the finite recovery checker
  (`backend/validation/recovery_properties.py`) actually implements —
  supported syntax, semantics, and what is explicitly unsupported.

The companion delivery is the extended reference-model suite in this
directory (`extended_recovery_models.py`, `test_extended_recovery_models.py`,
`validate_extended_recovery_models.py`, `extended-crosscheck.json`):
33 hand-built cases covering boundary conditions, cyclic transitions,
deadlocks, alternative recovery plans, conflicting security/recovery
requirements, incomplete evidence, and timeout/state-limit handling.
33/33 matched; see §4 for the exact verification record.

**Two statements that govern this whole document:**

1. **A fingerprint alone does not discharge a proof obligation.** A
   matching fingerprint says "these declarations did not change". It
   says nothing about whether the declarations are correct, whether
   the obligations built on them (R1–R7, projection closure,
   oracle-to-predicate transfer) hold, or whether anything outside the
   fingerprinted set changed. Every place below where a fingerprint is
   used, the obligation it does *not* discharge is named next to it.
2. **Agreement on 42 cases — or on 42 + 33 cases — is not a general
   correctness proof.** It is finite evidence inside a closed
   fragment. The crosscheck records say which cases, which checker
   file, and which engine fingerprint they were run against; they say
   nothing about any case not in the record.

No file outside `~/workspace/v4-work/p4-extend/` was written by this
work. The Mac tree and `~/workspace/eri_data_collection/dev/` were not
touched.

## A. Machine-checkable refinement obligations (R2 remainder)

### A.0 The fingerprint as it exists today

`refinement_scope.py` (`next-increments/refinement/`) pins five files
by AST-dumping selected declarations (comments and source coordinates
excluded) and SHA-256-hashing the canonical JSON:

| File | Pinned declarations |
|---|---|
| `analysis.py` | `OPERATION_SCOPE`, `State`, `Model.__init__`, `Model.key_states`, `Model.authorize`, `Model.assume`, `Model.attacks` |
| `containment.py` | `recovery_containment_status`, `defender_candidates` |
| `policy.py` | `conditions`, `evaluate_document`, `Authorizer` |
| `timed.py` | `synthesize_timed_containment` |
| `common_recovery.py` | `RecoveryGame` |

Reviewed pin: `a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c`.
`refinement_review_scope` returns `conditional_review` on a match,
`requalification_required` otherwise, and **always** lists the three
open obligations, even on a match:

1. coverage of implementation effects and observations,
2. sound transfer from the repair oracle to the declared predicate,
3. coverage of all handoff callers and provider behaviors.

Verified 2026-12-07 in this VM: the fingerprint computed over
`dev-v4/backend/app/engine` equals the reviewed pin, state
`conditional_review`. The three open obligations are therefore still
open *by the fingerprint's own report* — a match does not close them.

### A.1 Template-change detection: what the fingerprint catches, and what it misses

**What it catches (verified).** The existing test
(`test_refinement_scope.py`) proves a comment-only edit preserves the
pin, renaming the `"NumericEquals"` operator flips the state to
`requalification_required`, and a missing file yields fingerprint
`None` plus `requalification_required`. A further control run in this
work: editing the pinned `OPERATION_SCOPE` entry (`"sts:AssumeRole"`
renamed) flips the fingerprint to non-matching. Detection works where
the pinned set covers.

**What it misses (demonstrated 2026-12-07, all in a disposable copy
of the engine — no source was modified).** Each experiment started
from a baseline whose fingerprint matched the reviewed pin:

| # | Change made | Fingerprint still matches? |
|---|---|---|
| 1 | Semantic edit to an **unpinned** helper inside `analysis.py`: `_plan_backup`'s appended-step allowance `len(steps) + 3 <= self.bounds["recovery_depth"]` changed to `+ 2` (line 592) | **Yes — invisible** |
| 2 | Edit to `recoverability.py` (the entire 2.0 engine file): the `z3.Optimize()` call in `_minimum_cost_killing_set` removed | **Yes — invisible** |
| 3 | Control: edit to pinned `OPERATION_SCOPE` | No — detected |

Experiment 1 matters because `_plan_backup` is where the model
*assumes* restore completion (`WaitForRestoreCompletion` is appended,
not searched) — a semantic change to the exact assumption the R3 risk
is about, and the fingerprint cannot see it. Experiment 2 matters
because the 2.0 layer (`verify_recoverability`, killing sets, witness
composition, the unbounded solver call of audit risk R1) is not in the
`SEMANTICS` table at all. The fingerprint also cannot see changes to
transitive callees of pinned declarations (e.g. a helper called by
`Model.attacks`), to `schemas.py` bounds defaults, to `worker.py`
solver-process handling, or to anything in `backend/validation/`.

**Required extension (machine-checkable).** The `SEMANTICS` table
must be extended to the following declarations, each named by
file and qualified name exactly as `refinement_scope.py` expects:

- `recoverability.py`: `VERSION`, `MAX_KILLING_SETS`,
  `_point_status`, `_key_status`, `trusted_closure`, `plan_status`,
  `recovery_status`, `_explore`, `_replay`, `_minimal_hitting_sets`,
  `_killing_sets`, `_minimum_cost_killing_set`, `_compose_witness`,
  `verify_recoverability`, `harden_recoverability`.
- `hardening.py`: `candidate_controls`, `synthesize_hardening`,
  `apply_controls`.
- `analysis.py` (additions): `structural_gaps`, `freshness`,
  `_restore_checks`, `runtime_restore_checks`, `rto`, `_plan_backup`,
  `plan_recovery`, `analyze_inventory`.
- `policy.py` (additions): `match`, `union`, `Decision`.
- `gaps_recovery.py`: `compute_approval_fingerprint`,
  `check_selection_stale`, `_resolve_binding`, `_evaluate_only`,
  `_pair_ineligibility`.
- `schemas.py`: `Bounds`, `ContainmentTiming`.
- `validation/recovery_properties.py`: `check_recovery_properties`,
  `bounded_failure_check`, `replay_liveness_counterexample`,
  `replay_failure`.
- `validation/external_recovery_model.py`:
  `RecoveryScenario`, `build_transition_system`, `generated_scenarios`.

And the coverage must be **closed under calls**: a test must fail if
any function called by a pinned declaration is itself unpinned and not
on an explicit exclusion list with a recorded reason. The test is
computable with `ast` call analysis over the pinned files (approximate:
dynamic dispatch and higher-order calls are treated as unresolvable
and must be listed explicitly, not silently skipped). Until that test
exists, the fingerprint's claim is "these named declarations did not
change", never "the semantics did not change".

A new pin must be computed and recorded only after the extended table
is in place; the current pin `a8e60c15…` is the pin *of the five-file
table*, and it must not be quoted as evidence about any file outside
that table.

### A.2 Invalidation of dependent results

**Dependency graph (what depends on what).**

| Evidence record | Depends on (file identity by SHA-256) |
|---|---|
| `property-crosscheck.json` (42 cases) | `recovery_properties.py`, `external_recovery_model.py`, `validate_recovery_properties.py` |
| `extended-crosscheck.json` (33 cases, this directory) | `recovery_properties.py`, `extended_recovery_models.py`, `validate_extended_recovery_models.py` |
| `refinement_review_scope` verdict | the engine files in the `SEMANTICS` table (current: five files) |
| Any verdict citing "the checker agrees" | the crosscheck record *and* the fingerprint state at the time it was run |

**The stale rule.** A change to any dependency makes the dependent
record **stale**, not "needing review". A stale record must not be
cited as evidence for anything until it is re-run and re-recorded
against the new dependency hashes. "Requalification required" (the
fingerprint's state) and "stale" (a record's state) are the same
condition seen from two sides: the fingerprint says *something
changed*; the manifest says *which records that change invalidates*.

**Manifest schema (machine-checkable).** Each evidence record is
accompanied by a manifest entry:

```json
{
  "record": "extended-crosscheck.json",
  "engine_commit": "17524095ef3b580ab51f20e5f93dc3dedcdbf242",
  "engine_fingerprint": "a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c",
  "dependencies": {
    "backend/validation/recovery_properties.py": "<sha256>",
    "p4-extend/extended_recovery_models.py": "<sha256>",
    "p4-extend/validate_extended_recovery_models.py": "<sha256>"
  },
  "state": "current | stale"
}
```

A checker recomputes the hashes, compares them with the manifest,
and reports `current` / `stale` / `missing` per record. The
`extended-crosscheck.json` produced by this work already pins its
checker and model files (`checker_sha256`,
`models_sha256` top-level fields); the manifest above is the general
form that also covers the engine commit and fingerprint.

**Observed gap.** `next-increments/SHA256SUMS` pins
`formal/property-crosscheck.json`,
`formal/recovery_properties.py`, `formal/test_recovery_properties.py`
and `formal/validate_recovery_properties.py` — but **not**
`formal/external_recovery_model.py`, the file that generates the 42
cases the record reports on. A change to the case generator would
leave every hash in that manifest matching while the record's meaning
changed. The manifest rule in this section closes that gap by
requiring the generator file to be a listed dependency of its own
record. (The generator file is present in the preserved directory and
its content was verified by the reproduction run in §4; the gap is in
the manifest, not in the file.)

### A.3 Mandatory requalification triggers

Each trigger below fires **requalification_required** for the affected
scope, and a triggered record is stale until the stated re-run
completes. Triggers are checked by the fingerprint test, the manifest
checker (§A.2), and the test suite — not by inspection.

| # | Trigger (any of these) | Scope | Required re-run |
|---|---|---|---|
| T1 | Any pinned `SEMANTICS` declaration changes (AST dump differs) | Fingerprint verdict | Recompute pin; if it differs, record the new pin only after a reviewer confirms the change is intended, then re-run the full crosscheck suite (§4) |
| T2 | Any transitive callee of a pinned declaration changes (once the §A.1 call-closure test exists) | Fingerprint verdict | Same as T1 |
| T3 | Any bounds/default/cap changes: `schemas.py` `Bounds`/`ContainmentTiming`, `MAX_STATES`, `MAX_TRANSITIONS`, `MAX_KILLING_SETS`, hardening candidate/iteration caps, certificate capture caps, export caps | All crosscheck records + audit §2 table | Re-run the full crosscheck suite **and** update the audit's bounds table; a cap change can turn a former `complete` into `unknown` without any semantic change |
| T4 | Z3 version change, solver-timeout change, or a new solver call site | All symbolic (`bounded_smt`) results + audit risk R1 | Re-run the full crosscheck suite; re-check that every symbolic witness still replays (witnesses are not canonical across machines — see §4) |
| T5 | Any change to `backend/validation/` checkers or to the external/ extended model files | The crosscheck record(s) that use them | Re-run the affected validator; the record is stale until its pinned hashes match again |
| T6 | Any change to a case generator (`generated_scenarios`, `extended_recovery_models.py`) | The record that generator feeds | Re-run the affected validator; new cases must carry hand-computed expectations, never expectations copied from a checker run |
| T7 | The engine commit advances past the commit recorded in a manifest | Every record naming that commit | Re-run the full crosscheck suite against the new commit; a record never silently carries forward across a commit |

**What a trigger does not do.** A trigger never *discharges* an
obligation. Re-running the suite after T1 restores the record to
`current`; it does not discharge R2 (oracle-to-predicate transfer),
R3 (handoff callers / provider behavior), or any of R1–R7. Those are
discharged only by the evidence named for each of them in the
composition theorem (§7–§8) — a fingerprint match and a green
crosscheck are necessary preconditions for *re-running* that evidence,
not substitutes for it.

### A.4 What remains open after all of this

Even with the extended fingerprint table, the call-closure test, the
manifest checker, and all seven triggers in place, the following stay
open — they are named here so no future reader mistakes the machinery
above for a proof:

- **R2 (oracle transfer).** The implication from the repair oracle
  (`plan_recovery`) to the declared repair predicate is a premise of
  the composition theorem, not something the fingerprint or any
  crosscheck establishes.
- **R3 (handoff callers / provider behavior).** Coverage of all
  handoff callers and of provider behavior is an evidence obligation
  outside the code; the fingerprint lists it as open on every run,
  including on a match.
- **R1 (solver timeout).** The `_minimum_cost_killing_set` optimizer
  now carries a deadline-derived timeout (R1 fix landed; the call is
  bounded, and the extended fingerprint table pins the fixed code).
  What remains open is the measurement, not the bound: a forced
  timeout has not yet been demonstrated under load, so the timeout's
  firing is asserted by the code, not yet proven by a run.
- **Projection closure.** Lemma 3 is a case analysis over the current
  ten-template attack library. Adding a template, a key state, or a
  key-state-dependent context requires redoing that analysis; the
  fingerprint can detect that the library changed (T1, via
  `OPERATION_SCOPE` / `Model.attacks`) but cannot redo the analysis.
- **General checker correctness.** The 42 + 33 cases are finite
  evidence over closed fragments. They do not prove the checker
  correct on any system not in the records, and the checker shares no
  machinery with a second independent implementation of the same
  properties — the independent leg for the 2.0 layer is still missing
  (audit §3, row 1).

## B. Temporal fragments (R3 remainder)

### B.1 Supported syntax

The checker implements one fragment, over finite explicit transition
systems whose states carry two labels (`goal`, `failure`). Atomic
propositions are exactly those labels, plus `deadlock`, which is
derived (a reachable non-goal state with no successors), not labelled.
The grammar:

```
φ ::= goal | failure | ¬failure | deadlock
ψ ::= EF φ | AF φ | AG φ
β ::= EF≤k failure            (symbolic only, k in 0..32)
```

where `φ` is a state label (or its negation, for `failure` only).
`EF` = "there exists a path on which φ eventually holds";
`AF` = "on every path, φ eventually holds";
`AG` = "on every path, φ holds at every reachable state".
`EF≤k failure` = "a failure state is reachable within at most k
transitions". No other formula is supported.

What the checker actually returns, per formula:

| Formula | Checker output field |
|---|---|
| `EF goal` | `possible_recovery.holds` (+ `witness`, a shortest path) |
| `AF goal` | `inevitable_recovery.holds` (+ `counterexample`, a lasso) |
| `AG ¬failure` | `avoids_failure.holds` (+ `counterexample`, a shortest path) |
| `deadlock` (derived) | `non_goal_deadlocks` (sorted list of reachable non-goal deadlocks) |
| `EF≤k failure` | `bounded_failure_check` status: `counterexample` (with a replayed path) or `holds_within_bound` |

### B.2 Semantics

**Systems.** A finite explicit transition system: a tuple of
successor tuples indexed by state id, an initial state, and the two
label sets. All states are numbered `0..n-1`; transitions are
unlabelled (the checker reasons about *which* states are reachable,
not *how* they are reached). Limits: at most 4,096 states, at most
32,768 transitions; beyond either, the verdict is `unknown` with the
reason `state limit` / `transition limit`, never a weaker claim.

**Terminals stutter.** A state with no successors is treated as
self-looping for temporal purposes. This is the checker's only
treatment of "the system stops here": a non-goal deadlock is a lasso
of length one (case B3: `{states: [0], cycle_start: 0}`), and a goal
state with no successors is a validated terminal, not a deadlock.

**`EF goal` (possible recovery).** Breadth-first reachability of a
goal state. The witness is a shortest path from the initial state.
`EF` is existential over paths and says nothing about any other path.

**`AF goal` (inevitable recovery).** Least-fixed-point computation
(`recovery_properties.py`, the `winning` set): goal states are winning;
a non-goal state is winning only when *every* successor is already
winning. The initial state is winning exactly when every path from it
reaches a goal state — with the stuttering convention, a path that
deadlocks at a non-goal state or cycles forever without a goal is a
path that never reaches the goal, so it refutes `AF`. The
counterexample is a lasso: a finite prefix plus a cycle, where the
cycle is either a genuine cycle or a stutter at a deadlock. The lasso
is verified independently by `replay_liveness_counterexample`, which
checks the path starts at the initial state, contains no goal state,
follows real transitions, and closes (the cycle's entry state is a
successor of the last state, or the last state is a terminal stutter).

**`AG ¬failure` (avoids failure).** Reachability of a failure state.
A failure state is a label, not a terminal: a failure state may have
successors (case C4), and reaching it still refutes `AG ¬failure`
even if a goal is reachable afterwards (case X2). The
counterexample is a shortest path to the first failure state
encountered in BFS order.

**Goal is absorbing for `AF` but not for `AG`.** This asymmetry is
deliberate and pinned by cases C5 and X2. Once a path reaches a goal
state, the `AF` computation stops considering that path's
continuation — a goal state's outgoing transitions are irrelevant to
inevitability. But `AG ¬failure` is pure reachability: a failure state
reachable *through* a goal state still refutes it (C5:
`inevitable_recovery.holds` is true **and** `avoids_failure.holds` is
false). The two verdicts must always be read together; `AF goal`
alone is not a safety claim.

**Deadlock.** A reachable state with no successors that is not a goal
state. Goal states are never reported as deadlocks, even when they
have no successors (case D3). A failure state with no successors *is*
reported as a deadlock (case B2) — it is both a failure and a
deadlock, and both fields report it.

**Truth values.** The checker is **two-valued over the graph**:
every formula is true or false for the system as given. `unknown` is
a *resource* verdict, not a third truth value: it means a limit was
hit (state, transition, symbolic-transition, or deadline) before the
computation finished. `unknown` never appears inside a formula, and
no formula can evaluate to `unknown` for semantic reasons. In
particular there is no `unknown` *state*: incomplete evidence must be
modelled as a non-goal deadlock (case I5) or as an explicit failure
label — never silently dropped. A transition or label outside the
state space raises `ValueError`; an empty system returns `unknown`
(`state limit`).

**No fairness.** The `AF` computation assumes the adversary *can*
stall forever: a non-progress cycle refutes eventual validation even
when another path validates (docstring: "A finite refusal or infinite
non-progress cycle can refute eventual validation, even when another
path can validate"). There is no fairness, justice, or compassion
assumption anywhere in the fragment. A `winning` result therefore
means "every schedule reaches the goal", not "every *fair* schedule
reaches the goal" — the stronger, more conservative claim.

**Deadlines are not real time.** The checker's `deadline` parameter
is a wall-clock budget for the computation, not a property of the
system: a past deadline yields `unknown` (`deadline`), it never
changes a verdict. The symbolic bound `k` is a step count, not a time.
Neither is the contract RTO or a tick deadline from the timed game;
those live in other layers and are not part of this fragment.

### B.3 What is explicitly unsupported

| Unsupported | Why it matters / what would mistake it |
|---|---|
| Nested temporal operators (`AF AG p`, `EF AF p`, `AG EF p`, …) | The checker computes three fixed points, not a general CTL model checker. A nested formula has no meaning in this fragment; do not encode one by chaining checker calls. |
| Until / release (`EU`, `AU`, `E[φ U ψ]`, `A[φ U ψ]`, `R`) | Not implemented. `AF goal` is not `A[true U goal]` in a fragment with stuttering terminals unless the until is defined over the same stuttering semantics — that definition does not exist here. |
| Past operators (`Y`, `S`, `P`, …) | The checker is forward-only (BFS + forward fixed point). No history except the lasso prefix, which is a counterexample artifact, not a formula. |
| Fairness / justice / compassion | Deliberately absent (§B.2). Any liveness claim that needs "the adversary cannot stall forever" is outside this fragment. |
| Real-time bounds (`AF≤t` with t in seconds/ticks) | The symbolic bound is a step count; the checker deadline is a compute budget. A timed-game deadline (`deadline_ticks`) is a different object in a different layer. |
| Probabilistic / quantitative operators (`P≥p`, expected cost, …) | No probabilities anywhere. The Z3 use is satisfiability of a bounded path, not a probabilistic check. |
| First-order state predicates | Labels are sets of state ids. There is no predicate language over state *content* (key states, roles, budgets); a model that needs one must encode it into the labels before handing the system to the checker. |
| Infinite-state systems | The fragment is finite by construction (4,096 states / 32,768 transitions). An unbounded system must be abstracted to a finite one first, and that abstraction is itself an obligation, not something the checker validates. |
| `unknown` as a truth value | `unknown` is a resource verdict (§B.2). A three-valued temporal logic (Kleene-style, with `unknown` propagating through formulas) does not exist here; do not read the checker's `unknown` as a semantic third value. |
| Disjointness of `goal` and `failure` | The checker does **not** enforce `goal ∩ failure = ∅`. Case X1 pins the current behaviour: a state labelled both is winning for `AF` and refuting for `AG`. Model discipline must keep the labels disjoint; a future checker change should reject overlapping labels instead of resolving them silently. |
| Canonical witnesses | The explicit checker's witnesses are canonical (BFS shortest path; greedy lasso). The symbolic checker's counterexample paths are deterministic run-to-run on one machine but **not** canonical across machines — the Z3 solver may return a different satisfying model on another machine — and even on one machine the symbolic path need not equal the BFS shortest path (13 of 24 cases in the Mac records, 10 in this VM's rerun). Only the status and the replay-validity of the path are meaningful (see §4). |

### B.4 Extension path

Adding any row of §B.3 requires, in this order: (1) a written
semantics for the new operator over the same stuttering-terminal
convention (or an explicit change to that convention); (2) an
implementation in `recovery_properties.py` or a new module, with its
own resource limits and its own `unknown` conditions; (3) an
independent re-implementation or a second checker for the new
operator — the current fragment's independence comes from the
explicit-vs-symbolic cross-check, and a new operator needs the same
two-legged evidence; (4) new reference models in the extended suite
that separate the new operator from the old ones (the way case C5
separates `AF` from `AG`, and case X1 pins label overlap). The 33
cases in this directory plus the 42 generated cases are the regression
set that must keep passing unchanged through any such extension.

## C. Deliverables in this directory

| File | Contents |
|---|---|
| `extended_recovery_models.py` | 33 hand-built reference models with hand-computed expected verdicts (boundary 8, cyclic 5, deadlock 3, alternative-plans 3, conflicting-requirements 3, incomplete-evidence 6, limits 5) |
| `test_extended_recovery_models.py` | 102 pytest tests: exact explicit-verdict equality, counterexample replay, symbolic status + replay, bound validation, determinism, category coverage |
| `validate_extended_recovery_models.py` | Crosscheck runner (mirrors `validate_recovery_properties.py`); prints the JSON record, exit 0 iff every case matched |
| `extended-crosscheck.json` | The run record: 33/33 matched, 38/38 symbolic checks matched, 0.23 s, with `checker_sha256` / `models_sha256` pins |
| `p4-r2-r3-design.md` | This document |

Run the suite from this directory with the formal base files on the
path (the test and validator add them automatically):

```sh
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 -m pytest test_extended_recovery_models.py -q
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 validate_extended_recovery_models.py --timeout 60 > extended-crosscheck.json
```

## D. Verification record (what was actually run, 2026-12-07)

1. **Fingerprint pin.** Computed over `dev-v4/backend/app/engine`:
   `a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c`,
   equal to the reviewed pin; state `conditional_review`; the three
   open obligations still listed.
2. **Fingerprint coverage experiments** (disposable engine copy; no
   source modified): unpinned `_plan_backup` semantic edit (appended
   steps 3 → 2) — fingerprint still matches; `recoverability.py`
   `z3.Optimize()` removal — fingerprint still matches; pinned
   `OPERATION_SCOPE` edit — fingerprint flips to non-matching.
   Conclusion: detection works exactly where the pinned set covers,
   and nowhere else.
3. **42-case baseline reproduced.** `validate_recovery_properties.py`
   re-run in this VM: 42/42 matched, exit 0, 5.22 s (preserved record:
   3.03 s). Explicit verdicts byte-identical to the preserved record.
   All 24 returned counterexample paths replay cleanly through
   `replay_failure`.
   Two different "13"s, kept distinct (2026-12-07, GPT 2 Addenda
   320/320a, verified by direct computation on all three records):
   (a) **Within one record**, the symbolic path differs from the
   explicit BFS path in 13 of the 24 counterexample cases on the Mac
   records (10 on this VM's rerun) — e.g. `narrow_restore_abort`:
   symbolic `[0, 1, 4, 6]` vs explicit `[0, 1, 2]`. Both paths are
   valid and both replay; BFS returns the shortest path, Z3 returns
   any satisfying model. (b) **Across machines**, this VM's reruns
   differ from both Mac records in 13 `bounded_smt` entries (same
   status, same `max_steps`; 11 scenarios overlap with (a)). The Mac
   rerun (`property-crosscheck-rerun.json`, 1.67 s) matches the
   preserved record exactly (0 differing entries), and two VM reruns
   agree with each other on all 42 cases, so the symbolic witness is
   deterministic run-to-run on one machine and not canonical across
   machines. Only its status and its replay-validity are evidence.
4. **Extended suite.** `test_extended_recovery_models.py`: **102
   passed** (99 parametrized + 3 standalone). One hand-computation
   error was caught by the tests during development (case B4: the
   failure state is one step from the initial state, not two) and
   fixed in the *model*, not the checker — the suite did its job.
   `validate_extended_recovery_models.py`: **33/33 matched**,
   **38/38 symbolic checks matched**, exit 0, 0.23 s. The validator
   ran against the preserved checker file (SHA-256
   `c11579234163f1ef698ae6f09cadbb5c3f08361b410d3f0440462e7fdadd9fad`,
   identical to `next-increments/SHA256SUMS`).
5. **Existing tests.** `test_recovery_properties.py`: 3 passed.

**What this record does not claim.** The 42 + 33 agreements are finite
evidence over closed fragments. They do not establish general
correctness of the checker, of the 2.0 engine, of any refinement
obligation, or of any correspondence with AWS. Gate 17 remains open.
