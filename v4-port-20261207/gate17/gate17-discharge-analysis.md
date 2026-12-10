# Gate 17 discharge analysis — what would actually close it

> **Update 2026-12-07 (discharge work, Butter, VM only).** The
> bounded-work items in §6/§8 are done — see
> `gate17-discharge-work/gate17-discharge-work-note.md`. What
> changed since this analysis was written:
> - **O1:** per-exclusion argument written; the four entry-point
>   request models pinned (extended table 120 → 124 decls,
>   extended pin `a951bc8f…` → `14004fbc…`; engine and app pins
>   unchanged). **Correction:** the bound defaults live in the
>   already-pinned `Bounds` class, not in `Analyze` — pinning
>   `Analyze` alone would have been theater; the real hole was
>   `RecoverabilityJob.harden`, `LocalLabJob.harden`, and
>   `Harden.controls`/`weights`, which the worker reads.
> - **O1-P2:** closure extended cross-file; it surfaces exactly
>   the 3 known gaps (`synthesize_containment`,
>   `state_evidence` ×2), 0 unresolvable. O1-P2 now passes only
>   when the violation set is exactly that known set.
> - **O2-P3:** **discharged** (conditional on MacBook verifying
>   the one-line SHA256SUMS addition against the live Mac file —
>   the Mac went offline during the work, so the live file was not
>   re-read). Both manifests re-based to the new pin; records
>   re-run 42/42 + 33/33.
> - **O3:** handoff table written (16 callers, 4 findings, none a
>   wrong-verdict path); z3-encoding test written, 6 passed
>   (solver optimum == brute-force optimum on all families).
> - **Still open:** O2 core (oracle⇒predicate), R3 restatement.
>   **O3 is CLOSED 2026-12-07** (o3-findings-close-note.md):
>   finding 3 closed by the T2 pin; findings 1, 2, and 4 closed by
>   loud-failure tests (7 new tests, `test_o3_findings.py`) plus
>   recorded decisions that each is not a wrong-verdict path.
>   **O2-P2 is MEASURED 2026-12-07**
>   (o2p2-timeout-measurement.md), with a qualification: the guard
>   trips (20/20 forced runs returned the fallback, never a hang,
>   never a wrong answer) and the verdict is honest (identical
>   under forced timeout and control; `unknown` when the
>   exploration is truncated) — but z3's Optimize timeout is a
>   soft hint, not a hard bound: trip times were usually ~52 ms
>   and sometimes 9-15 s (once 300 s in the probe) against a
>   50 ms deadline. Whether that is sufficient for O2-P2 is a
>   decision for Mohit/MacBook; a hard bound would need an
>   external mechanism. **Docstring correction patch ready
>   2026-12-07** (obligations-docstring-correction-note.md):
>   the exact old→new text for the T2 description and the Lemma 3
>   counting, verified to apply cleanly to a copy
>   (`git apply --check` clean); NOT applied to the module —
>   MacBook clears it first. **R3 conditional restatement
>   proposed 2026-12-07**
>   (r3-conditional-restatement-proposal.md): the exact restated
>   wording ("wins over the declared outcome set within the
>   declared bounds" — lab, not cloud), why "guaranteed eventual
>   recovery" fails as liveness, the P9 lab + D8 evidence that
>   would support it, and what would falsify it. Proposal only —
>   Mohit/MacBook rule on it; the lab runs and D8 are still open.
>   **O2 evidence standard proposed 2026-12-07**
>   (o2-evidence-standard-proposal.md): the exact O2 claim
>   (oracle output ⇒ declared predicate), why no check in the
>   fragment can establish it, and three candidate standards —
>   A (independent 2.0 reference checker, the closest evidence,
>   finite agreement not proof), B (finite agreement without it,
>   42 + 33 + 6 + 7 cases, no independence), C (accept neither;
>   keep O2 open) — with what each requires to be accepted and
>   what it would no longer claim. Proposal only — Mohit/MacBook
>   rule on it. **Hard-bound design drafted 2026-12-07**
>   (hard-bound-mechanism-design.md): six candidates for the
>   soft-timeout ruling's alternative; two rejected (watchdog
>   thread, SIGALRM), recommended Mechanisms 5 + 6 (skip the
>   solver when a hard bound is required + extend the job-level
>   bound to the uncovered paths). Design only; MacBook verifies
>   before any implementation. Gate 17 stays open. MacBook
>   verifies before anything lands.

**Work dir:** `~/workspace/v4-work/p4-extend/` (this file:
`gate17-discharge-analysis.md`).
**2026-12-07. VM only, read-only on the Mac, no pin changes, no Mac
touch. MacBook verifies before anything lands.**

## 0. What this analysis is

Gate 17 — implementation refinement / provider correspondence — is
the open gate across all seven theory docs (audit §7). The R2
obligations checker (`p4-extend/r2-obligations-mac/`) makes the three
refinement obligations machine-checkable: 8 premises, status
`open` / `stale` only, no "discharged" anywhere. This analysis asks,
for each premise and each of the three P4 audit risks, what a
discharge would actually require — a proof, a measurement, a code
change, or a design decision — what evidence already exists, what is
missing, and whether discharge is achievable inside the current P4
fragment or needs a scope change.

**The short answer.** The checker proves its premises hold. It
discharges no obligation. Of the three obligations, none is
dischargeable by a check alone; O1 and O3 are dischargeable by
defined, bounded work (per-item arguments + one code change + one
measurement); O2's core — the implication from the repair oracle to
the declared predicate — is a proof premise that no check in the
current fragment establishes, and the liveness claim in R3 is not
dischargeable as stated at all. Gate 17 therefore cannot close on
the checker's green report. It closes when the discharge standard
in §6 is met, or when Mohit / MacBook record a decision to accept a
stated evidence standard in place of a proof. Either way it closes
by a recorded decision with named evidence — never by declaration,
and never by a green suite.

**Pins as of this writing:** engine `a8e60c15...` REVIEWED,
extended `a951bc8f...` REVIEWED, app `c7c727d1...` REVIEWED in value
(re-pinned from `657eec52...` after the `validate_graph` docstring
fix; the re-pin awaits MacBook verification). Template library
fingerprint `17582ed0...` (10 attack templates + 4 repair operations
= 14 scope entries; Lemma 3 re-analysis, counting resolved).

## 1. Three vocabularies that must not be confused

The same letters mean different things in different documents. This
analysis uses them exactly as follows:

| Name | Where it lives | What it is |
|---|---|---|
| O1 / O2 / O3 | The obligations checker (`refinement_obligations.py`) | The three machine-checkable refinement obligations: O1 coverage of implementation effects and observations; O2 sound transfer from the repair oracle to the declared predicate; O3 coverage of all handoff callers and provider behaviors. Each has 2–3 premises (8 total). |
| R1 / R2 / R3 (audit) | The P4 semantic audit (§5) | The three most consequential semantic risks: R1 the killing-set solver call has no timeout; R2 the refinement obligations are undischarged premises; R3 "guaranteed eventual recovery" is not a liveness guarantee. Audit R2 is the umbrella over O1–O3. |
| R1–R7 (theorem) | The composition theorem (§7, Theorem 3) | The seven obligations whose discharge would transfer a winning policy to implementation executions: R1 initial state; R2 actions and information; R3 opposing transitions and prefixes; R4 handoff; R5 goals and guards; R6 progress; R7 selected-policy evidence. |
| T1–T7 | The R2/R3 design (§A.3) | Mandatory requalification triggers. T2 (any transitive callee of a pinned declaration changes) is also the label the obligations note uses for the `synthesize_containment` pin gap — two different T2s; this analysis calls the pin gap "the T2 gap" and the trigger "design T2". |

The mapping between them: checker O1 covers the enumeration half of
theorem R3 (and the coverage half of audit R2); checker O2 covers
theorem R2 (the oracle implication) plus the solver-timeout half of
audit R1; checker O3 covers theorem R4 plus the provider half of
theorem R2/R3. Audit R3 (liveness) is covered by no checker premise
at all — it is a claim about what the temporal fragment means, and
the checker has no premise for it.

## 2. Per-premise verdicts

Verdict scale: **dischargeable** (a defined piece of work inside the
fragment closes it); **needs work** (a concrete path exists, the work
is not done); **not dischargeable in the current fragment** (closing
it needs a scope change — new semantics, a new evidence obligation,
or a decision to narrow the claim).

### O1 — coverage of implementation effects and observations

**O1-P1 — every public name in the pinned files is pinned or
listed.** Premise passes: 12 pinned files (extended 11 + app 2,
overlapping on `recovery_properties.py`), 85 exclusions with
recorded reasons. What discharge requires is not the enumeration —
it is that the pinned fragment plus the exclusions actually cover
every implementation effect and observation. The enumeration is
complete; the coverage claim is not established by it. The 85
exclusions are the crux, and they fall into four groups:

- 53 pydantic schema models (`schemas.py`): data shapes, not
  refinement declarations. Dischargeable by the recorded reason —
  with one precise exception, found by checking the pin table
  rather than assuming it. `Bounds` and `ContainmentTiming`
  themselves **are** pinned (extended table,
  `app/schemas.py -> ('Bounds', 'ContainmentTiming')`), as are
  `MAX_STATES` / `MAX_TRANSITIONS` (`recovery_properties.py`),
  `MAX_KILLING_SETS` (`recoverability.py`), and the engine-side
  bound defaults (`Model.__init__`, which sets the bounds dict).
  What is **not** pinned is the API side: the field defaults in
  the excluded `Analyze` model (`schemas.py:334-337` —
  `attack_depth` 3, `recovery_depth` 8, `max_states` 20000,
  `timeout_seconds` 60). A change to an API default moves no pin
  and trips no premise, although it changes the effective bound
  for every default request. The same applies to caps in unpinned
  functions and files: the containment export caps (500 nodes /
  5000 edges, in the unpinned export loop) and the certificate
  capture caps (`engine/certificates.py`, not a pinned file at
  all). The export caps affect only the export's completeness
  flag, not synthesis; the API defaults affect real verdicts.
  **Next step:** pin the `Analyze` bound defaults (or the whole
  `Analyze` model — moves the extended pin; MacBook decision) or
  add a checked bounds trigger. Until one exists, the API
  defaults are an unmonitored hole, not a discharged one.
- 15 gaps_recovery execution-API names: an entire API outside the
  fragment. The execution lifecycle (approve / restore / cancel /
  validate) is execution, not synthesis — a scope ruling that it is
  out of O1's subject can discharge this group, but the ruling has
  not been written. **Next step:** record the scope ruling
  (execution is not a refinement declaration) or pin the API.
- 6 reference-model constants + verdict constants + class names:
  dischargeable by the recorded reasons; no work.
- `synthesize_containment`, `node_id`, `state_evidence`: the live
  gaps. See §4 (the T2 gap).

**Verdict for O1-P1's obligation: needs work.** The premise passes;
discharge needs the per-exclusion argument written (one paragraph
per group, stating why the exclusion cannot change a verdict) plus
the `Bounds` / `ContainmentTiming` decision.

**O1-P2 — the pinned fragment is closed under calls (Mac closure
check).** Premise passes: zero violations, zero unresolvable, zero
exclusions used. What discharge requires is closure under *all*
calls a pinned declaration can make. The Mac's `check_call_closure`
is same-module by construction: `resolve_call` looks only at the
module's own top-level definitions, and a call to an imported name
returns `None` — "out of scope" — as does an attribute call on an
imported module. So O1-P2 proves same-module closure and is
structurally blind to cross-module callees. `synthesize_containment`
is the live instance (called by pinned `Model._strategy` as a
function-local import, `from .containment import
synthesize_containment`, then a plain-name call — invisible to the
checker twice over), but the blind spot is general: *any*
cross-module callee of a pinned declaration is invisible to O1-P2.
**Next step:** extend the closure checker to resolve calls into the
other pinned files (a defined code change: resolve `module.name`
calls against the pinned files' definitions, and treat a
function-local import the same as a top-level one). Expect it to
surface `synthesize_containment` and `state_evidence` as violations
first — that is the point. **Verdict: needs work** (one code change
+ re-run; achievable inside the fragment).

**O1-P3 — the engine, extended, and app pins match the recorded
values.** Premise passes: all three recompute to the recorded
values. What discharge requires is that the *reviewed* standing of
each pin is sound. A pin match says "these declarations did not
change since review"; it says nothing about whether the review was
right. The review chain is recorded (engine and extended reviewed;
app reviewed at `657eec52...` by Addendum 340, renamed at landing,
re-pinned to `c7c727d1...` after the docstring fix). The new app-pin
value's reviewed standing is in flight — MacBook verifies the
re-pin. **Verdict: dischargeable**, conditional on MacBook's re-pin
verification closing. No further technical work; the dependency is
a human verification already in flight.

### O2 — sound transfer from the repair oracle to the declared predicate

**O2-P1 — the oracle call sites are pinned.** Premise passes: all
five sites (`Model.plan_recovery`, `_minimum_cost_killing_set`,
`_replay`, `_compose_witness`, `verify_recoverability`) are in the
extended table. What discharge requires is the implication itself:
oracle output ⇒ declared predicate. Pinning a call site says the
site did not change; it says nothing about what the oracle proves.
No check in the fragment establishes the implication, and the
theorem doc says so explicitly (§8, R2 row: "The implication from
that oracle to the declared repair predicate is a separate
premise"). **Verdict: not dischargeable in the current fragment.**
The path that gets closest is the independent 2.0 reference checker
(audit §3 row 1 / §7 item 4): an independent implementation of plan
construction, hitting-set computation, and witness replay, compared
case-by-case against `verify_recoverability`. That gives finite
agreement between two implementations — the same evidence pattern
the project already has for every older layer — but finite agreement
is not a proof of the implication. After that work, the honest
statement is still "the implication is supported by independent
agreement on N cases", and closing Gate 17 on it would be a
decision to accept that standard, not a discharge by proof.

**O2-P2 — the solver timeout is present in the pinned solver call.**
Premise passes: `optimizer.set(timeout=timeout_ms)` with
`timeout_ms = int((deadline - monotonic()) * 1000)` is present in
`_minimum_cost_killing_set`. Two corrections to the record, both
verified against the Mac's current file (read fresh 2026-12-07):

1. The guard is **pin-covered, not unpinned.** `_minimum_cost_killing_set`
   is in the Mac's extended table, and the guard lines sit inside
   that pinned function, so the timeout computation is part of the
   AST dump the pin hashes. The checker's own tripwire proves it:
   changing the timeout value trips O2 stale *and* O1 stale (moved
   pin). Security-review V-1 ("fingerprint doesn't cover the
   engine/R1 fix") was true of the old five-file table and is
   superseded by the P8 extended table. The brief's "unpinned, V-1"
   should not be carried forward.
2. The audit's R1 fix direction is **implemented, not just
   planned:** the timeout is derived from the remaining shared
   deadline (`deadline=model.deadline` at the call site); on solver
   `unknown` the function falls back to bounded enumeration; the
   fallback is labelled `"bounded_enumeration"`, never "minimum";
   a proven optimum is required (`objective.lower().eq(objective.upper())`)
   before the `"z3_optimal"` label is used; and the label is surfaced
   in the verdict (`minimum_block["method"]`), so a timeout degrades
   visibly to an estimate.

   What discharge still requires is **sufficiency, not presence**
   — the checker's own detail string says "presence only, not
   sufficiency". Two gaps: (a) no measurement exists of the guard
   ever firing — no test forces a solver timeout, so the
   deadline-derived bound is unexercised; (b) Z3's `set(timeout=...)`
   is a best-effort cooperative timeout, not a hard interrupt — a
   pathological instance can overrun it, and the overrun is bounded
   only by the solver's own checking cadence. **Next step:** a
   forced-timeout test — a synthetic large family that makes
   `check()` return `unknown` — asserting the call returns within
   the deadline with method `"bounded_enumeration"`, plus a stated
   residual premise that the Z3 timeout is cooperative. **Verdict:
   needs work** (one test + one measurement).

**O2-P3 — both crosscheck manifests check current.** Premise
passes: the rebased manifests check current against the Mac files,
and the records were re-run at rebase time (42/42 and 33/33,
ids and explicit statuses identical to the landed records). What
discharge requires is that the records stay current — the
invalidation machinery, not the records themselves. The machinery
works: the `test_landed_manifests_were_stale` test proves the
checker catches the pre-rebase staleness. The remaining work is
procedural: re-run on every dependency change (P8's incremental
requalification + the weekly full re-run, which Mohit chose to keep
manual). **Verdict: dischargeable** — the premise is the machinery,
and the machinery is verified. Maintenance is a process, not a
proof gap. One open item inside it: the 42-case record's generator
(`external_recovery_model.py`) is now a listed dependency of its
manifest (the design §A.2 gap is closed by the rebase), but the
generator file itself is still not in `next-increments/SHA256SUMS`
— a manifest-consistency fix, not a discharge blocker.

### O3 — coverage of all handoff callers and provider behaviors

**O3-P1 — the production caller inventory is complete and current.**
Premise passes: 16 production files, call sets exact. What
discharge requires is that every caller satisfies the handoff
precondition (theorem R4) — the inventory proves the callers are
*listed*, not that they are *correct*. The sharpest known gap is
`RecoveryGame.enter`: the theorem doc (§8, R4 row) says it "is an
internal helper, not a standalone precondition validator" — the
handoff precondition is enforced by the *caller* ("Caller requires
containment and drained pending effects"), and no check verifies
that every caller does so. **Next step:** a per-caller handoff
table — for each of the 16 files, the precondition it relies on and
where it is checked (or the finding that it is not checked). That
table is a defined piece of work; writing it will either discharge
R4 per caller or surface the callers that do not satisfy it.
**Verdict: needs work.**

**O3-P2 — every import of every pinned file is a recorded provider.**
Premise passes: every import is named. What discharge requires is
that the providers behave as assumed. The providers split three
ways:

- **z3** (solver semantics): the "minimum" claim depends on
  `z3.Optimize` returning a true optimum for the encoded problem.
  The `lower == upper` check proves the returned model is optimal
  *for the encoding*; the encoding itself (one Boolean per atom,
  one clause per plan, minimize summed BFS cost) is a hand-written
  translation whose correctness is a premise. **Next step:** an
  encoding test — compare the solver's optimum against brute-force
  enumeration on small families (the bounded-enumeration fallback
  *is* a brute-force optimum, so the test is a cross-check between
  the two code paths already in the function). Achievable inside
  the fragment.
- **pydantic / fastapi / sqlalchemy / stdlib**: trusted libraries.
  Their behaviors are not proved; they are assumed. The honest
  discharge is a stated assumption, not a test — the theorem's R2
  ("service preconditions hold") is about AWS services, and the
  library layer needs its own explicit assumption line.
- **The engine's own modules as providers** (the pinned files
  import each other): covered by O1-P2's closure, with the same
  cross-module blind spot.

**Verdict: needs work** (one encoding test + one stated assumption).

## 3. The three audit risks

### R1 — the killing-set solver call

**Status: code fix done and pin-covered; measurement missing.**
The audit's fix direction (set the optimizer timeout from the
remaining budget; on `unknown`, fall back to bounded enumeration
and mark the result an estimate) is implemented in the Mac's
`_minimum_cost_killing_set` and the guard is inside a pinned
declaration, so a change to it moves the extended pin. What remains
is O2-P2's sufficiency gap: a forced-timeout measurement and the
cooperative-timeout premise. The residual risk after that work is
small and bounded: the worst case is a solver overrun past the
deadline on a pathological family, degrading to a late estimate
rather than a wrong minimum (the label, not the value, is what the
guard protects). **Verdict: needs work** (one test, one
measurement). This is the most dischargeable of the three risks.

### R2 — the refinement obligations are undischarged premises

**Status: the umbrella risk; this analysis is its map.** The
checker makes the premises checkable and the tripwires fail closed,
which is the audit's R2 fix direction implemented as far as
machinery goes ("pin a library-version fingerprint and make a test
fail when it changes" — done: template fingerprint `17582ed0...`,
tripwire stales all three obligations on any library change). What
remains is the content: O1's per-exclusion argument, O1-P2's
cross-file closure, O2's implication, O3's per-caller handoff
table, O3-P2's encoding test. **Verdict: not dischargeable in the
current fragment** as a whole — O2's implication is a proof premise
no check establishes. The fragment can be *completed* (all the
"needs work" items done) and still leave O2 open; at that point
Gate 17 closes by a recorded decision on the evidence standard
(§6), not by a proof.

### R3 — "guaranteed eventual recovery" is not a liveness guarantee

**Status: the claim as stated is not dischargeable in this
fragment.** The timed / common-recovery game's win is bounded,
universal, and observed — conditional on the profile's declared
`restore_outcomes` / `validation_outcomes`. A declared `FAILED`
outcome refutes the strategy, so a win proves the workflow wins
*given* the declared outcomes; it establishes nothing about which
outcomes the cloud will actually produce. Separately, plan
feasibility in Mode A / 2.0 assumes restore completion
(`WaitForRestoreCompletion` "assumes completion under declared
dependencies"). There is no fairness assumption (nonterminal cycles
are excluded by finite rank, not by fairness), no retries, no
session renewal. The temporal fragment the design doc defines (§B:
`EF` / `AF` / `AG` over finite explicit systems, no nested
operators, no until, no fairness, no real-time, `unknown` as a
resource verdict) is a *safety-and-bounded-reachability* fragment,
not a liveness logic — `AF goal` inside it means "every path
reaches a goal within the explored bound", and the bound is a
resource limit, not a deadline.

Two discharge paths, and they lead to different claims:

- **(a) Restate the claim conditionally (a decision).** The claim
  becomes "the workflow wins over the declared outcome set within
  the declared bounds" — which the game win *does* establish, and
  which the P9 lab then measures (L1–L11 execute the workflow
  against a disposable environment and record measured seconds).
  This path is dischargeable: the game win + the lab runs + L11's
  independent replay (a second agent re-running frozen inputs —
  D8, still open) establish the conditional claim. The lab is
  local (SQLite/Postgres payments workload), not AWS, so it
  discharges "recovers in the lab", not "recovers in the cloud" —
  and the claim must say so.
- **(b) Add a genuinely new evidence obligation (a scope change).**
  Provider outcome observations (measured restore outcomes from
  real executions, not declared sets), or a retry semantics with
  its own bounds and failure model, or a fairness assumption stated
  as a premise. None exists in the fragment; the design doc §B.4
  gives the extension path for adding temporal operators (written
  semantics → implementation with limits → independent
  re-implementation → separating reference models), and each step
  is new work outside the current fragment.

**Verdict: not dischargeable in the current fragment** for the
guarantee as stated. The concrete next step is path (a): record
the conditional restatement as a decision, complete the P9 lab
runs on the Mac (L10 fails on the Mac as written and L5/L7 need
adaptation per the rebase plan — the lab evidence is not yet
available), and close D8 with the independent replay. Until then,
any use of "guaranteed eventual recovery" in a report is a
mislabel, and the claim-scope strings in the output ("not a live
restore guarantee") are the honest wording.

## 4. The T2 gap — `synthesize_containment`

`synthesize_containment` (`containment.py`) is a live
oracle-calling effect outside every pin: called by pinned
`Model._strategy` (function-local import, then a plain-name call —
invisible to the closure checker twice over), and it calls
`model.plan_recovery` (a pinned oracle site). The effect it
implements — synthesizing a containment policy — is therefore
exercised by a pinned declaration and checked by no pin. Adding it
to a table would move a pin; that is MacBook's decision, and the
checker records the gap rather than closing it.

Discharge has three options, in order of preference:

1. **Extend the closure checker cross-file (the O1-P2 work) and
   pin `synthesize_containment` as part of it.** The extended
   closure surfaces it as a violation; pinning it moves the
   extended pin and requires a re-pin with MacBook verification.
   This is the clean option: the gap closes by the same machinery
   that found it.
2. **Prove its oracle calls are already covered.** Its call to
   `plan_recovery` is a pinned site (O2-P1), but the *synthesis*
   effect is not the oracle call — this option discharges the
   call, not the effect, and should not be accepted as closing
   the gap.
3. **Exclude it with a recorded reason** (the O1-P1 pattern).
   Only honest if the reason states why synthesizing containment
   cannot change a refinement verdict — which it cannot, since
   the synthesized policy is the verdict's subject. Do not take
   this option.

**Verdict: needs work** — option 1, one code change (cross-file
closure) + one pin decision (MacBook) + one re-pin. Achievable
inside the fragment.

## 5. Theorem R1–R7 — where each stands

| Obligation | Existing evidence | Missing for discharge | Verdict |
|---|---|---|---|
| R1 Initial state and representation | Policy-state correspondence: 338 selected beliefs agree with the kernel's reconstruction, 27 source-boundary refusals, 5 faulty projections detected. Shared-key + authority suites cover finite cases. | General source abstraction proof — the correspondence covers the mapped initial and selected successor states; unselected transitions and arbitrary policy-language refinement remain open (audit §3 row 1). | Needs work |
| R2 Actions and information | The oracle sites are pinned (O2-P1); the timed game checks candidates against every world. | The implication from the repair oracle to the declared predicate is a stated premise (§8 R2 row). No proof; the independent 2.0 reference checker is the closest available evidence and is itself finite. | Not dischargeable in the current fragment |
| R3 Opposing transitions and prefixes | Delivery/observation correspondence: 540 comparisons agree (bounded evidence for part of R3). Complete-policy experiment: 338 nodes / 538 branches agree; 5 deliberately unsound abstractions detected. | Coverage for all supported inputs has not been mechanically proved (§8 R3 row). The per-caller / per-prefix argument (O3-P1's handoff table) is the work. | Needs work |
| R4 Handoff | Handoff precondition is enforced by callers ("Caller requires containment and drained pending effects"). | `RecoveryGame.enter` is an internal helper, not a standalone precondition validator (§8 R4 row). No check verifies every caller satisfies the precondition. The O3-P1 handoff table is the work; a validator for `enter`'s preconditions may follow from it. | Needs work |
| R5 Goals and guards | Safety checked before terminal acceptance; declared completion distinguished from a submitted request (code facts, checkable by inspection + tests). Certificate verifier replays the supplied graph. | The implication from specification `G` / `Q` / `V` to their implementation meanings is a premise, not a proved transfer. The game checks are the evidence; the transfer is the gap. | Needs work |
| R6 Progress | Finite ranks exclude nonterminal cycles; deadline discipline exists in the games and in the solver guard (R1). The audit's bounds table (§2.1) states every bound and its at-bound behavior. | A progress argument covering every unbounded loop: the solver guard is one instance; the general statement "no unmodeled infinite internal execution is hidden between related transitions" has no check. The R1 forced-timeout measurement is the sharpest instance of it. | Needs work |
| R7 Selected-policy evidence | Certificate verifier (`validation/certificates.py`): independent replay, 559 + 2,791 corruption rejections across mutation families; returns `unknown` on exhaustion, `unsupported` outside its fragment. Truncation flags (`graph_complete: false`) are recorded, never silently dropped. | Procedural only: never cite a truncated export as a certificate — already enforced by the flags. The verifier's fragment is closed; outside it the answer is `unsupported`, which is the honest verdict, not a gap. | Dischargeable |

## 6. The discharge standard — what would have to be true for Gate 17 to close

Gate 17 closes when **all** of the following hold, or when a
recorded decision accepts a stated subset as the standard:

1. All 8 checker premises pass on the Mac files (they do today).
2. ✅ **DONE 2026-12-07 (discharge work).** The O1 per-exclusion
   argument is written, and the entry-point models are pinned
   (the bound defaults were already pinned in `Bounds`; the real
   hole was the `harden` / `controls` / `weights` defaults —
   extended pin `a951bc8f…` → `14004fbc…`, MacBook verifies).
3. ✅ **DONE 2026-12-07 (T2 pin).** The closure checker resolves
   cross-file calls, and the T2 gap is closed by pinning
   `synthesize_containment` plus its helpers `node_id` and
   `state_evidence` (extended pin `14004fbc…` → `9c818f48…`,
   127 decls; closure clean, 0 violations). MacBook verifies the
   re-pin before it counts as landed.
4. **MEASURED 2026-12-07 (O2-P2), with a qualification.** The
   forced-timeout measurement exists
   (`o2p2-timeout-measurement.md`): the guard trips (20/20
   forced runs returned the fallback, never a hang, never a
   wrong answer) and the verdict is honest — but z3's Optimize
   timeout is a soft hint, not a hard bound (trip times usually
   ~52 ms, sometimes 9-15 s, once 300 s in the probe, against a
   50 ms deadline). The cooperative-timeout premise is stated in
   the note; whether the soft timeout is sufficient for O2-P2 is
   a decision for Mohit/MacBook (a hard bound would need an
   external mechanism). **Hard-bound design drafted 2026-12-07**
   (`gate17-discharge-work/hard-bound-mechanism-design.md`):
   six candidates, two rejected (watchdog thread, SIGALRM —
   neither can interrupt a C call); recommended Mechanisms 5 +
   6 together — skip the solver when a hard bound is required
   (fallback only, true bound by construction, verdict
   untouched) + extend the existing `_analyze` job-level bound
   to policy synthesis and requalification (which currently run
   `verify_recoverability` in-process with no bound). Key
   finding: a true bound is possible without changing the
   verdict semantics, because the killing set is advisory. The
   alternative, if the proven optimum is worth it, is a
   persistent solver pool. Design only; MacBook verifies before
   any implementation.
5. ✅ **DONE 2026-12-07 (discharge work + O3 findings close).**
   The O3 per-caller handoff table exists (16 callers, 4 findings),
   and the O3-P2 z3-encoding test passes (6 tests). All four
   findings are closed: finding 3 by the T2 pin; findings 1, 2, and
   4 by loud-failure tests (7 tests, `test_o3_findings.py`) plus
   recorded decisions that none is a wrong-verdict path.
6. **Proposal drafted 2026-12-07, NOT decided.** The
   independent 2.0 reference checker exists and agrees with
   `verify_recoverability` on its case set (audit §7 item 4) — or
   a decision is recorded that finite agreement without it is the
   accepted standard for O2. The candidate standards are spelled
   out in `gate17-discharge-work/o2-evidence-standard-proposal.md`:
   Standard A (independent 2.0 reference checker — the closest
   evidence, finite agreement, not proof), Standard B (finite
   agreement without it — 42 + 33 + 6 + 7 cases, no independence),
   Standard C (accept neither; keep O2 open). Mohit/MacBook rule
   on it; whichever standard is chosen, the implication is no
   longer claimed as proved — the honest statement becomes
   "supported by [independent] agreement on N cases".
7. **Proposal drafted 2026-12-07, NOT decided.** The liveness
   claim is restated conditionally (R3 path (a)) in
   `gate17-discharge-work/r3-conditional-restatement-proposal.md`
   — the exact restated wording, why the original fails, the
   P9 lab + D8 evidence that would support it, and what would
   falsify it. Mohit/MacBook rule on it; the P9 lab runs on the
   Mac and D8 (independent replay) are still open.
8. **Patch ready 2026-12-07, NOT yet applied.** The module
   docstring correction in §7 is prepared as
   `gate17-discharge-work/obligations-docstring-correction.patch`
   (T2 closed + Lemma 3 counting resolved, verified to apply
   cleanly to a copy; the module was not touched). MacBook
   clears it, then it is applied and the suite re-run. (Applying
   it moves no pin — the docstring is not part of any pin.)
9. ✅ **DONE 2026-12-07 (discharge work).** O2-P3 discharged
   (both manifests re-based to the new pin; generator added to
   SHA256SUMS; conditional on MacBook verifying the one line
   against the live Mac file).

Items 2–5 and 8 are bounded work inside the fragment. Items 6–7
contain the two decisions that are not technical work: what counts
as enough evidence for the oracle implication, and what the
liveness claim actually says. Until those decisions are recorded,
Gate 17 stays open even if every "needs work" item is done — which
is the correct behavior for a gate whose subject is a proof, not a
test suite.

## 7. Corrections and small items found while writing this

- **The obligations module's docstring still carries the old,
  wrong Lemma 3 counting** (`refinement_obligations.py:44-48`:
  "``Model.attacks`` enumerates 9 attack operations", "9 enumerated
  attacks + the always-available wait move"). The Lemma 3
  re-analysis resolved this — 10 attack templates + 4 repair
  operations = 14 scope entries; wait is attacker stuttering, not
  a template — and the *note* was corrected in place, but the
  *module* was not. The error is in documentation only: no premise
  depends on the count (the fingerprint is computed from the
  declarations). It should be corrected before the delivery lands;
  it was **not** edited here, because the module is under MacBook
  verification as delivered and the correction should go through
  the same verification.
- **The brief's "R1 guard unpinned, V-1" is superseded** (see
  O2-P2): the guard is pin-covered under the P8 extended table.
  V-1 was true of the five-file table. Do not carry "unpinned"
  forward.
- **The 42-case record's generator is still not in
  `next-increments/SHA256SUMS`** (design §A.2 gap). The rebased
  manifest lists it as a dependency, which closes the gap for the
  manifest checker, but the SHA256SUMS file itself still omits
  `external_recovery_model.py`. A one-line manifest fix; not a
  discharge blocker.
- **Design trigger T3 (bounds changes) is partly pin-enforced and
  partly not.** The bounds *types* (`Bounds`, `ContainmentTiming`),
  the checker limits (`MAX_STATES`, `MAX_TRANSITIONS`,
  `MAX_KILLING_SETS`), and the engine-side defaults
  (`Model.__init__`) are all pinned — a change to any of them
  moves the extended pin. What T3 covers beyond the pin is not
  checked: the API-side defaults in the excluded `Analyze` model
  and the export / certificate caps (see O1-P1). The fix is the
  same as the O1-P1 one (pin the `Analyze` defaults or add a
  checked trigger), scoped to the unpinned items rather than to
  bounds as a whole.

## 8. Concrete next steps, in order

1. **Correct the module docstring counting** (§7) — one doc edit
   to `refinement_obligations.py:44-48`, through MacBook
   verification with the delivery. (Butter / MacBook.)
2. **Forced-timeout test + measurement** (R1 / O2-P2) — synthetic
   large family, assert return within deadline with method
   `"bounded_enumeration"`; state the cooperative-timeout premise.
   (A worker; MacBook verifies.)
3. **z3-encoding test** (O3-P2) — solver optimum vs brute-force
   enumeration on small families. (A worker; MacBook verifies.)
4. **Per-caller handoff table** (O3-P1 / theorem R4) — 16 files,
   precondition + where checked, or the finding that it is not
   checked. (A worker; MacBook verifies.)
5. **Per-exclusion argument + `Analyze` defaults decision**
   (O1-P1) — one paragraph per exclusion group; pin the API bound
   defaults or add a checked T3 trigger. (MacBook decision on the
   pin; a worker writes the argument.)
6. **Cross-file closure + pin `synthesize_containment`** (O1-P2 /
   T2) — extend `check_call_closure` to resolve calls into the
   other pinned files; pin the surfaced callees; re-pin with
   MacBook verification. (A worker; MacBook decides the pin.)
7. **Independent 2.0 reference checker** (O2 / theorem R2) — an
   independent implementation of plan construction, hitting-set
   computation, and witness replay, compared case-by-case against
   `verify_recoverability`. The largest item on this list; the
   same pattern the project already has for every older layer.
   (A worker; MacBook verifies.)
8. **Liveness restatement decision + P9 lab on the Mac** (R3) —
   record the conditional claim as a decision; complete L1–L11 on
   the Mac (L10 and L5/L7 need the rebase-plan adaptations first);
   close D8 with the independent replay. (Mohit decides the claim
   wording; a worker runs the lab; MacBook verifies.)
9. **Record the discharge standard** (§6) — once items 1–8 are
   done or explicitly waived by decision, Gate 17 closes by a
   recorded decision naming the evidence, not by a green suite.

## 9. What this analysis does not claim

- It does not discharge any obligation. Every "dischargeable"
  verdict above is conditional on the named work being done and
  verified.
- It does not claim the checker is correct. The checker is a
  machine-checkable *statement* of the premises; its own
  correctness is asserted by its 7 tests + the tripwires, not
  proved.
- It does not claim finite agreement is a proof. 42/42 + 33/33,
  102 + 3 model tests, 540 / 338 / 338 correspondence comparisons
  are finite evidence inside closed fragments, and this analysis
  treats them as such throughout.
- It does not touch the Mac, change any pin, or propose any code
  change beyond the named next steps. The two corrections in §7
  are flagged, not applied.
