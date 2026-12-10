# Gate 17 closure checklist — decision document for Mohit

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. Record only — no new claims, no edits to any
module, pin, or manifest.** VM only, no Mac touch. MacBook
verifies before anything lands.

This assembles what the Gate 17 analysis, the discharge work,
the T2 pin, the O3 findings close, the O2-P2 measurement, the
docstring patch, and the two proposals already say — into one
checklist Mohit can rule on. Statuses use the four words the
brief gives: **discharged / closed / measured-with-qualification
/ open**. Where the sources disagree, it is flagged (§5).

**Current pin state (all sources agree):** engine
`a8e60c15…`, extended `9c818f48…` (127 declarations), app
`c7c727d1…`. **Latest full verification:** 133 tests passed
(7 refinement-scope, 1 app-pin, 7 obligations, 105 model,
6 z3-encoding, 7 O3-findings) + validators 42/42 + 33/33 +
both manifests current. **Gate 17 is open.**

## The ten items

### O1 — per-exclusion argument + entry-point models
**Status: closed (done 2026-12-07, discharge work).**
Evidence: `gate17-discharge-work/per-exclusion-argument.md` +
`gate17-discharge-work-note.md`. The per-exclusion argument is
written (49 pydantic schema models, 15 `gaps_recovery`
execution-API names, constants/reference labels, `world_order`
as a sort key — each with its reason and its residual risk).
Four entry-point models pinned (`Analyze`, `RecoverabilityJob`,
`LocalLabJob`, `Harden` — the real hole was the
`harden`/`controls`/`weights` defaults, not the bound defaults,
which were already pinned in `Bounds`). Extended pin
`a951bc8f…` → `14004fbc…` (120 → 124 decls; later superseded by
the T2 re-pin to `9c818f48…`, 127 decls). Verification at the
time: 126 tests passed + validators 42/42 + 33/33.
**What closes it:** nothing further — except MacBook's
verification of the re-pins before they count as landed.

### O1-P2 — the pinned fragment is closed under calls
**Status: closed (done 2026-12-07, discharge work + T2 pin).**
Evidence: `gate17-discharge-work-note.md` + `t2-pin-note.md`.
The closure checker was extended cross-file (resolves relative,
absolute, and bare sibling imports into pinned files, including
function-local imports). It surfaced exactly the 3 known gaps
(`synthesize_containment`, `state_evidence` ×2), 0 unresolvable —
and the T2 pin then closed all three. Closure is now clean:
**0 violations, 0 unresolvable, 0 exclusions used**, for the
first time since cross-file closure was built.
**What closes it:** nothing further — except MacBook's
verification of the T2 re-pin before it counts as landed.

### O1-P3 — the engine, extended, and app pins match the recorded values
**Status: open — pending MacBook verification (no further technical work).**
Evidence: analysis §3 (O1-P3) + §6 item 1. The premise passes
(all three recompute to the recorded values). What discharge
requires is that the *reviewed* standing of each pin is sound.
The analysis's verdict: "dischargeable, conditional on
MacBook's re-pin verification closing. No further technical
work; the dependency is a human verification already in
flight." The re-pins in flight are the app pin `657eec52…` →
`c7c727d1…` (Addendum 361 closed the rename verification; the
re-pin itself awaits MacBook verification) and the extended pin
`a951bc8f…` → `14004fbc…` → `9c818f48…`.
**What closes it:** MacBook's verification of the re-pins.

### O2 core — the implication from the repair oracle to the declared predicate
**Status: open — not dischargeable in the current fragment.**
Evidence: analysis §3 (O2) + §6 item 6 +
`o2-evidence-standard-proposal.md`. The five oracle call sites
are pinned (O2-P1), but pinning a site says the site did not
change — it says nothing about what the oracle proves. The
theorem doc states it explicitly (§8, R2 row): "The
implication from that oracle to the declared repair predicate
is a separate premise." No check in the fragment establishes
it.
**What closes it:** a ruling by Mohit/MacBook on one of three
candidate standards — **A** (independent 2.0 reference checker:
a second implementation of plan construction, hitting-set
computation, and witness replay, compared case-by-case;
finite agreement, not proof — the largest build on the §8
list), **B** (finite agreement without it: the existing 42 +
33 + 6 + 7 cases, no independence — a decision alone, the
weakest standard), or **C** (accept neither; keep O2 open).
Whichever is chosen, the implication is no longer claimed as
proved — the honest statement becomes "supported by
[independent] agreement on N cases". If A is chosen, the
reference checker must then be built and verified.

### O2-P2 — the solver timeout is sufficient (not just present)
**Status: measured-with-qualification (done 2026-12-07).**
Evidence: `o2p2-timeout-measurement.md` (+ script
`o2p2_measure_timeout.py`). The guard trips: 20/20 forced runs
returned the fallback (`bounded_enumeration`, a valid hitting
set, cost 227 vs optimal 97), never a hang, never a wrong
answer. The verdict is honest: identical under forced timeout
and control on both a holds and a real violation fixture, and
`unknown` when the exploration is genuinely truncated.
**The qualification:** z3's Optimize timeout is a soft hint,
not a hard bound — trip times were usually ~52 ms and
sometimes 9-15 s (once 300 s in the instrumented probe)
against a 50 ms deadline, and the overshoot is in `check()`,
not in model building. Pins unchanged; 133 tests passed +
validators 42/42 + 33/33.
**What closes it:** a ruling by Mohit/MacBook on whether the
soft timeout is sufficient for O2-P2. A hard bound would need
an external mechanism (a watchdog, or the solver in a separate
process with a hard kill) — that is new work, not a ruling.

### O2-P3 — both crosscheck manifests check current
**Status: discharged (conditional).**
Evidence: `o2-p3-discharge.md` + `SHA256SUMS` (one-line
addition) + §6 item 9. The machinery is verified: rebased
manifests check current, records re-run 42/42 + 33/33, the
landed-manifest staleness test proves invalidation detection,
and the tripwires fail closed. Maintenance is a process (re-run
on every dependency change; the weekly full re-run stays manual
by Mohit's choice: "Keep it manual for now.").
**What closes it:** MacBook verifying the one-line SHA256SUMS
addition (`formal/external_recovery_model.py`, `9c8d8e40…`)
against the live Mac file. (The Mac went offline during the
work, so the live file was not re-read; if it differs, the
discharge is conditional on the corrected line.)

### O3 — coverage of all handoff callers and provider behaviors
**Status: closed (done 2026-12-07, discharge work + O3 findings close).**
Evidence: `handoff-table.md` + `test_z3_encoding.py` +
`o3-findings-close-note.md` + `test_o3_findings.py`. The
handoff table covers all 16 production callers; the
z3-encoding test passes (6 tests, solver == brute force).
All four findings are closed: finding 3 by the T2 pin
(containment token now pin-covered); findings 1, 2, and 4 by
loud-failure tests (7 tests) plus recorded decisions that none
is a wrong-verdict path — a malformed job row fails the job, a
malformed proposed snapshot would raise, a malformed scenario
raises `ValueError` at construction (correction: scenarios are
regenerated from the pinned generator, not stored and
reloaded). No pin changed. Verification: 133 tests passed +
validators 42/42 + 33/33 + both manifests current.
**What closes it:** nothing further — except MacBook's
verification of the test files and the recorded decisions
before they count as landed.

### R1 — the killing-set solver call has no timeout (audit risk)
**Status: measured-with-qualification (same qualification as O2-P2).**
Evidence: analysis §3 (R1) + `o2p2-timeout-measurement.md`.
The code fix is done and pin-covered: the deadline-derived
timeout is in `_minimum_cost_killing_set`, which is in the
extended table, so the guard lines are part of the AST dump the
pin hashes. Security-review V-1 ("fingerprint doesn't cover the
engine/R1 fix") was true of the old five-file table and is
superseded by the P8 extended table — the brief's "unpinned,
V-1" must not be carried forward. The forced-timeout
measurement is done (see O2-P2): the guard trips and the
verdict is honest.
**What closes it:** the same ruling as O2-P2 — whether the
soft timeout is sufficient. (R1 and O2-P2 are the same
measurement viewed from two sides: the audit risk and the
checker premise.)

### R3 — "guaranteed eventual recovery" is not a liveness guarantee
**Status: open — not dischargeable as stated.**
Evidence: analysis §3 (R3) + §6 item 7 +
`r3-conditional-restatement-proposal.md`. The win is
conditional on the declared outcomes (a declared `FAILED`
outcome refutes the strategy); restore completion is assumed,
not established; there is no fairness, no retries, no session
renewal; and the §B temporal fragment is a
safety-and-bounded-reachability fragment, not a liveness
logic (`AF goal` means "every path reaches a goal within the
explored bound", and the bound is a resource limit, not a
deadline).
**What closes it:** three things, in order — (1) a ruling by
Mohit/MacBook accepting the conditional restatement ("the
workflow wins over the declared outcome set within the
declared bounds" — lab, not cloud; the word "guaranteed" is
retired) or choosing the alternative path (b) (a genuinely new
evidence obligation); (2) the P9 lab runs complete on the Mac
(L8 measured recovery seconds per scenario/adapter, rows lost
0, full L1–L11 verdict — L10 must be fixed for the Mac and
L5/L7 adapted first, per the rebase plan); (3) D8 closes
(MacBook or another agent re-runs the frozen inputs on another
machine and the verdict sets agree — L11 alone does not
satisfy D8, it only demonstrates the procedure).

### T2 — `synthesize_containment` is a live oracle-calling effect outside every pin
**Status: closed (done 2026-12-07, T2 pin).**
Evidence: `t2-pin-note.md`. Pinning `synthesize_containment`
alone produced four closure violations, so all three were
pinned together: `synthesize_containment` + `node_id` +
`state_evidence` (all the same oracle-calling effect).
Extended table 124 → 127 declarations; extended pin
`14004fbc…` → `9c818f48…`; engine and app pins unchanged.
Closure clean (0 violations, 0 unresolvable) for the first
time; exclusions 81 → 78; `app/engine/containment.py` now has
an empty exclusion dict; `KNOWN_CROSS_FILE_GAPS` is the empty
set; O3 finding 3 closes with it. Verification: 126 tests
passed + validators 42/42 + 33/33 + both manifests current.
**What closes it:** nothing further — except MacBook's
verification of the re-pin before it counts as landed.

## Also outstanding (§6 item 8 — not one of the ten, but part of the closure)

**Obligations-module docstring correction — patch ready, NOT applied.**
Evidence: `obligations-docstring-correction.patch` +
`obligations-docstring-correction-note.md`. The exact old→new
text for the T2 description (pin `9c818f48…`, 127 decls,
closure clean) and the Lemma 3 counting (10 attack templates
+ 4 repair operations = 14 scope entries; wait is stuttering,
not "9 + wait"). Verified to apply cleanly to a copy
(`git apply --check` clean on both the work-dir and the
Mac-rebased module). Applying it moves no pin (the docstring
is not part of any pin).
**What closes it:** MacBook clears the patch, then it is
applied and the suite re-run.

## What remains for Gate 17 to close (the short list)

| # | What | Kind |
|---|---|---|
| 1 | MacBook verifies the re-pins (extended `9c818f48…`, app `c7c727d1…`) — closes O1-P3 and the "counts as landed" condition on O1, O1-P2, O3, T2 | Verification (in flight) |
| 2 | MacBook verifies the SHA256SUMS one-liner against the live Mac file — closes O2-P3's condition | Verification (Mac offline at the time) |
| 3 | Mohit/MacBook rule on the O2 evidence standard (A / B / C) | Ruling |
| 4 | Mohit/MacBook rule on whether the soft z3 timeout is sufficient for O2-P2 / R1 | Ruling |
| 5 | Mohit/MacBook rule on the R3 conditional restatement (or choose path (b)) | Ruling |
| 6 | P9 lab runs complete on the Mac (L10 fixed, L5/L7 adapted) | Mac-blocked work |
| 7 | D8 closes (second agent re-runs the frozen inputs on another machine) | Mac-blocked work |
| 8 | MacBook clears the docstring patch; it is applied and the suite re-run | Verification |

Three rulings (3, 4, 5), two Mac-blocked work items (6, 7), and
three verifications (1, 2, 8). Until the rulings are recorded,
Gate 17 stays open even if every "needs work" item is done —
which is the correct behavior for a gate whose subject is a
proof, not a test suite.

## §5. Places where the sources disagree (flagged, not resolved)

1. **The analysis's O2-P2 next step vs the measurement.** The
   analysis (§3, O2-P2) proposed "a forced-timeout test — a
   synthetic large family that makes `check()` return `unknown`
   — asserting the call returns within the deadline with method
   `"bounded_enumeration"`". The measurement
   (`o2p2-timeout-measurement.md`) shows the call returns the
   fallback but **not necessarily within the deadline**: trip
   times were usually ~52 ms and sometimes 9-15 s (once 300 s
   in the probe) against a 50 ms deadline. The measurement
   corrects the analysis's expectation — the assertion "returns
   within the deadline" is false as stated, and the O2-P2
   verdict is "measured with a qualification", not "the guard
   returns within the deadline". This is the one substantive
   disagreement among the sources; it is the reason O2-P2's
   sufficiency is a ruling, not a measurement.
2. **No other disagreement found.** The pin history
   (`a951bc8f…` → `14004fbc…` → `9c818f48…`), the declaration
   counts (120 → 124 → 127), the test counts (126 at discharge
   work, 133 after the O3-findings tests), the validator counts
   (42/42 + 33/33), and the O2-P3 condition (MacBook verifies
   the SHA256SUMS line) agree across the analysis, the
   discharge note, the T2 note, the O3 note, the measurement,
   and the two proposals. Where a source was written before a
   later re-pin (e.g. the analysis's "120 declarations" and
   the docstring's "383 lines"), the later source supersedes
   it — that is a sequence, not a disagreement.

## Deliverables (in this dir)

- `gate17-closure-checklist.md` — this note (record only).
