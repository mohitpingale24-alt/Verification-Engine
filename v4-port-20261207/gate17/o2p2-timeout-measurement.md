# O2-P2 forced-timeout measurement — 2026-12-07

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. VM only, read-only on the Mac, no Mac touch (the Mac
is offline). MacBook verifies before anything lands.**

The R1 fix is done and pin-covered: `_minimum_cost_killing_set`
sets a deadline-derived timeout on the solver
(`optimizer.set(timeout=timeout_ms)`) and falls back to bounded
enumeration when the solver does not prove the optimum in time.
O2-P2's premise (the timeout call is present in the pinned
function) passes. This note measures whether the guard is
sufficient — does it actually trip when forced, how long does it
take, and is the verdict honest.

**Short answer: the guard trips and the answer is always correct,
but the timeout is NOT a reliable wall-clock bound.** The call
always returns a valid answer (a proven optimum or a labelled
fallback) and always terminates, but z3's Optimize timeout is a
soft hint the solver may ignore — the trip time is usually ~52 ms
and sometimes 9-15 s (once 300 s in the instrumented probe)
against a 50 ms deadline. So O2-P2 is measured with a
qualification: the guard is sufficient for correctness, not for a
hard duration bound. If the system needs the solver call to
return within the deadline, the z3 timeout alone does not provide
that; a hard bound would need an external mechanism (a watchdog,
or the solver in a separate process with a hard kill). That is a
decision for Mohit/MacBook, not a finding this measurement can
close on its own.

## The guard (what is being measured)

`_minimum_cost_killing_set(family, atom_costs, candidates, *,
deadline)` in `app/engine/recoverability.py` (pinned, extended
table):

1. It first computes the fallback: the minimum candidate by
   (cost, len, sorted), method `"bounded_enumeration"`.
2. If z3 is unavailable or the deadline has passed, it returns
   the fallback at once.
3. Otherwise it builds the z3 Optimize model (one Bool per atom,
   one `Or` clause per family set, minimize the sum of selected
   costs). The building loops check the deadline and return the
   fallback if it passes while building.
4. `timeout_ms = int((deadline - monotonic()) * 1000)`;
   `optimizer.set(timeout=timeout_ms)`; `optimizer.check()`.
5. If `check() != z3.sat`, or the deadline passed, or the
   objective's lower bound does not equal its upper bound (the
   optimum is not proven), it returns the fallback.
6. Otherwise it returns the optimal solution, method
   `"z3_optimal"`.

The caller (`verify_recoverability`) computes the verdict from
the exploration (witness / exhausted / any_unknown) BEFORE the
killing-set pass. The killing set only fills the advisory
`minimum_block` (with its `method` recorded). So the fallback
cannot change the verdict — it can only change whether the
advisory minimum is a proven optimum or a labelled estimate.

## Method

- **Hard instance (unit level):** a seeded random hitting-set
  family (seed 20261207; 100 atoms, 200 clauses of size 4-6,
  costs 1-10) whose optimum z3 needs ~12-16 s to prove.
  Candidates enumerated with a generous deadline (64 candidates,
  instant). The call under test uses deadline = now + 0.05 s.
  Control: the same instance with deadline = now + 30 s.
  A 40-atom / 60-clause family was tried first and rejected:
  z3 proves its optimum in ~50 ms, so it does not force a
  timeout. A 150-atom / 300-clause family was also tried and
  rejected: even the control (30 s deadline) timed out, so it
  cannot prove the instance is solvable.
- **Instrumented probe:** the same call replicated with
  per-phase timing (model building vs `check()`), 6 runs at a
  50 ms deadline, to locate the overshoot.
- **End-to-end:** `verify_recoverability` on the O3-findings
  fixture (holds) and on a violation fixture (attacker can
  delete the recovery point and the vault lock, lock not yet in
  effect — test_engine.py:112-123), each under a forced timeout
  (0.01 s) and a control (10 s). Plus a truncated exploration
  (max_states=1), which uses the same `LimitReached` path a
  timeout truncation uses.

**Script:** `o2p2_measure_timeout.py` (reproducible; run from
the verify-tree with the backend on PYTHONPATH).

## Results

### Control (the instance is solvable; the timeout forces the fallback)

- Deadline +30 s: method `z3_optimal`, cost 97, in 15.3 s
  (16.0 s on the first run). The optimum is proven, so the
  forced-timeout fallback below is caused by the deadline, not
  by an unsolvable instance.

### Forced timeout (deadline +50 ms) — the guard trips, but the time is bimodal

20 forced runs on the hard instance, all returning the fallback
(`bounded_enumeration`), all a valid hitting set (cost 227 vs
optimal 97 — an estimate, honestly labelled, never a wrong
optimum):

- ~14 runs tripped in **~52 ms** (51.9-106.5 ms): the building
  loops' deadline check caught the deadline passing while the
  model was being built, and the call returned the fallback at
  once.
- ~6 runs took **8.7-18.1 s** (8.7, 18.1, 9.5, 12.8, 12.9,
  14.7 s): the model finished building within the deadline, so
  `check()` was called with a small remaining timeout — and z3
  ran for 9-15 s (near the full 15 s solve time) before the
  call returned the fallback.
- The latest 5-run batch: min 51.9 ms, median 12,770.4 ms,
  max 14,689.3 ms against a 50 ms deadline.

### Instrumented probe (per-phase timing, 6 runs, 50 ms deadline)

| Run | Build | `check()` | Status | Total |
|---|---|---|---|---|
| 1 | 74.5 ms | 15,499.4 ms | sat | 15,574.1 ms |
| 2 | 39.7 ms | 11.3 ms | unknown | 51.7 ms |
| 3 | 26.4 ms | 42,998.2 ms | sat | 43,025.0 ms |
| 4 | 42.1 ms | 27,131.5 ms | sat | 27,173.9 ms |
| 5 | 42.3 ms | 300,443.5 ms | sat | 300,486.2 ms |
| 6 | 99.9 ms | 14,822.4 ms | sat | 14,922.6 ms |

The overshoot is in `check()`, not in model building (build is
26-100 ms). Only run 2 respected the timeout (`unknown` in
11.3 ms). In the other five, `check()` ignored the timeout and
ran to completion (returning `sat` — proving the optimum, just
very slowly). Run 5 took 300 s, far longer than the 15 s control
solve time; the timeout appears to change the solver's search
path, and the overshoot is not bounded by the solve time. (In
the real function, the building-loop deadline check returns the
fallback before `check()` is reached whenever building exceeds
the deadline, which is why most real-function runs trip at
~52 ms; the probe removed that check to isolate `check()`.)

### Past deadline

- Deadline already passed: method `bounded_enumeration` in
  0.3-0.4 ms. The call returns the fallback at once, as designed.

### End-to-end verdicts (the fallback does not change the verdict)

| Fixture | Forced timeout (0.01 s) | Control (10 s) |
|---|---|---|
| Holds fixture (O3) | `holds_within_bounds` | `holds_within_bounds` |
| Violation fixture (attacker deletes RP + vault lock) | `violation_found` | `violation_found` |

The verdict is identical under a forced timeout and a control
in both cases — the killing-set fallback does not change the
verdict, because the verdict is computed from the exploration
before the killing-set pass. The violation is a real,
replay-verified violation in both runs (honest), and the holds
is honest in both (the exploration genuinely exhausted).

Two corrections to the brief's expectation recorded here:

- The brief expected the forced-timeout verdict to be
  `unknown`. On these fixtures it is not — and it should not
  be: the exploration exhausts in a few milliseconds (the
  fixture's attack graph is tiny), so the verdict is honestly
  `holds` or `violation_found`. A forced timeout only yields
  `unknown` when the work genuinely cannot complete within the
  deadline. The `timeout_seconds` bound is also clamped to a
  minimum of 0.01 s in `Model.__init__`, so sub-10 ms deadlines
  are not expressible through bounds.
- The truncated-exploration case DOES yield `unknown`: with
  `max_states=1` (the same `LimitReached` path a timeout
  truncation uses), the verdict is `unknown` — never a false
  holds/violation when the exploration is incomplete. That is
  the honest-verdict property, demonstrated where the
  truncation actually bites.

### Pins (unchanged)

Recomputed over the verify-tree Mac files after the measurement:

- Engine: `a8e60c15…` (unchanged)
- Extended: `9c818f48…` (unchanged, 127 declarations)
- App: `c7c727d1…` (unchanged)
- Closure: 0 violations, 0 unresolvable, 0 exclusions used.

No pin changed in this task (the measurement is read-only on
the pinned code).

## Verification (verify-tree, Mac files as of HEAD 7cce5b0)

- **133 tests passed** (7 refinement-scope, 1 app-pin, 7
  obligations, 105 model tests, 6 z3-encoding, 7 O3-findings).
- Validators re-run: **42/42 + 33/33 matched**.
- Both manifests check `current` with the T2 pin
  (`9c818f48…`).

## What this closes, and what it does not

- **O2-P2 is measured, with the soft-timeout qualification.**
  The guard is present and pin-covered (the premise passes),
  it trips (the call always returns a correct answer and
  terminates — never a wrong answer, never an infinite hang),
  the fallback is a valid hitting set honestly labelled as an
  estimate, and the verdict is honest (identical under forced
  timeout and control; `unknown` when the exploration is
  truncated). What the measurement does NOT establish is a hard
  wall-clock bound: z3's Optimize timeout is a soft hint, and
  the call can take 9-15 s (once 300 s in the probe) against a
  50 ms deadline. Whether that is sufficient for O2-P2 is a
  decision for Mohit/MacBook: if a hard duration bound is
  required, it needs an external mechanism, not the z3 timeout
  alone.
- **Gate 17 stays open.** What remains: O2's core
  (oracle⇒predicate implication — not dischargeable in the
  fragment) and R3's restatement. O1 is dischargeable on its
  own terms pending MacBook's verification of the two re-pins;
  O2-P3 is discharged (conditional on the one SHA256SUMS check);
  O3 is closed; O2-P2 is measured as above.
- **The obligations module docstring** still carries the old
  wrong Lemma 3 counting and still describes T2 as open. Both
  corrections are owed through MacBook verification — not
  edited here, per the brief.

## Deliverables (in this dir)

- `o2p2_measure_timeout.py` — the measurement script
  (reproducible; control + 5 forced runs + past deadline +
  end-to-end verdict identity + truncated exploration).
- `o2p2-timeout-measurement.md` — this note.
