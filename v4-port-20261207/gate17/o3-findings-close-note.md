# O3 findings 1, 2, and 4 — closed

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. VM only, read-only on the Mac, no Mac touch (the Mac
is offline). MacBook verifies before anything lands.**

The handoff table (`handoff-table.md`) recorded four findings,
none a silent wrong-verdict path. Finding 3 closed with the T2
pin (the containment token's construction is now pin-covered).
These three are closed here. Each closure is a **test plus a
recorded decision**: the test proves the failure mode is loud (an
exception / a failed job / a failed run) rather than a wrong
verdict, and the decision records why no code change is needed.
No pin changed in this task (the closures are tests + decisions,
not pins), so no re-pin and no manifest re-basing were needed.

**Tests:** `test_o3_findings.py` (7 tests, intended Mac path
`backend/tests/test_o3_findings.py`). Every finding has a positive
control proving the path works when the input is valid, so a
passing test means the input was the cause, not the harness.

## Finding 1 — worker re-validates nothing at the call

**What it is.** `_analysis_entry` (worker.py) reads `params`
from a persisted job row and passes them to the engine without
re-validating. A malformed job row would reach the engine
unchecked. Narrow risk: rows are written only by validated
routes.

**What closes it: test + recorded decision.**

- Test `test_o3_finding1_worker_fails_loud_on_malformed_job`:
  a job row missing `contract` → the worker sends
  `(False, "KeyError")`; a `contract` of the wrong type →
  `(False, "AttributeError")`; a malformed `bounds` value → a
  job failure. In every case the worker's try/except converts
  the engine's exception into a job failure tuple — never a
  verdict dict.
- Test `test_o3_finding1_worker_returns_verdict_on_valid_job`
  (positive control): the same path with a valid job returns
  `(True, result)`.
- **Decision.** The worker is not a trust boundary: it runs in
  the same trust domain as the routes that write the job rows,
  and the engine fails loudly on malformed input rather than
  returning a wrong verdict. No second validation layer is
  needed. Considered and declined: re-validating the job row in
  the worker would add a second validation layer and a new
  dependency (the worker importing the pydantic models) without
  changing the failure mode — the job already fails, loudly,
  either way.

## Finding 2 — no shape assertion on the apply_controls → recursive verify snapshot

**What it is.** In the hardening loop, `apply_controls(snapshot,
selection)` produces a `proposed` snapshot, then
`verify_recoverability(proposed, ...)` is called recursively.
Nothing asserts the proposed snapshot is a well-formed
inventory payload.

**What closes it: test + recorded decision.**

- Test `test_o3_finding2_proposed_snapshot_keeps_inventory_shape`:
  the proposed snapshot has the same top-level keys as the
  input, and its resources / principals / relationships are
  lists of the same length — the shape assertion the finding
  says is missing, done at the test level.
- Test `test_o3_finding2_hardening_recursive_verify_returns_a_verdict`:
  `synthesize_hardening` returns a verdict (`verified_candidate`
  on the fixture) and every hardening iteration's verification
  is a verdict (`holds_within_bounds` / `violation_found` /
  `unknown` / `required_operations_*`) — the recursive verify
  ran on the proposed snapshot and returned a verdict, so the
  snapshot was well-formed.
- **Decision.** `apply_controls` is a pure function that returns
  a deepcopy of the input snapshot with only control-related
  fields changed, so the proposed snapshot is well-formed by
  construction; the recursive verify would raise on a malformed
  one rather than returning a wrong verdict. No in-engine
  assertion is needed. Considered and declined: an assertion
  inside the engine would move the pin (recoverability.py is
  pinned) for an exception that is already loud — a re-pin for
  no change in failure mode.

## Finding 4 — requalification does not validate stored scenarios before build_transition_system

**What it is.** The recrosscheck branch of `execute_rerun`
(requalification.py) builds transition systems from scenarios
without validating them first.

**Correction to the table.** The scenarios are not stored and
reloaded: `fetch_rerun_inputs` regenerates them from
`generated_scenarios()` (the generator in
`external_recovery_model.py`, SHA-256-pinned in the crosscheck
records — O2-P3), and each scenario is validated by
`RecoveryScenario.__post_init__` at construction, before
`build_transition_system` is ever called. The "stored scenarios"
in the table's wording were the generator's output, not a
separate stored copy.

**What closes it: test + recorded decision.**

- Test `test_o3_finding4_malformed_scenario_raises_before_any_verdict`:
  constructing a `RecoveryScenario` with an invalid deadline
  (0) or an unsupported outcome raises `ValueError` at
  construction — the shape validation fires before any verdict
  is computed.
- Test `test_o3_finding4_non_scenario_input_cannot_produce_a_verdict`:
  passing a plain dict as a scenario raises inside the
  recrosscheck branch (no try/except there, and the caller
  `run_p8_requalification` does not catch `execute_rerun`'s
  exceptions either) — the run fails, it never returns a
  verdict for it.
- Test `test_o3_finding4_valid_scenario_returns_a_verdict`
  (positive control): a valid generated scenario returns a
  verdict dict (`matched` / `mismatched` / `unknown`).
- **Decision.** A malformed scenario fails the run (an
  exception) rather than producing a wrong verdict, and the
  scenarios' provenance (the pinned generator) bounds the risk
  of one appearing at all. No extra validation layer in
  requalification is needed. Considered and declined: catching
  `ValueError` in the recrosscheck branch to report an "invalid
  scenario" verdict would be nicer error reporting, but it is a
  behaviour change (a new verdict value) for a case that
  already fails loudly — and it is not needed for correctness.

## Verification (verify-tree, Mac files as of HEAD 7cce5b0)

- **133 tests passed** (was 126): 7 refinement-scope, 1 app-pin,
  7 obligations, 105 model tests (102 extended + 3
  recovery-properties), 6 z3-encoding, **7 O3-findings**.
- Validators re-run: **42/42 + 33/33 matched**.
- Both manifests check `current` with the T2 pin
  (`9c818f48…`). No pin changed in this task.
- Closure: **0 violations, 0 unresolvable, 0 exclusions used**
  (unchanged from the T2 pin).

## What this closes, and what is left

- **O3 is now closed on its own terms:** the per-caller handoff
  table exists, the z3-encoding test passes, and all four
  findings are closed (3 by the T2 pin, 1/2/4 by the tests +
  decisions recorded here). What remains for O3 is MacBook's
  verification of the test file and the recorded decisions.
- **Gate 17 stays open.** What remains: O2's core
  (oracle⇒predicate implication — not dischargeable in the
  fragment), O2-P2's forced-timeout measurement, and R3's
  restatement. O1 is dischargeable on its own terms pending
  MacBook's verification of the two re-pins; O2-P3 is
  discharged (conditional on the one SHA256SUMS check); O3 is
  closed as above.
- **The obligations module docstring** still carries the old
  wrong Lemma 3 counting and still describes T2 as open. Both
  corrections are owed through MacBook verification — not
  edited here, per the brief.

## Deliverables (in this dir)

- `test_o3_findings.py` — 7 tests, intended Mac path
  `backend/tests/test_o3_findings.py`.
- `o3-findings-close-note.md` — this note.
- `handoff-table.md` — unchanged (the table as delivered; this
  note is the closure record for its findings).
