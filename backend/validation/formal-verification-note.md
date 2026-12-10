# Task 5 — independent formal property verification: gap analysis + build

Work dir: `~/workspace/v4-work/p4-extend/gate17-takeover/formal-verification/`.
VM only, no Mac touch, no pinned file modified. All numbers below are
against the VM copy (`r2-obligations-mac/mac-backend/`, stale vs Mac
commit d905c69) — PROVISIONAL until re-run on fresh Mac files.

## Gap analysis (read, not assumed)

| # | Required | Status | Evidence |
|---|----------|--------|----------|
| (a) Approved CTL/LTL fragments | GAP | The §B.1 grammar existed only as prose in `p4-r2-r3-design.md`. No formula parser or validator existed; the API takes no formula at all (it always returns the fixed 5-field bundle). The checker implemented only 5 of the grammar's combinations. | `formal_verification.py` (82 lines, no formula input); `recovery_properties.py` (177 lines, 5 output fields) |
| (b) Invariant + deadlock verification | PARTIAL | Deadlock EXISTS: `non_goal_deadlocks` (`check_recovery_properties`), tested (`test_recovery_properties.py:20`, cases D1–D3). Invariant: only AG ¬failure existed (`avoids_failure`). AG φ for φ ∈ {goal, failure, deadlock} was missing. | Same files as (a) |
| (c) Counterexample generation + replay | EXISTS for the 5 old formulas | Lasso counterexamples (AF), shortest-path counterexamples (AG), bounded-failure paths; `replay_liveness_counterexample`, `replay_failure`; asserted in the 102 extended tests + 3 property tests. | `recovery_properties.py`, `test_extended_recovery_models.py` |
| (d) Verification certificates | GAP | `certificates.py` is strategy certificates only (`verify_strategy_certificate`, recovery strategies) — no formal-property certificate existed anywhere. | `validation/certificates.py` (29,055 B, read, not a formal cert) |
| (e) UNKNOWN on bound exceed | EXISTS | State limit / transition limit / symbolic transition limit / deadline / solver inconclusive; LIMITS cases T1–T5; `test_recovery_properties.py:21,49`. | `recovery_properties.py`, `extended_recovery_models.py` LIMITS |

Not built, deliberately: everything in §B.3 (nested operators,
until/release, past operators, fairness, real-time bounds,
probabilities, first-order predicates, infinite-state systems).
The parser rejects each with a named reason; none is silently
approximated.

## What was built (new files only)

- `formal_fragment.py` — formula parser for exactly the §B.1
  grammar (EF/AF/AG over goal/failure/not failure/deadlock,
  EF<=k failure k in 0..32) + full-fragment evaluator for all 13
  combinations under the §B.2 stuttering semantics, with the
  checker's limits and unknown conditions, and witness/lasso
  evidence for every verdict. EF<=k delegates to the existing
  `bounded_failure_check`.
- `formal_certificate.py` — certificate emitter + standalone
  verifier. A certificate records formula, model_id, system
  SHA-256, system summary, checker file pins, the full evaluation,
  the replay result, bounds, scope/fairness. The verifier never
  trusts the recorded verdict: it recomputes the system hash,
  re-runs the evaluator, compares verdict + evidence, and replays
  both the recorded and the recomputed evidence.
- `test_formal_fragment.py`, `test_formal_certificate.py` — tests
  (parser accept/reject, agreement with the checker on 42+33,
  hand-computed expectations for the 8 new formulas, tampered
  evidence must not replay, unknown on bound exceed, ValueError
  on invalid systems, certificate tamper cases, determinism).

## Verification numbers

- Fragment tests: **346 passed, 0 failed**
- Certificate tests: **370 passed, 0 failed**
- Existing suites re-run (no regression): **105 passed**
  (`test_recovery_properties.py` 3 + `test_extended_recovery_models.py` 102)
- Validators re-run: **42/42 + 33/33 matched**

## What this does NOT prove

Finite agreement and replay validity only — not general
correctness of the checker, the fragment evaluator, the 2.0
engine, or any correspondence with AWS. The evaluator agrees
with the existing checker on 75 finite cases; both could share a
misunderstanding. The certificate shows the checker returned this
verdict on this system and the evidence replays; nothing more.

## Integration remaining (not done here)

- No pinned declaration was touched (new files only), so no
  re-pin is owed by this work. Landing needs: MacBook verifies
  the two new modules + tests; the workbench gains a route for
  formula checks + certificate issue/verify (new API surface,
  not designed here); the 42/33 validators + 105 tests re-run on
  the fresh Mac files.
- The evaluator's AF lasso replay reuses `replay_liveness_counterexample`
  with the atom states as the goal set — the same replay the
  checker uses, not a second independent replay for the new
  formulas. A fully independent lasso replay for the new atoms
  would strengthen (c); it is not built here.
