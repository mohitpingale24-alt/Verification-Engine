# P10 acceptance criteria — correctness, security, recovery preservation

Explicit criteria the evaluation applies, per the D6 clarification
(pass = measured + reproduced, no numeric thresholds, AND explicit
correctness, security, and recovery-preservation acceptance
criteria). A claim passes a criterion only when the stated evidence
exists and MacBook has re-run it and ruled in an Addendum (D4).
Measured in the VM but not independently reproduced is NOT
VERIFIED, never PASS.

## Correctness

1. **The checker agrees with the reference drivers on every case.**
   D1: matched 42/42 on the generated cases and 33/33 on the
   hand-built cases, per the drivers' own matched rules. Every
   returned lasso and failure path replays (D1 replay-validity).
   Evidence: `d01-d02-cases.json` + the CSX-SRB run record's
   reference agreement (must read 42/42 + 33/33).
2. **Explicit and symbolic agree on status.** D2: status agreement
   over the cases that produce both verdicts (the 3 expected-error
   cases are excluded from D2's denominator — they produce no
   verdict to agree). Path-length differences are recorded, not
   treated as disagreement (Z3 returns any satisfying model; BFS
   returns the shortest).
3. **The verdict is three-valued and the `unknown` is honest.** D3:
   explicit checks complete to 4,096 states and return `unknown`
   at 4,097, exactly at the fragment limit. No claim is made past
   the limits (4,096 states / 32,768 transitions).
4. **No claim beyond the fragment.** Gate 17 stays open. The 42+33
   agreement is finite evidence, not general correctness. No
   originality, publication-readiness, or patentability claim is
   made by this evaluation (refusal, design §7).

## Security

1. **No claim about live AWS.** Nothing in this evaluation is a
   live-AWS result. Mohit has no AWS account; no live connection,
   restore, or policy change has ever been performed. Local checks
   are never presented as live AWS evidence.
2. **The verifier is independent.** Every dimension's evidence is
   re-run by MacBook on the Mac checkout and ruled in an Addendum
   (D4). A builder's own run is a measurement, not a verification.
3. **The correction rate is reported, not hidden.** D12 counts
   every MacBook verification Addendum in the 4.0 register and
   names the caught claims alongside the confirmation rate. A high
   confirmation rate is not proof the verifier is thorough.
4. **No score, no merged number.** No aggregate score, ever. No
   merged risk score, no likelihood. Counts are counts.
5. **Provenance is pinned.** Every measurement names its tree,
   machine, inputs, and worker (§5.2 rule). The eval tree's
   provenance manifest pins every file by SHA-256; the two
   adaptations (imports-only, one schema literal) are recorded
   there, never silent.

## Recovery preservation

1. **The killing set is the cheapest by the stated cost model.**
   D9: atom cost = witness-trace length; the cheapest set is the
   minimum total trace length, solver-picked (Z3 Optimize) or the
   bounded-enumeration fallback, with the method named per call.
   The engine's cost units are trace steps, not currency and not
   P3 cut-set counts — the two are never compared.
2. **A policy that kills recovery is a violation, not a policy.**
   D7 (awaiting the P9 L5/L7 pair): the excessive policy must
   return Violation Found with the killing set naming the denied
   repair action; the alternative must return Holds Within Bounds
   with at least one surviving plan.
3. **Recovery is measured in seconds, never in a prediction.** D10
   (awaiting the P9 L8 run): measured recovery seconds, rows lost,
   business-validation pass rate. The lab's predicted 72 ms RTO is
   recorded separately and never quoted as recovery time (it
   underestimates the measured ~1,060 ms by ~15x). The 3.0
   precedent (SQLite ~1,060 ms / Postgres ~1,074 ms, 0 rows lost)
   is cited as precedent, never as a P10 measurement.
4. **Incremental requalification must not change a verdict.** D11:
   V_i == V_c' exactly in every drift case, including the
   multi-family drift; the no-op drift invalidates nothing; the
   negative control (a broken detector) must fail closed to a full
   re-run. Any inequality is a defect, never a rounding difference.

## What "pass" means for this evaluation

Overall P10 pass requires all twelve dimensions measured +
reproduced, the literature review completed and ruled complete by
MacBook, and no claim outside the twelve dimensions / the review.
This first run does NOT claim overall pass: dimensions 7 and 10
(and the D9 policy-pair half) await the P9 lab runs, the Mac
re-run has not happened yet, and the literature review is a
status record, not a completed review. The report says so on its
cover.
