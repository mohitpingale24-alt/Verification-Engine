# R3 conditional restatement — proposal for Mohit/MacBook to rule on

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. Proposal only — not a decision, not an edit.**
VM only, no Mac touch, no module, pin, or manifest changed.
MacBook verifies before anything lands.

This proposes the conditional restatement of R3's liveness claim
(the Gate 17 analysis's path (a)). It does not decide it. Mohit
and MacBook rule on it; until they do, any use of "guaranteed
eventual recovery" in a report is a mislabel, and the
claim-scope strings in the output ("not a live restore
guarantee") are the honest wording.

## 1. The original claim, quoted so the change is checkable

From the Gate 17 analysis (§3, R3 — "guaranteed eventual
recovery" is not a liveness guarantee; status: the claim as
stated is not dischargeable in this fragment):

> "The timed / common-recovery game's win is bounded,
> universal, and observed — conditional on the profile's
> declared `restore_outcomes` / `validation_outcomes`. A
> declared `FAILED` outcome refutes the strategy, so a win
> proves the workflow wins *given* the declared outcomes; it
> establishes nothing about which outcomes the cloud will
> actually produce. Separately, plan feasibility in Mode A /
> 2.0 assumes restore completion (`WaitForRestoreCompletion`
> "assumes completion under declared dependencies"). There is
> no fairness assumption (nonterminal cycles are excluded by
> finite rank, not by fairness), no retries, no session
> renewal. The temporal fragment the design doc defines (§B:
> `EF` / `AF` / `AG` over finite explicit systems, no nested
> operators, no until, no fairness, no real-time, `unknown` as
> a resource verdict) is a *safety-and-bounded-reachability*
> fragment, not a liveness logic — `AF goal` inside it means
> "every path reaches a goal within the explored bound", and
> the bound is a resource limit, not a deadline."

And the analysis's verdict on it:

> "**Verdict: not dischargeable in the current fragment** for
> the guarantee as stated. The concrete next step is path (a):
> record the conditional restatement as a decision, complete
> the P9 lab runs on the Mac (L10 fails on the Mac as written
> and L5/L7 need adaptation per the rebase plan — the lab
> evidence is not yet available), and close D8 with the
> independent replay."

The analysis's §6 item 7 (the discharge standard for R3) is:
"The liveness claim is restated conditionally (R3 path (a)),
the P9 lab runs complete on the Mac, and D8 (independent
replay) closes." None of the three is done yet.

## 2. The restated claim (proposed)

**Proposed wording:**

> "The recovery workflow wins over the declared outcome set
> within the declared bounds. For each scenario in the declared
> P9 scenario set, the timed / common-recovery game has a
> winning strategy given the profile's declared
> `restore_outcomes` / `validation_outcomes`, and the P9 lab
> executes that workflow against the disposable lab
> environment and records the measured recovery seconds. This
> is a claim about the lab, not the cloud: it establishes that
> recovery completes in the lab under the declared outcomes. It
> does not establish that the cloud will produce those
> outcomes, nor that recovery will complete in the cloud."

**What it now says:** the workflow wins *given* the declared
outcomes, within the declared bounds, and the lab measures
that win in seconds on a disposable environment. The game win
and the lab runs together establish the conditional claim.

**What it no longer claims:**

- No "guaranteed eventual recovery" — no unconditional
  eventuality. The word "guaranteed" is retired for this claim.
- No claim about which outcomes the cloud will actually
  produce. Outcomes are declared, not observed.
- No claim about recovery in the cloud. The lab is local
  (SQLite/Postgres payments workload); it discharges
  "recovers in the lab", not "recovers in the cloud".
- No fairness, no retries, no session renewal — none exists
  in the fragment, and the restatement does not invent them.
- No real-time deadline. The bound is a resource limit
  (4,096 states / 32,768 transitions, declared
  `timeout_seconds`), not a deadline.

## 3. Why the original form fails as a liveness guarantee

Four independent reasons, any one of which is enough:

1. **The win is conditional on declared outcomes.** A
   declared `FAILED` outcome refutes the strategy, so a win
   proves the workflow wins *given* the declared outcomes. It
   establishes nothing about which outcomes the cloud will
   actually produce. A guarantee about the cloud would need
   provider outcome observations (measured restore outcomes
   from real executions) — none exists in the fragment, and
   adding it is the analysis's path (b), a scope change, not
   this restatement.
2. **Restore completion is assumed, not established.** Plan
   feasibility in Mode A / 2.0 assumes restore completion
   (`WaitForRestoreCompletion` "assumes completion under
   declared dependencies"). An assumption cannot carry a
   liveness guarantee.
3. **No fairness, no retries, no session renewal.** Nonterminal
   cycles are excluded by finite rank, not by fairness. A
   liveness claim ("eventually") needs a fairness assumption or
   a retry semantics with its own bounds and failure model;
   the fragment has neither.
4. **The temporal fragment is not a liveness logic.** §B's
   `EF` / `AF` / `AG` over finite explicit systems (no nested
   operators, no until, no fairness, no real-time, `unknown`
   as a resource verdict) is a safety-and-bounded-reachability
   fragment. `AF goal` inside it means "every path reaches a
   goal within the explored bound" — and the bound is a
   resource limit, not a deadline. Calling that "guaranteed
   eventual recovery" overstates what the fragment can say.

## 4. What evidence would support the restated form

Three pieces, in order. The first exists; the second and third
are still open.

**(a) The game win (exists).** The timed / common-recovery
game has a winning strategy over the declared outcome set
within the declared bounds (finite rank excludes nonterminal
cycles; the win is recorded by the game). This is the
conditional claim's "wins" half.

**(b) The P9 lab runs complete on the Mac (open).** The full
L1–L11 series runs on the Mac against the disposable lab
environment, and records, per scenario and adapter:

- L8 measured recovery seconds: data_deletion
  (protect=True / protect=False), compromised_app_identity,
  backup_integrity_failure, wrong_business_data — on SQLite
  and on Postgres (VM reference: data_deletion protect=True
  SQLite 0.0033 s / Postgres 1.409 s; compromised_app_identity
  protect=True Postgres 1.168 s, SQLite unsupported; the
  others blocked or recovery_failed — the Mac numbers are what
  will count, not these VM numbers).
- Rows lost: 0 (validation-derived, as in the 3.0 acceptance;
  the derivation's limit is recorded, not hidden).
- The full L1–L11 series verdict (`holds_within_bounds` in
  the VM run, 41.3 s) and duration.
- The predicted 72 ms RTO recorded separately and never quoted
  as the result.

Two preconditions before those runs count: L10 is fixed for the
Mac (it fails on the Mac as written) and L5/L7 are adapted,
per the rebase plan (the lab is schema 7 on the Mac; the
schema-6 conversion and the finding-reader fixes are the
known adaptations). Until then the lab evidence is not yet
available.

**(c) D8 independent replay closes (open).** MacBook or
another agent re-runs the frozen inputs on another machine
and the verdict sets agree with the first run's. L11 alone
does NOT satisfy D8: L11 re-runs correlation and the L3
checker on the same frozen inputs in the same process and
compares verdict sets — it demonstrates the D8 procedure
only. D8 is satisfied only by a second agent on another
machine re-running the same frozen inputs.

## 5. What would falsify the restated claim

Any one of these falsifies it (the claim is checkable, not
vacuous):

- A lab run where a scenario's measured recovery fails
  (`recovery_failed`, or a declared `FAILED` outcome) — the
  workflow does not reach a declared recovery outcome in the
  lab.
- A lab run where rows are lost (`rows_lost > 0`).
- A lab run where a scenario's recovery exceeds the declared
  bound (`timeout_seconds`) — the bound is not a real bound.
- A D8 replay where the second agent's verdict set disagrees
  with the first run's.
- A game win that does not hold over the declared outcome set
  (a declared `FAILED` outcome refuting the strategy).
- A lab result cited as a cloud guarantee — that falsifies the
  claim's scope, not the measurement, and is a mislabel.

## 6. What this proposal does not decide

- Whether the conditional restatement is accepted as the R3
  claim (that is the decision Mohit/MacBook make). The
  alternative is the analysis's path (b): a genuinely new
  evidence obligation — provider outcome observations, a
  retry semantics, or a fairness assumption stated as a
  premise — each of which is new work outside the current
  fragment.
- The P9 lab runs and D8 are still open; this proposal does
  not complete them, and does not claim they are complete.
- Gate 17 stays open. What remains after this proposal is
  ruled on: O2's core (oracle⇒predicate), the P9 lab runs on
  the Mac, and D8.

## Deliverables (in this dir)

- `r3-conditional-restatement-proposal.md` — this note
  (proposal only).
