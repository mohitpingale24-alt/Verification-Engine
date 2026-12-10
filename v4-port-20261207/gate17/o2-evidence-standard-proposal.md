# O2 evidence standard — proposal for Mohit/MacBook to rule on

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. Proposal only — not a decision, not an edit.**
VM only, no Mac touch, no module, pin, or manifest changed.
MacBook verifies before anything lands.

This proposes the evidence standard for O2's core — the
implication from the repair oracle to the declared predicate.
It does not decide it. Mohit and MacBook rule on it; until they
do, O2's core stays open and Gate 17 stays open.

## 1. The O2 claim as it stands

**The claim:** when the repair oracle says a repair works, the
declared repair predicate actually holds — oracle output ⇒
declared predicate. Concretely: `Model.plan_recovery` constructs
a plan, `_minimum_cost_killing_set` computes the cheapest
killing set, `_replay` replays a witness, `_compose_witness`
composes it, and `verify_recoverability` returns a verdict — and
the claim is that those oracle outputs imply the declared
predicate (the repair is real, the witness is genuine, the
verdict is sound).

**What is already established (the premises pass):**

- **O2-P1 — the oracle call sites are pinned.** All five sites
  (`Model.plan_recovery`, `_minimum_cost_killing_set`, `_replay`,
  `_compose_witness`, `verify_recoverability`) are in the
  extended table. Pinning a call site says the site did not
  change; it says nothing about what the oracle proves.
- **O2-P2 — the solver timeout is present in the pinned solver
  call** (`optimizer.set(timeout=timeout_ms)` in
  `_minimum_cost_killing_set`), and it has now been measured
  (o2p2-timeout-measurement.md): the guard trips (20/20 forced
  runs returned the fallback, never a hang, never a wrong
  answer) and the verdict is honest — but z3's timeout is a
  soft hint, not a hard bound. Whether that is sufficient for
  O2-P2 is a separate decision for Mohit/MacBook; this proposal
  does not settle it.
- **O2-P3 — both crosscheck manifests check current**
  (discharged, conditional on MacBook verifying the one-line
  SHA256SUMS addition against the live Mac file). The records
  were re-run 42/42 + 33/33.

**What is not established:** the implication itself. The
theorem doc says so explicitly (§8, R2 row): "The implication
from that oracle to the declared repair predicate is a separate
premise." The analysis's verdict on it:

> "**Verdict: not dischargeable in the current fragment.**"

## 2. Why no check in the fragment can establish it

Three reasons, each sufficient on its own:

1. **The implication is a proof premise, not a checkable
   property.** A check in the fragment can compare two
   implementations against each other (finite agreement), check
   that code did not change (pins), check that calls stay
   inside the fragment (closure), check that records are
   current (manifests), or check that a solver agrees with
   brute force on small cases (the z3-encoding test). None of
   those is a proof that an oracle's output implies a
   predicate. Proving it would require a proof about the
   oracle's semantics — the solver's correctness, the plan
   construction's soundness, the replay's fidelity — and that
   proof does not exist in the fragment.
2. **The fragment's checks are all finite or syntactic.**
   The 42-case property crosscheck and the 33-case extended
   crosscheck compare the model against the implementation on
   finite case sets — agreement, not proof. The z3-encoding
   test (O3-P2, 6 tests) proves the solver agrees with brute
   force on small hitting-set families — but only for the
   hitting-set computation, on small cases; it does not cover
   plan construction, witness replay, or the transfer from
   oracle output to predicate. A finite case set cannot
   establish a universal implication.
3. **The two implementations could share a misunderstanding.**
   Agreement between two implementations written from the same
   understanding proves they agree, not that the understanding
   is right. If both share the same wrong reading of the
   predicate, they agree and are both wrong. Only a proof — or
   a genuinely independent implementation written from the
   specification alone — can break that symmetry, and even the
   latter is still finite agreement, not proof.

## 3. The §6 discharge standard, quoted so the options are checkable

From the Gate 17 analysis (§6, "The discharge standard — what
would have to be true for Gate 17 to close"):

> "Gate 17 closes when **all** of the following hold, or when a
> recorded decision accepts a stated subset as the standard"

Item 6 of that standard is the O2 item:

> "6. The independent 2.0 reference checker exists and agrees
> with `verify_recoverability` on its case set (audit §7 item
> 4) — or a decision is recorded that finite agreement without
> it is the accepted standard for O2."

So the analysis already names the two candidate standards. This
proposal spells out what each one is, what it does and does not
prove, and what accepting it requires. A third option — accept
neither, and keep O2 open — is the status quo if no decision is
recorded.

## 4. The candidate standards

### Standard A — Independent 2.0 reference checker (the closest evidence)

**What it is:** an independent implementation of plan
construction, hitting-set computation, and witness replay,
compared case-by-case against `verify_recoverability` (audit
§7 item 4; analysis §8 item 7). The analysis calls it "the
largest item on this list; the same pattern the project already
has for every older layer." "Independent" here means a second
implementation, written from the specification — not a re-run
of the same code. (That is different from D8's independent
replay in the P9 lab, which is a second *run* of the same
implementation on frozen inputs.)

**What it does:** gives finite agreement between two
independent implementations on a case set. If the reference
checker and `verify_recoverability` agree on every case, that
is the strongest finite evidence available that the oracle's
output implies the predicate — the same evidence pattern the
project already has for every older layer.

**What it does NOT prove:** the implication itself. Finite
agreement is not a proof. Two implementations agreeing on N
cases does not prove the oracle's output implies the predicate
for all inputs; both could share a misunderstanding, and the
case set is finite. After this work, the honest statement is
still "the implication is supported by independent agreement
on N cases" — and closing Gate 17 on it would be a decision
to accept that standard, not a discharge by proof.

**What accepting it requires:**

- **Who decides:** Mohit, with MacBook verifying the
  reference checker (its implementation, its case set, and its
  agreement counts) before anything counts as landed.
- **What record it leaves:** the reference checker itself
  (independent implementation + case set + per-case agreement
  counts, recorded in the work dir and landed on the Mac), and
  a recorded decision in the analysis §6 item 6 naming
  Standard A, the case-set size N, and the exact claim it
  supports ("supported by independent agreement on N cases").
- **What it would no longer claim:** the implication is no
  longer claimed as proved or "discharged by proof". The word
  "proved" is retired for O2. Any report must say "supported
  by independent agreement on N cases", not "proved".
- **Cost:** the largest item on the §8 list — a new,
  independent implementation of three components, plus a case
  set and a comparison harness. It is real work, not a
  decision alone.

### Standard B — Finite agreement without the reference checker

**What it is:** accept the finite agreement the project
already has as the standard for O2 — the 42-case property
crosscheck + the 33-case extended crosscheck (both re-run
42/42 + 33/33 over the Mac files) + the 6-case z3-encoding
test (solver == brute force on small hitting-set families) +
the O3-findings loud-failure tests (7 tests). No new
implementation is built.

**What it does:** the same evidence pattern as Standard A,
without the independence. It shows the model and the
implementation agree on 75 crosscheck cases, the solver
agrees with brute force on small families, and the known
failure modes fail loudly rather than returning a wrong
verdict.

**What it does NOT prove:** the implication itself — and, in
addition to Standard A's limit, it lacks independence. The
crosschecks compare the model against the implementation, but
both were written by the same team from the same
understanding; the z3-encoding test is independent of the
solver but only covers small hitting-set families, not plan
construction, witness replay, or the oracle⇒predicate
transfer. After this work, the honest statement is "the
implication is supported by finite agreement on N cases" —
weaker than Standard A's "independent agreement".

**What accepting it requires:**

- **Who decides:** Mohit, with MacBook verifying the case
  sets and agreement counts (42/42 + 33/33 + 6/6) before
  anything counts as landed.
- **What record it leaves:** a recorded decision in the
  analysis §6 item 6 naming Standard B, the case counts (42 +
  33 + 6 + 7), and the exact claim it supports ("supported by
  finite agreement on N cases"). No new code is built; the
  record is the decision plus the existing crosscheck records.
- **What it would no longer claim:** the implication is no
  longer claimed as proved. Any report must say "supported by
  finite agreement on N cases", not "proved" — and must not
  call it "independent agreement", because the crosschecks are
  not independent implementations.
- **Cost:** a decision alone — no new build. This is the
  cheapest standard, and the weakest.

### Standard C — Accept neither; keep O2 open

**What it is:** decline to accept a finite standard for O2.
Gate 17 stays open on O2's core until a proof exists (or
until new work of the analysis's path (b) kind — a formal
proof of the implication, or a verified solver — is done).

**What it does:** keeps the claim honest by refusing to
downgrade it. The implication stays a stated premise, and no
report claims it is established.

**What it does NOT do:** it does not close Gate 17, and it
does not give the project a usable O2 claim. It is the status
quo if no decision is recorded.

**What accepting it requires:**

- **Who decides:** Mohit (a recorded decision to keep O2
  open is itself a decision — silence is not a record).
- **What record it leaves:** a recorded decision in the
  analysis §6 item 6 naming Standard C and the reason
  (neither finite standard is accepted).
- **What it would no longer claim:** nothing changes — the
  implication is still a stated premise, and reports must
  keep saying so.

## 5. What this proposal does not decide

- Which standard is accepted (A, B, or C). That is the
  decision Mohit/MacBook make.
- O2-P2's sufficiency question (whether the soft z3 timeout
  is sufficient) — a separate decision, already flagged in the
  O2-P2 measurement note. Accepting an O2 standard does not
  settle O2-P2, and settling O2-P2 does not settle O2's core.
- The R3 conditional restatement (a separate proposal,
  awaiting the same ruling).
- Gate 17 stays open. What remains after this proposal is
  ruled on: whichever standard is chosen must be built or
  recorded (A: build the reference checker; B: record the
  decision; C: record the decision to keep O2 open), plus the
  P9 lab runs on the Mac, D8, and the R3 ruling.

## Deliverables (in this dir)

- `o2-evidence-standard-proposal.md` — this note
  (proposal only).
