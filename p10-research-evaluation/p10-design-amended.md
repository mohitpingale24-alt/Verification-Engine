# P10 — Research Evaluation: design (AMENDED AT BUILD TIME)

**Status:** design only, read-only, VM only. No code written, no
experiment run, no paper drafted, no Mac touch. Branch
`codex/cloudsentinel-v4`, commit `17524095`. MacBook verifies this
design before any build starts.

**Amendment 2026-12-07 (build time, MacBook Addendum 357 +
Mohit's decisions).** This copy is the design as the build
executes it. Three updates, no redesign: (1) §3.4 is rewritten —
CSX-SRB was found, accepted as the checkpoint starter (D1
decided), verified PASS (Addendum 355), landed (Hold 14) and run
on the Mac (42/42 + 33/33, pinned 093ce9bf…); the duplicated
"This design therefore:" bullet block is deleted (one copy
removed). (2) §8's prerequisite rows are updated — the P5
producer gap gating dimensions 7 and 9 is closed (Addendum 348,
landed Hold 10, suite 6,305 green), and the Formal Verification
workbench is verified from scratch (Addendum 345), so it is now
a verified benchmark, not an unverified one; the P9 lab row
remains open, correctly stated. (3) §9 records all nine
decisions as decided (Addendum 357 + Mohit's clarifications).
The original design file
(`~/workspace/v4-work/p10-research-evaluation-design/p10-research-evaluation-design.md`,
39,930 bytes) is untouched — this amended copy is the build's
working spec, and MacBook verifies the build against it.

**Sources read:** the 4.0 directive
(`~/workspace/v4-work/resume-4.0-20261207.md`, §15 — the P10
specification, quoted in §1); the P9 lab design
(`~/workspace/v4-work/p9-operational-lab-design/p9-operational-lab-design.md`
— P10 measures what P9 runs); the 3.0 final acceptance report
(`eri-final-acceptance-report/.src/final-acceptance-report.md` —
the binding rules, the verified record, the E-series chain, the
headline counts); the base-paper verification
(`research_notes/eri-base-papers-verification-20261121/report.md`)
and the citation pack
(`research_notes/eri-2.0-citation-pack-20261122.md`); the P4
remainder design (`~/workspace/v4-work/p4-extend/p4-r2-r3-design.md`
— the crosscheck records); the P8 monitoring design
(`~/workspace/v4-work/p8-monitoring/p8-design.md` — the
soundness experiment). Every number cited as measured is from
those records; every number still to be measured is marked as
such. **CSX-SRB was searched for, found, accepted, verified,
landed and run** (see the amended §3.4 and decided D1) — this
design defines it from the checkpoint starter, and does not
invent anything beyond it.

## §1 What P10 is

The directive (§15) specifies P10 in one paragraph and one list:

> Conduct the approved literature review and reproducible
> experiments. Evaluate: verification correctness; explicit
> versus symbolic verification; state-space scalability; graph
> scalability; solver runtime; memory consumption;
> recovery-constrained versus unconstrained containment;
> exposure reduction; remediation cost; recovery preservation;
> full versus incremental verification; independent verification
> accuracy. Use actual measured results. Do not claim
> originality, publication readiness or patentability without
> supporting research. Preserve the existing research
> foundation.

One sentence: **P10 is the evaluation that turns the system's
own measurements — the P9 lab's runs, the P4 crosschecks, the
P8 experiment, the 3.0 acceptance record — into stated claims
with stated limits, each claim reproducible by an independent
re-run.**

Two words do the most work:

- **Reproducible.** An experiment whose result depends on the
  machine, the agent, or the hour it ran is not evidence. P10's
  procedure (§5) is the E-series pattern: a runbook, a frozen
  tree, disposable copies with their own databases and ports,
  stages gated on the verifier's verdict, and per-claim
  attribution (worker, report, Addendum). A claim without that
  chain is an assertion, and P10 records it as one.
- **Approved.** The literature review is the *approved* review:
  its foundation is the verified base-paper hierarchy (§2.5),
  and its scope is decided before the review runs (open
  decision D2). A review that re-attributes the foundation —
  that calls Benabdelhafid the methodological base, or cites
  RRE as IEEE S&P — is not a review; it is an error, and P10
  must catch it, not commit it.

## §2 The claims under evaluation

Each of the directive's eleven dimensions is one claim (or a
small family of claims). The table states the claim precisely,
what it is measured against, and where the measurement comes
from. §4 defines the metric for each; §6 defines what counts
as a pass.

| # | Dimension | The claim, stated precisely | Measured by |
|---|---|---|---|
| 1 | Verification correctness | The checkers' verdicts agree with hand-computed expectations on the reference models, and the explicit and symbolic checkers agree on status. | P4 crosschecks: 42/42 + 33/33 matched; 38/38 symbolic checks matched; 102 tests. New cases carry hand-computed expectations (T6 rule) — never expectations copied from a checker run. |
| 2 | Explicit vs symbolic verification | Explicit (BFS / fixed-point) and symbolic (Z3) verification agree on status for every case, and differ on witness paths exactly where the design says they may (Z3 returns any satisfying model; BFS returns the shortest). | P4 §D.3: status agreement 100% on 42 + 33; path difference in 13 of 24 counterexample cases on the Mac records (10 on the VM rerun) — expected, not a defect. Wall times: 42-case ~5.2 s VM / 1.67–3.03 s Mac; 33-case 0.23 s. |
| 3 | State-space scalability | The checker's verdicts stay correct as the model grows, up to the fragment's limits (4,096 states / 32,768 transitions), and degrade to `unknown` (state / transition limit) past them — never to a weaker claim. | Models of increasing size, hand-built with hand-computed expectations; wall time and verdict recorded per size; the size at which `unknown` first appears recorded. (To be measured — no numbers exist yet.) |
| 4 | Graph scalability | The correlator, cut sets, and blast radius stay correct and bounded as the graph grows, up to the graph caps (2,000 nodes / 4,000 edges / 2 MiB; finding cap 500; cut-set `max_evaluations` 10,000; radius `max_members` 500). | Graphs of increasing size (seeded chains of increasing inventory size); wall time per function per size; the P8 index-build measurement (largest real chain 780 entries, ~19 ms build, 10,000 cap, 12.8× headroom) as the only existing point. (To be measured.) |
| 5 | Solver runtime | Each solver call completes inside its budget, and the total solver time per verification is recorded. | Z3 per-call times; the killing-set solver per-call cap 30,000 ms (P5); the R1 deadline-guarded call (`engine/recoverability.py:497-500`); the hardening solver's runtime. (To be measured per call; the caps are the design's existing constants.) |
| 6 | Memory consumption | Peak memory per computation is measured and recorded, on the machine that ran it. | Peak RSS per run (checker runs, correlator runs, full-suite runs), with the machine and the tmpfs limits stated (the /tmp 512M lesson: a full suite filled it to 100%; full runs point TMPDIR at /var/tmp). (To be measured.) |
| 7 | Recovery-constrained vs unconstrained containment | A containment policy synthesized with recovery plans as requirements (constrained) preserves recovery where an unconstrained policy does not — on the same chain, same findings. | The P9 L5/L7 pair: the excessive policy returns Violation Found (killing set names the denied repair action); the alternative returns Holds Within Bounds with ≥1 surviving plan. The comparison is the pair, not a score. |
| 8 | Exposure reduction | A policy (or a cut set) reduces the number of findings with evidence — counted, not scored. | Findings before/after (counterfactual before/after; cut-set elimination counts), each finding cited by its chain edges. No score, no ranking by likelihood. |
| 9 | Remediation cost | The cheapest killing set's cost, with the cost model stated; the number of edges/actions a remediation needs. | The engine's killing-set cost (solver-picked, cheapest-first). Note: no cost model exists for P3 cut sets — remediation cost is the engine's number, and the report must say which cost model it is. |
| 10 | Recovery preservation | Recovery genuinely works under containment — measured seconds, 0 rows lost, business validation passing across the failure scenarios. | P9 L8: measured recovery seconds (SQLite ~1,060 ms / Postgres ~1,074 ms, 3.0), 0 rows lost, business-validation pass rate per scenario. The predicted 72 ms RTO is recorded separately and never quoted as recovery time. |
| 11 | Full vs incremental verification | Incremental requalification produces exactly the verdict set a complete re-run produces on the same inputs, and is faster by a measured ratio — reported with the change-set and affected-set sizes. | The P8 §8.3 experiment: V_i == V_c' exactly; T_i / T_c reported with change-set + affected-set sizes; the multi-family and no-op drift cases. A speedup number without those sizes is meaningless. |
| 12 | Independent verification accuracy | The independent verifier confirms the builders' claims — and catches the ones it cannot confirm. | The Addenda record: the fraction of builder claims confirmed without correction, and the correction rate (the caught claims: the "5,941 passed" figure with no run log; the P1 verification claim that existed only as a doc assertion). Measured from the record, not estimated. |

**Dimension 12 is the evaluation evaluating itself.** P10's own
claims go through the same independent verification as every
other claim in this programme: a second agent (MacBook, as
verifier) re-runs or re-reads each measurement and rules on it
in an Addendum. A P10 report without a verification Addendum
is a draft, not an evaluation.

## §3 Benchmarks — what each claim is measured against

A measurement without a benchmark is a number without a
meaning. P10's benchmarks are the records that already exist,
plus the datasets it still needs (named, not invented).

### 3.1 The 3.0 acceptance record (the baseline)

The final acceptance report (21 pp., SHA-256
`891067d1ffd5e00073455453e3e956d7ecf077d2a50b3cedccc30a7fbdbadc38`,
package `eri-package-20261205-r6.zip`, 1,047 files, verified
1,047/1,047 on the Mac, commit `508b047`) is the baseline every
4.0 measurement is compared against. Its headline counts:

- Backend suite 5,939 passed / 28 skipped / 0 errors (6
  environmental, green on re-run). Frontend 124/124. Security
  gates 1,002 passed. PG lab 19/19, acceptance script 12/12.
  OSV live 10 findings, B8 10/10. Browser sweep 648/648, axe
  96 pages / 0 violations. Register 13/13. Recovery SQLite
  67/67. Security review ACCEPT, Bandit 0 HIGH / 15 MEDIUM /
  40 LOW.

The 4.0 VM baseline (2026-12-06) is the second baseline: 5,457
passed / 29 skipped / 29 failed / 460 errors of 5,975 — all
489 classified, none an app defect; frontend 124/124. (The
claimed "5,941 passed" had no run log and is NOT the real
baseline — P10 cites the measured run, and records the
uncorroborated claim as a caught error, dimension 12.) **The
live baseline is now the Mac head `7cce5b0`: 6,298 passed / 0
failed / 34 skipped** (the Mac-side worker landed 8 further
commits during/after the 2026-12-07 stop; MacBook's
post-landing audit is in progress and replaces VM-version
verifications). P10's re-measurement (§10) is judged against
the head it runs on, and the head is named in every run
record — a number without its head is not a baseline.

### 3.2 The E-series chain (the reproducibility precedent)

E01–E12 ran the end-to-end workflow on the frozen
`qual-final4/` tree, each stage on its own disposable stage
copy + disposable SQLite DB + own port (E01 8110 → E12 8121),
each stage starting only when the previous closed on GPT 2's
verdict, with honest dispositions throughout (PASS only for
genuinely executed operations; BLOCKED / NOT VERIFIED never
PASS). Final chain state: 37 inventories / 8 contracts / 25
analyses / 74 jobs / 10 lab runs / 4 selections / 3
executions. E12 exported 50 files through the app's own routes
(all 200) and 47/47 independent checks passed. **This is the
pattern P10's reproducibility procedure (§5) follows** — it is
not a new invention, it is the programme's own proven
procedure, and P10's first experiment should reproduce an
E-series-style chain on the 4.0 tree before it measures
anything new.

### 3.3 The P4 and P8 records (the formal benchmarks)

- P4: the 42-case crosscheck (42/42 matched, explicit verdicts
  byte-identical to the preserved record, all 24 counterexample
  paths replay cleanly) and the 33-case extended crosscheck
  (33/33 matched, 38/38 symbolic checks matched, 0.23 s, with
  `checker_sha256` / `models_sha256` pins). The 102-test
  extended suite. The fingerprint pin
  `a8e60c15…` (state `conditional_review`, three obligations
  still open).
- P8: the soundness experiment (§8.3 — V_i == V_c'), the
  measured index build (largest real chain 780 entries, 10,000
  cap, 12.8× headroom, ~19 ms), the review replay timeout
  (2.0 s) and `max_states` (20,000).

### 3.4 CSX-SRB — FOUND, ACCEPTED, VERIFIED, LANDED, RUN (D1 decided)

**Amendment at build time (Addendum 357).** The section below
supersedes the original §3.4, which recorded CSX-SRB as not
found. It was found the same day: defined only in the untracked
Mac checkpoint `checkpoint-v4-operations.4rkBOS/` (evidence/
CSX-SRB.md + source/scripts/benchmark_csx_srb.py +
evidence/benchmark.json, with a run recorded at 42/42 + 33/33).
Mohit accepted the checkpoint starter as the definition (D1
decided, 2026-12-07 ~17:36 IST); MacBook verified the runner +
doc **PASS (Addendum 355)**; it landed via Hold 14 as
`scripts/benchmark_csx_srb.py` (SHA-256
`14c2553a2917ef79981fff92b8ef2caf7f475000b014e90a19edba72ef903de5`)
and `scripts/CSX-SRB.md` (SHA-256
`7bb3d8288a4e7c4162700539c2d0cfc22a207c8f23bced8c1fee5196d33a53af`);
it ran from the checkout root on the Mac with reference
agreement 42/42 + 33/33, and the new `csx-srb-results.json` is
pinned by SHA-256 `093ce9bf…`. The landing package (runner +
doc + reference JSON + SHA256SUMS + runbook) is at
`~/workspace/v4-work/csx-srb-landing/`. This is an update, not
a redesign: the benchmarks are now §3.1–§3.4, and the duplicated
"This design therefore:" bullet block from the original §3.4 is
deleted here (one copy removed).

**What CSX-SRB is.** A benchmark *runner*, not a stored
dataset: it generates its inputs at runtime, calls the two
reference drivers as subprocesses, and asserts nothing about
the app. SRB is never expanded. Its inputs are 42 generated
analytical recovery cases and 33 hand-built finite reference
models with expected verdicts; it measures bounded SMT and
explicit checks on generated transition systems, and
correlation over generated graphs. The graph control exercises
input scaling with an empty finding set. Its timings do not
measure populated exposure chains.

**What P10 measures against it.** Reference agreement (42/42 +
33/33) for dimensions 1–2; the state controls for dimension 3
(explicit checks complete to 4,096 states and `unknown` at
4,097; bounded-SMT counterexamples at 4/16/32); the graph
controls for dimension 4 (10–2,000 nodes, 0 exposures, median
times and tracemalloc peaks). The runner is the instrument for
those measurements; the P10 harness runs it and records its
output as a run record, the same as any other measurement.

**Its limits (from the doc and Addendum 355).** The graph
controls measure input scaling with an empty finding set, not
populated exposure chains. Memory figures are Python
`tracemalloc` allocations; they exclude native Z3 allocations.
Timing and memory measurements use separate runs. The 42+33
agreement is finite evidence, not general correctness. Timings
differ by machine (the VM is slower than the Mac) — a re-run is
compared on counts and structure, never byte-identical output.
Recovery-preservation comparisons, remediation cost,
full-versus-incremental comparisons, and a common workload
comparison against external libraries remain open in the
starter — P10 does not claim them from CSX-SRB.

**External inputs (referenced, not mirrored).** OSV supplies
package advisories; NVD provides CVE enrichment; CISA KEV
records catalog membership; FIRST publishes EPSS scores; MITRE
ATT&CK provides technique context. The benchmark package keeps
source references and qualification evidence without bulk
mirroring the feeds. PRISM, QComp and BEEM are reference models
under CC BY 4.0 (direct comparison requires matching model
semantics and bounds); SNAP and the Internet Topology Zoo are
candidates for structural scale tests. Neither establishes
application reachability, permissions or recovery.

**The extended runner (Beta) and the dataset (Alpha).** The
extended runner was verified **PASS (Addendum 358)** and landed
on the Mac. It extends the base runner: identity 1→1, network
radius exactly 6 members, exposure 1/3/10 with 0 instance, policy
Stage 1 picks the cheapest plan-preserving control,
requalification incremental == complete at 100/1,000/5,000; the
manifest checks current and goes stale on tamper. It defers to
the base runner's verification for the shared parts. Alpha's
dataset side (`csx-srb-dataset-v1`, 2,532 records, manifest
`a488dacc50a49e21…`, SHA256SUMS 13/13) was verified **PASS
(Addendum 359)** and landed on the Mac (~18:23 IST) — so the
dataset is an available benchmark. This first run does not
measure against it yet: its scope is the runner (generated
models + graph controls) and the records that exist; measuring
the correlator/checker over the dataset's public records is a
follow-up run, not part of this one.

**The provenance rule stands.** A benchmark whose provenance
is unknown is not a benchmark. CSX-SRB's provenance is now
recorded (checkpoint, acceptance, verification, landing, Mac
run) — that is why it qualifies.

### 3.5 The literature review (the other half of P10)

The review's foundation is the verified base-paper hierarchy,
adopted and frozen in the citation pack:

| Paper | Role | Citation (as verified) |
|---|---|---|
| Chiu (2026) | Problem definition | "From Backup Restoration to Minimum Viable Factory…", Int. J. Critical Infrastructure Protection Vol. 54 (Scopus Q1); arXiv:2605.16167, DOI 10.48550/arXiv.2605.16167; journal DOI 10.1016/j.ijcip.2026.100882 |
| RRE — Zonouz et al. | Domain foundation | DSN 2009; IEEE TPDS 2014 (cite the 2014 journal version for Scopus-indexed reports — **never** IEEE S&P; that citation is wrong wherever it still appears) |
| VEREFOO — Bringhenti et al. | Methodological base | IEEE TDSC 2023; DOI 10.1109/TDSC.2022.3160293 (model → repair → verification → reconfiguration; MaxSMT synthesis; Z3 re-verification) |
| Benabdelhafid et al. (2026) | Supporting precedent only | HCPN security-pattern enforcement. **Do NOT cite a DOI for this paper until it is resolved from the PII** (the verification report's DOI caveat). Do NOT write "Benabdelhafid et al. (2026) is the methodological base" anywhere. |

The review's scope — which venues, which years, which
questions it answers, and how it treats the patent prior-art
scan (index-level, dependency-scoped requalification as the
recommended lead; repo stays Private until a provisional is
filed) — is open decision D2. What is not open: the hierarchy
above is preserved, not re-litigated, and the review's
citations are verified the way the base-paper verification
verified them (DOI / venue / Scopus checked, not copied from
a previous draft).

## §4 Metrics — the exact numbers, and what they do not mean

Each metric states its unit, how it is measured, and the
anti-metric next to it: the number that looks like an answer
and is not one.

| Dimension | Metric (unit) | How it is measured | What it does NOT mean |
|---|---|---|---|
| 1 Verification correctness | Match rate (matched / total cases); replay-validity rate (replayed / returned counterexamples) | The crosscheck runners (`validate_recovery_properties.py`, `validate_extended_recovery_models.py`) against the pinned checker + model hashes; new cases hand-computed first. | Finite evidence (42 + 33 cases) is not general correctness. A 100% match rate says nothing about any case not in the record. Gate 17 stays open. |
| 2 Explicit vs symbolic | Status agreement (%); path-agreement rate (%); wall time per case (s) | The same crosscheck records, split by checker leg; wall time per run, machine stated. | A path difference is not a disagreement (Z3 returns any satisfying model; BFS returns the shortest). Only status + replay-validity are evidence. |
| 3 State-space scalability | Verdict + wall time (s) per model size (states, transitions); the size at which `unknown` first appears | Hand-built models of increasing size (boundary, cyclic, deadlock, alternative-plans, conflicting-requirements, incomplete-evidence, limits — the extended suite's categories); each with hand-computed expectations. | A curve that stops at the fragment's limits (4,096 / 32,768) is a complete measurement, not a failure — the limits are part of the design. Extrapolation past the limits is forbidden. |
| 4 Graph scalability | Wall time (s) per function per graph size (nodes, edges); findings / cut sets / radius members per size | Seeded chains of increasing inventory size, run through the real `correlate_exposure` / `cut_sets` / `blast_radius`; sizes up to the caps. | A time without the graph size is meaningless; a time without the caps is unrepeatable. The P8 index-build point (780 entries, ~19 ms) is one point, not a curve. |
| 5 Solver runtime | Per-call wall time (ms); calls per verification; timeouts hit (count) | Timed Z3 calls in the killing-set solver and the hardening solver; the per-call cap 30,000 ms and the R1 deadline guard recorded alongside. | A fast solver is not a correct solver. Runtime is reported next to the verdict it produced, never alone. |
| 6 Memory consumption | Peak RSS (MiB) per computation, machine stated | Measured per run (e.g. `/usr/bin/time -v` or the runner's own accounting); the tmpfs limits stated. | A peak measured on the VM is not a peak on the Mac. Report both machines separately; never average them. |
| 7 Constrained vs unconstrained | The L5/L7 verdict pair (Violation Found / Holds Within Bounds); surviving plans (count); findings closed (count) | The P9 lab runs L5 and L7 on the same chain, same findings; the pair is the result. | The pair is not a score and not a ranking of policies. It says: on this chain, this pair of policies. Nothing more. |
| 8 Exposure reduction | Findings before / after (counts, each cited); findings eliminated by a cut set (count, with collateral stated) | Counterfactual before/after; cut-set `finding_ids` (target + collateral). | A count is not a risk reduction. No score, no likelihood, no "X% safer". |
| 9 Remediation cost | Cheapest killing-set cost (the engine's cost units, model stated); actions needed (count) | The engine's `_minimum_cost_killing_set` output, with the cost model named in the report. | The engine's cost is not the P3 cut set's cost — no cost model exists for cut sets. Do not compare the two numbers. |
| 10 Recovery preservation | Measured recovery seconds (s) per adapter per scenario; rows lost (count); business-validation pass rate (passed / total scenarios) | P9 L8 runs; measured seconds recorded per run; the prediction recorded separately. | The prediction (72 ms) is never the result. A pass rate across scenarios is not a guarantee for an unrun scenario. |
| 11 Full vs incremental | Verdict-set equality (boolean: V_i == V_c'); T_i / T_c (ratio, with change-set + affected-set sizes); preserved count | The P8 §8.3 experiment on the P9 lab chain: complete, drift, incremental, complete again; multi-family + no-op cases. | A ratio without the sizes is meaningless. Any inequality is a defect, never a rounding difference — and it disables incremental mode for that scope. |
| 12 Independent verification accuracy | Confirmation rate (confirmed / total builder claims); correction rate (caught / total); time-to-verdict (Addenda) | Counted from the Addenda record (MacBook's verdicts on builder claims), with each caught claim named. | A high confirmation rate is not proof the verifier is thorough — it may mean the builders stopped overclaiming. Report the caught claims alongside the rate. |

**No aggregate score.** P10 reports twelve measured
dimensions, not one number. A single "evaluation score"
would hide which claim failed and which machine it was
measured on. The report's summary is a table of the twelve,
each with its value, its machine, its run record, and its
limits — never a composite.

## §5 Reproducibility — the exact re-run procedure

P10's procedure is the E-series pattern, adapted from
acceptance to evaluation. It is a procedure, not a hope: every
step is checkable, and a step skipped is recorded as skipped.

### 5.1 The runbook

One runbook file (to be written at build time, following
`integrated/acceptance/e-series-runbook.md`, accepted in
Addendum 203): for each of the twelve dimensions, the exact
commands, the exact inputs (frozen tree + commit, seeded
chain, model files, graph fixtures), the exact outputs
expected (run records, manifests, exports), and the exact
verification step (who re-runs or re-reads it, and what
Addendum records the verdict). The runbook is itself
versioned: a change to the procedure is a new runbook version,
never a silent edit.

### 5.2 The frozen tree and the disposable copies

- **Frozen tree.** Each experiment runs on a stated frozen
  tree (commit + migration head + graph schema + fingerprint
  pin), the way E01–E12 ran on `qual-final4/` and the 3.0
  acceptance ran on `qual-final6/`. The tree is named in the
  run record; a measurement whose tree is unnamed is not a
  measurement.
- **Disposable copies.** Each experiment runs on its own
  disposable copy + its own disposable database + its own
  port (the E-series pattern: E01 8110 → E12 8121). A copy is
  created for the experiment and removed afterwards except
  for its run record. Two experiments never share a database,
  a port, or a chain.
- **Frozen inputs.** Inputs are frozen at run start and hashed
  (the P8 §6.4 / P9 §3.5 pattern: hash at queue time, verify
  at execution time). A run whose frozen inputs changed fails
  `unknown`; it does not re-read live state.

### 5.3 Per-claim attribution

Every claim in the evaluation report names: the dimension,
the worker (who ran it), the report (where the run record
lives), and the verifier's Addendum (who confirmed it). This
is the 3.0 report's §2 rule, adopted verbatim: "Nothing in
this document is asserted on the author's word alone." A
claim without those four is an assertion, and the report
labels it as one.

### 5.4 The independent re-run

Each measurement is re-run (or re-read, where re-running is
impossible — e.g. a wall time, which is re-measured, not
re-read) by an independent verifier: a second agent, or a
second machine, or both (open decision D4). The re-run
reproduces the verdict set exactly (ordering excluded); a
wall time is reproduced within its stated variance, not to
the millisecond — times are measurements, and the report
states the machine, the load, and the variance. A measurement
that does not reproduce is not reported as a result; it is
reported as a failed reproduction, with the difference named.

### 5.5 The artifacts

Every experiment leaves: the run record (P9 lab run row or
its evaluation equivalent, with steps + hashes + measured
times), the manifests (P8 §3: dependencies + hashes +
engine commit + fingerprint), the inputs (frozen, hashed),
the outputs (verdict sets, times, counts), and the export
(P9 §5.3: a portable package with its own manifest). The
artifacts are the evaluation — the report is a reader over
them. An artifact missing its manifest is `unknown`, never
evidence.

### 5.6 What reproducibility does NOT require

Reproducing a *verdict set* exactly; reproducing a *wall
time* within variance; reproducing a *count* exactly. It
does not require reproducing a symbolic witness path
(they are not canonical across machines — P4 §B.3: only
status + replay-validity are evidence), and it does not
require the same machine (the VM and the Mac are different
machines, and their times differ — 42-case 5.2 s vs 1.67 s —
and are reported separately).

## §6 What counts as a pass

**Per dimension.** A dimension passes when: the claim is
stated (§2); the metric is measured as §4 defines it (with
its unit, machine, and inputs recorded); the measurement is
reproduced by the independent re-run (§5.4); and the limits
are stated (§7). A dimension with a measured value but no
independent reproduction is NOT VERIFIED, never PASS. A
dimension whose measurement disagrees with the independent
re-run is FAILED until the disagreement is explained and
fixed (the P8 §8.2 rule: a disagreement is a defect, never a
rounding difference).

**Overall.** P10 passes when all twelve dimensions pass, and
the literature review is complete and verified against the
hierarchy (§3.5), and the report contains no claim outside
the twelve dimensions and the review. A report that measures
eleven dimensions and asserts the twelfth is not a pass — it
is an eleven-twelfths report, and it says so on its cover.

**Pass is not a grade.** P10's pass means "measured,
reproduced, and honestly limited". It does not mean "good":
a dimension can pass with a poor value (a slow solver, a
large memory peak, a small speedup) — the value is the
result, and a poor value honestly reported is a pass. A good
value dishonestly reported is a fail. The evaluation's job
is truth, not praise.

## §7 What P10 explicitly refuses to claim

| Refused | Why |
|---|---|
| Originality | No originality claim without supporting research (the directive). The patent direction is index-level only; dependency-scoped requalification is the *recommended lead*, not an established novelty. The repo stays Private until a provisional is filed. |
| Publication readiness | No publication-readiness claim without supporting research (the directive). A measured evaluation is not a publishable paper; the paper decision is Mohit's, and the review (D2) must say what is missing before it can be one. |
| Patentability | No patentability claim without supporting research (the directive). The prior-art scan is index-level, not a professional clearance search. |
| General correctness (of the checker, the engine, or any refinement obligation) | The 42 + 33 agreements are finite evidence inside closed fragments (P4 §A, §D). A 100% match rate says nothing about any case not in the record. Gate 17 remains open. |
| Any live AWS claim | Mohit has no AWS account; no live connection, restore, or policy change has ever been performed. Local checks are never presented as live AWS evidence (the 3.0 binding rule). |
| The predicted 72 ms RTO as recovery time | The lab's own measurement disproves it (~15× underestimate). Measured seconds only. |
| ML in verdicts, labels, or restore-time estimates | ML belongs only at the edges — intake conversion, hardening-search guidance, drift triage, branch ordering without pruning (the 3.0 report §1). An evaluation that lets ML touch a verdict is not an evaluation of this system. |
| A single aggregate "evaluation score" | Twelve measured dimensions, not one number (§4). A composite would hide which claim failed. |
| A claim against CSX-SRB outside its stated limits | D1 is decided and the runner is a verified benchmark (§3.4) — claims against it are permitted only inside its limits: generated finite models + graph controls, empty-finding-set graph controls, tracemalloc memory excluding native Z3, finite evidence not general correctness. The Alpha dataset side is unverified — no claim against it until MacBook verifies it. |
| A verdict from a wall time alone | A fast solver is not a correct solver; a slow checker is not a wrong one. Times are reported next to the verdicts they produced. |
| A claim whose tree, machine, or inputs are unnamed | An unnamed measurement is not a measurement (§5.2). |

## §8 Prerequisites — what must exist before P10 can run

| What P10 needs | Status (2026-12-07) |
|---|---|
| The P9 lab running (L1–L11 on at least one chain) | Designed, with MacBook for verification. P10 measures what P9 runs — until the lab runs, dimensions 7, 10, 11 have no measurements, only the 3.0 precedent. |
| The P4 crosscheck records (42 + 33) | Exist and reproduced (42/42, 33/33, 102 tests). Dimensions 1–3 can start from them. **Amendment:** the Formal Verification workbench landed on the Mac at head 7cce5b0 is now **verified from scratch (Addendum 345)** — it is a verified benchmark, not an unverified one, and P10's formal dimensions cover it as such. |
| The P8 soundness experiment (§8.3) | P8 is LANDED on the Mac at head 7cce5b0 (migration 0025); MacBook post-landing audit in progress. The experiment itself is P10 dimension 11's measurement, run on the P9 lab chain once it exists. |
| The 3.0 acceptance record as the baseline | Exists (report + package + Addenda). Dimensions 10 and 12 can start from it. The live baseline is the Mac head 7cce5b0: 6,298 passed / 0 failed / 34 skipped (§3.1). |
| The literature review's approval (D2) | The foundation (hierarchy) is verified and adopted; the review's scope is undecided. The review cannot start until D2 is answered. |
| CSX-SRB identified (D1) | **Decided.** Found in the Mac checkpoint, accepted by Mohit, verified PASS (Addendum 355), landed (Hold 14), run on the Mac (42/42 + 33/33, pinned 093ce9bf…). See the amended §3.4. |
| An independent verifier for the evaluation (D4) | The programme's verifier is MacBook (GPT 2); whether P10's verifier is MacBook, another chat, or a second machine is D4. Note: MacBook's post-landing audit is currently in progress on the new Mac head — it replaces VM-version verifications. |
| A seeded chain the evaluation can measure on | P9's first build task (the chain built by the app's writers). P10 reuses the P9 lab chain; it does not build its own. |
| P3 / P6 / SERVICE_IDENTITY landed (for dimensions 8, 4, 2) | All five P3 slices, P6 wiring (0024), and SERVICE_IDENTITY (0026) are LANDED on the Mac at head 7cce5b0. The Threat Intelligence page is landed. The P5 app-pin is landed, and the **P5 producer gap is CLOSED (Addendum 348, landed Hold 10, suite 6,305 green)** — dimensions 7 and 9 are no longer gated on it. Dimensions 7 and 9 still wait on the P9 lab runs (L5/L7) for the policy-pair measurement; the engine's killing-set cost (dimension 9's other half) is measurable now. |

## §9 Decisions — all decided (Addendum 357 + Mohit's clarifications)

**Amendment at build time.** The nine decisions below were
open when this design was written; Mohit has since decided all
of them, and MacBook recorded the rulings in Addendum 357. The
option text for each decision is kept as the record of what was
considered; the decided option is stated first in each case.

| Decision | Decided option |
|---|---|
| D1 CSX-SRB | Decided — the checkpoint starter is the definition (see §3.4). |
| D2 Review scope | (a) The hierarchy's neighbourhood, 2014–2026, MacBook rules it complete, PLUS earlier foundational literature where relevant. |
| D3 Primary benchmark | (a) The 3.0 acceptance record is primary, AND independent public benchmarks and CSX-SRB are retained alongside it as comparisons. |
| D4 Verifier | (a) MacBook re-runs and rules in Addenda. |
| D5 Reporting form | (a) A report in the 3.0 form. |
| D6 Thresholds | (a) Pass = measured + reproduced, no numeric thresholds, AND explicit correctness, security and recovery-preservation acceptance criteria; actual performance measurements reported without arbitrary performance thresholds. |
| D7 Machine | (c) Both Mac and VM, times reported separately, never averaged. |
| D8 Chain | (a) Reuse the P9 lab chain. |
| D9 ML-at-the-edges | (b) Exclude ML from the initial evaluation; ML never touches a verdict either way. |

**D1 — What is CSX-SRB? DECIDED.** Mohit accepted the
checkpoint starter as the definition (2026-12-07 ~17:36 IST);
MacBook verified it PASS (Addendum 355); it landed (Hold 14)
and ran on the Mac (42/42 + 33/33, pinned 093ce9bf…). See the
amended §3.4. The original open-decision text below is kept as
the record of the search that preceded the find. The handoff
asked P10 to evaluate against it "if you can find what it is".
It was not found in the directive, the research notes, the P9
design, the patent scan, the Scopus report, or the P4 audit,
and a full-workspace search returned no definition — only a
roadmap bullet and my own 2026-12-07 flag that it isn't defined
anywhere in my records. The pointer is already awaiting Mohit
(asked 2026-12-07); this is a pending answer, not a new
question, and it is not re-asked here. Options when it arrives: (a)
Mohit says what it is and where it lives (a dataset, a
benchmark suite, a name from another chat or a paper); (b) it
does not exist as a benchmark and P10 proceeds with §3.1–§3.3
only; (c) it is to be created (a new benchmark dataset built
for this programme — a separate design, not part of P10).
programme — a separate design, not part of P10). Consequence:
until this is answered, no P10 claim is evaluated against
CSX-SRB, and the evaluation's benchmarks are the records
that exist. If (a), the design is amended with CSX-SRB's
provenance before any claim is measured against it.

**D2 — The literature review's scope and approval. DECIDED: (a) the hierarchy's neighbourhood, 2014–2026, MacBook rules it complete, PLUS earlier foundational literature where relevant.** The
directive says "the approved literature review" — approved
by whom, and over what? Options: (a) the review covers the
base-paper hierarchy's neighbourhood (containment synthesis,
recovery verification, intrusion response) in the venues the
hierarchy already cites (IEEE TDSC / TPDS / DSN, IJ-CIP,
SECRYPT), 2014–2026; (b) a wider review (all cloud
containment + recovery literature, any venue, any year);
(c) a narrow review (only the papers the hierarchy cites, plus
the patent prior-art scan). Consequence: the scope decides
the review's size and its approval bar (who rules it complete).
The hierarchy itself is not in scope for re-litigation — it
is preserved.

**D3 — Which benchmarks are primary? DECIDED: (a) the 3.0 acceptance record is primary, AND independent public benchmarks and CSX-SRB are retained alongside as comparisons.** Options: (a) the 3.0
acceptance record is the primary benchmark and everything is
compared against it; (b) the P4/P8 records are primary for
the formal dimensions and the 3.0 record for the operational
ones; (c) the P9 lab chains are primary and the 3.0 record is
history. Consequence: the primary benchmark is the one a
regression is measured against. The design's position is that
(a) and (b) are the same in practice — the 3.0 record is the
only complete baseline that exists — but Mohit rules it.

**D4 — Who independently verifies P10? DECIDED: (a) MacBook re-runs and rules in Addenda.** Options: (a)
MacBook (GPT 2), as verifier, re-runs or re-reads each
measurement and rules in Addenda (the programme's existing
pattern); (b) a second agent re-runs the measurements while
MacBook rules on the report; (c) a second machine reproduces
the measurements (the Mac replays what the VM ran, or vice
versa) in addition to (a). Consequence: (a) is the weakest
independence available that still counts (the verifier reads
and re-runs, but on the same machinery); (c) is the strongest
but needs the lab to run on both machines (P9 D1). The
evaluation's confirmation rate (dimension 12) is measured
against whichever verifier is chosen, and the report states
which one was used.

**D5 — The evaluation's reporting form. DECIDED: (a) a report in the 3.0 form.** Options: (a) a
report in the 3.0 acceptance report's form (binding rules,
verified record, headline counts, limitations stated plainly,
ends with the all-done sign-off); (b) a paper draft (the 2.0
framing: "CloudSentinel-X 2.0: Verification of Cloud
Recoverability Under Compromised Administrative Authority");
(c) both — the report first, the paper draft from it.
Consequence: (b) is a publication step and triggers the
directive's "no publication readiness without supporting
research" rule — a draft is not a claim of readiness, and the
report must say what is missing before it can be one. (a) is
the smaller deliverable and the one the programme already
knows how to verify.

**D6 — Are there numeric pass thresholds, or is pass =
measured + reproduced? DECIDED: (a) pass = measured + reproduced, no numeric thresholds, AND explicit correctness, security and recovery-preservation acceptance criteria; actual performance measurements without arbitrary thresholds.** Options: (a) pass = measured +
reproduced + honestly limited (§6 — no numeric thresholds);
(b) numeric thresholds per dimension (e.g. status agreement
must be 100%, verdict-set equality must hold, recovery must
be < N seconds). Consequence: (b) turns the evaluation into
a gate, and a threshold missed is a fail even if the
measurement is honest. (a) keeps the evaluation honest
about poor values. The design's position is (a) — a poor
value honestly reported is a pass — but a threshold, if
Mohit wants one, must be named before the measurement runs,
never after it.

**D7 — Where does the evaluation run? DECIDED: (c) both Mac and VM, times reported separately, never averaged.** Options: (a) the VM
only; (b) the Mac only; (c) both, with times reported
separately per machine (never averaged). Consequence: wall
times and memory peaks are machine-specific (42-case 5.2 s
VM vs 1.67 s Mac), so (c) doubles the measurement work but
is the only option that reports both machines honestly. (a)
and (b) report one machine and state the other as
unmeasured.

**D8 — A new 4.0 E-series-style chain, or reuse the P9 lab
chain? DECIDED: (a) reuse the P9 lab chain.** Options: (a) P10 reuses the P9 lab chain (one chain,
one set of run records, measured by the lab and evaluated by
P10); (b) P10 runs its own E-series-style chain on the 4.0
tree (E01–E12's pattern, new stages, gated on the verifier's
verdicts). Consequence: (a) is smaller and keeps one source
of truth; (b) is the fuller evaluation and the longer build,
and it is the only option that reproduces the E-series
end-to-end workflow on the 4.0 tree. Either way the chain is
built by the app's writers, never hand-authored.

**D9 — ML-at-the-edges: is it evaluated? DECIDED: (b) exclude ML from the initial evaluation; ML never touches a verdict either way.** The system puts ML
only at the edges (intake conversion, hardening-search
guidance, drift triage, branch ordering without pruning).
Options: (a) P10 evaluates the edge uses (does guidance
actually shorten the search? does triage actually reduce the
change set?) with measured results; (b) P10 excludes ML
entirely (the edges are out of scope for this evaluation).
Consequence: (a) needs the ML edge components to exist in a
measurable form (they may not yet); (b) leaves a stated gap
in the evaluation. Either way ML never touches a verdict,
a label, or a restore-time estimate — that is not a decision,
it is the standing rule.

## §10 Verification bar for the build

The evaluation is itself a claim, so the build is verified
the way the system is verified:

- **The evaluation runs, end to end, on the P9 lab chain (or
  the D8 chain).** All twelve dimensions measured, each with
  its run record, manifest, machine, and inputs; the
  literature review complete and verified against the
  hierarchy; the report's cover states its limits. A dimension
  measured without a run record fails the build.
- **The 3.0 numbers reproduce where they should.** The
  evaluation's first run re-measures the 3.0 baseline claims
  that are re-measurable on the 4.0 tree (the crosschecks, the
  PG lab, the recovery suites) and reports agreement or the
  difference, named. A baseline claim that cannot be
  re-measured is recorded NOT VERIFIED, never carried forward
  as a pass.
- **The refusals are tested, not just stated.** The build's
  checks must assert the negative cases: no originality /
  publication / patentability claim appears in the report; no
  CSX-SRB claim appears until D1 is answered; no aggregate
  score appears; no wall time appears without its machine and
  its verdict; no claim appears without its worker / report /
  Addendum attribution.
- **Independent verification (dimension 12) is exercised
  during the build.** The verifier (per D4) re-runs or
  re-reads the measurements and rules in an Addendum. The
  build is not complete until that Addendum exists.
- **Typecheck / suite discipline, as usual.** The build's
  backend tests pass in the VM; any frontend (if D5 needs a
  reading surface) typechecks 0 errors. No new test is skipped
  without a recorded reason.

## §11 Files the build will deliver (sketch)

- `p10-evaluation-runbook.md` (new) — the §5.1 runbook:
  per-dimension commands, inputs, expected outputs, and the
  verification step. Versioned; a change is a new version.
- `backend/app/evaluation.py` (new, if the evaluation needs
  code at all) — the measurement harness: timed runs of the
  real functions (correlator, checkers, solver, requalification)
  with peak-RSS accounting, writing run records + manifests.
  If the measurements can be run from the existing runners
  (the crosscheck validators, the P9 lab jobs, pytest), no new
  module is written — the runbook cites the existing runners
  instead. New code is a last resort, not a default.
- `backend/tests/test_p10_evaluation.py` (new) — the §10 bar
  as tests: the twelve dimensions measured on the lab chain,
  the 3.0 baseline re-measurement, the refusal cases.
- `p10-evaluation-report.md` (new) — the report in the 3.0
  acceptance report's form (binding rules, verified record,
  headline counts, limitations stated plainly), or the paper
  draft if D5 says so.
- `verify/` — verification scaffolding only: the frozen tree
  reference, the seeded chain definition, the independent
  re-run record.
- Landing (not this design): the report lands in the ERI
  goal's files/ (next to the 3.0 acceptance report); the
  runbook and harness land on the Mac in landing order; the
  evaluation's first full run is on the machine D7 names.

YAYAYAY
