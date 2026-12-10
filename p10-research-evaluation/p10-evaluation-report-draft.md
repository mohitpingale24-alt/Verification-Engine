# P10 research evaluation — draft report

**Status:** DRAFT — this is a draft, not the final report, not a pass claim.
**Verdict: OVERALL P10: NOT CLAIMED.** Dimensions D7 and D10 await
the real second run against the verified / landed P9 lab; the D9
policy-pair half awaits the P5 proposals table; the literature
review is produced but MacBook has not yet ruled it complete.
Nothing in this draft is a pass claim for the evaluation as a whole.

**Built from:** the first run (Green Peas, VM only,
`run-20261207-vm1`, report
`p10-evaluation-report-run-20261207-vm1.md`, 32,773 B, sha256
`07ce454e…`); MacBook's Mac re-run of every dimension (Addendum
364, VERIFIED PASS); the P9-gated harness dry run (Green Peas,
`dry-run-20261207-vm1`, report `p9-gated-dry-run.md` — harness
evidence only, not P10 measurements); the D12 re-run (Green Peas,
`d12-rerun-20261207`, note `d12-rerun-20261207.md`); and the
literature review (Green Peas, `literature-review.md`, 867 lines,
43,301 B, sha256 `aa2e121c…`, 26 references).
**Design:** `p10-design-amended.md` (sha256 `3255ad0b3c859644`),
verified PASS (Addendum 357), all nine decisions decided.
**Acceptance criteria:** `acceptance-criteria.md` (sha256
`9fdcf8849f22f07d`).
**Harness:** `harness/` — ten checks, 10/10 passed on the first
run and again after the D4 wording correction and report
regeneration.

## Binding rules

- A claim is stated; its metric is measured with unit, machine,
  and inputs; it is independently reproduced; its limits are
  stated. Measured without independent reproduction is NOT
  VERIFIED, never PASS.
- Pass = measured + reproduced. No numeric thresholds.
- Mac and VM measurements are reported separately, never
  averaged. Times and peaks from one machine are never compared
  to the other machine's as if they were the same measurement.
- No aggregate score, ever. No merged risk score, no
  likelihood. Counts are counts.
- The predicted 72 ms RTO is never quoted as recovery time.
  Measured recovery is seconds, from a run.
- ML never touches a verdict, a label, or a restore-time
  estimate. ML is excluded from the initial evaluation (D9).
- A dimension marked AWAITING is awaiting, not a failure and not
  a pass. A dry-run number is a dry-run number, never a P10
  measurement.

## 1. What this evaluation is

P10 turns the system's own measurements — the P9 lab runs, the
P4 crosschecks, the P8 soundness experiment, the 3.0 acceptance
record — into stated claims with stated limits, each reproducible
by an independent re-run. Twelve dimensions (the directive's
eleven plus independent verification accuracy as dimension 12),
plus the literature review. Each dimension has a metric with a
unit, a method, and an anti-metric. The evaluation refuses
originality, publication readiness, patentability, general
correctness, live AWS, the 72 ms RTO as recovery time, ML in
verdicts, and aggregate scores.

**Baselines the measurements are compared against:** the 3.0
acceptance record (backend suite 5,939 passed, frontend 124/124,
1,002 security gates, PG lab 19/19, OSV live 10 findings, browser
sweep 648/648); the 4.0 VM baseline (5,457 passed / 29 skipped /
29 failed / 460 errors of 5,975 — all 489 classified, none an app
defect); and the live Mac head. The Mac re-run (Addendum 364) ran
on the Mac checkout's current files at the time; the
implementation register has since recorded HEAD `e91ee6d` (34
files). The measurements in this draft are judged against the
checkout as it stood at re-run time; a fresh full-suite figure at
the new head is owed, and no suite count in this draft is quoted
as the current Mac head's figure.

**Machines:** VM (Linux x86_64, Python 3.12.3, Z3 5.4.1) for the
first run and the dry run; Mac (Darwin arm64, Python 3.12.10, Z3
5.1.0) for the Mac re-run. Compare counts and structure across
machines, never bytes or times.

## 2. The verified record — how this draft's claims were earned

Nothing in this draft is asserted on the author's word alone.
Each item below names the worker, the report or record, and the
MacBook Addendum that verified it — or states plainly that
verification is still owed.

### 2.1 First run — VM only (Green Peas)

Run `run-20261207-vm1`, 2026-12-07. Eval tree: 35 files,
assembled by `harness/assemble_eval_tree.py` from their verified
sources (`eval-tree/provenance.json`), 2 adaptations (33-case
validator imports-only; P8 soundness test schema literal 6 → 7).
Harness checks 10/10. Report
`p10-evaluation-report-run-20261207-vm1.md` (32,773 B, sha256
`07ce454e…`). Dimensions measured (VM only): D0, D1, D2, D3, D4,
D5, D6, D8, D9 (partial), D11, D12. Awaiting: D7, D10. Failed:
none. Overall P10: NOT CLAIMED.

### 2.2 Mac re-run — every dimension reproduces (MacBook, Addendum 364)

MacBook re-ran every dimension on the Mac checkout's current
files (37-file eval tree assembled fresh from the Mac, CSX-SRB
runner hash `14c2553a…` confirmed). **VERIFIED PASS (Addendum
364, 2026-12-07 ~19:08 IST).** Every dimension reproduces: D0
42/42 + 33/33; D1 75/75, replay 93/93; D2 72/72; D3 complete to
4,096, `unknown` first at 4,097; D4 250 replicas = 2,000 nodes /
1,500 edges / 500 findings, exactly the cap; D5 same 3 demo
verdicts, 8 killing-set calls, all `z3_optimal`, 0 timeouts; D7
and D10 awaiting (correct); D8 before 2 release, after 2
instance, GHSA + PYSEC 4 size-1 cut sets each, all minimal; D9
partial, cheapest `[key:key-x]` cost 1; D11 pytest 6/6,
`V_i == V_c'` in every case, negative control fails closed; D12
35/46 (76.1%). Report + test harness 10/10.

Rulings: (a) VM numbers reproduce on the Mac — yes, every
dimension. (b) D12 35/46 reproduces; excluded 318/339/341/342
genuinely not in the register; the table stops at 360 and the
next D12 run should extend it. (c) The D8 level change (2
release → 2 instance, count stays 2) is correct slice-2
behaviour — removing the CONTAINS hop breaks release
attribution; findings re-level, never drop. (d) Sound basis for
the P10 report — yes, with overall pass correctly NOT claimed
(D7/D10 + the D9 policy-pair half await the P9 lab).

Two corrections recorded in the register, not a re-do: (1)
ruling (d) says the literature review is "not yet produced" —
it IS produced (867 lines, 26 references, verified on disk at
~18:57 IST); it was produced after MacBook's re-run tree was
assembled, so the statement is stale, not wrong at the time.
(2) The D12 extension target is now 39/50, not 38/49 —
Addendum 364 itself is a new PASS Addendum to add (361, 362,
363, 364). Both are carried in §3.12 and §4.

Notes from the re-run: the Mac's hardened `counterfactuals.py`
needed `relationships.py` + `database.py` in the tree (pure
imports, recorded in provenance) to load. The D3 peak RSS is
noisy run-to-run (11.5–26.4 MiB) — the deterministic criterion
(`unknown` at 4,097) is what reproduces.

### 2.3 P9-gated harness dry run (Green Peas)

Run `dry-run-20261207-vm1`, 2026-12-07. The lab is built but not
verified or landed, so this is a harness dry run, not a second
P10 run. Full P9 L1–L11 lab run once in a disposable copy of
the VM P9 build (byte-identical excluding `__pycache__`, own
sqlite DB, postgres on the local initdb backend — Docker absent),
verdict `holds_within_bounds`, lab run `70a855bd…`, export
`aa6dba05…`. Report `p9-gated-dry-run.md`; records in
`runs/dry-run-20261207-vm1/`; new code
`harness/run_lab_dry_run.py` + `harness/measure_d07_d10.py`.
One harness bug found and fixed by the dry run
(`measure_d07_d10.py` crashed on `__pycache__` in
`migrations/versions`, `IsADirectoryError` — now skips non-`.py`
files); one cosmetic fix applied (`common.py` `safe_metric()`
sanitises record filenames, verified by re-running the
measurement — D7/D10 values identical). The dry-run numbers are
reported in §3.7 and §3.10 under a "dry-run evidence" label and
nowhere else as measurements.

### 2.4 D12 re-run (Green Peas)

Run `d12-rerun-20261207`, 2026-12-07. The table extended
360 → 364 against the current register (sha256 `ca4cf003…`,
981 lines at read time). **Confirmation 39/50 (78.0%),
correction 11/50 (22.0%)**, excluded 318, 339, 341, 342. All
four new rows confirmed PASS (361 rename, 362 Microsegmentation,
363 Assessments fix, 364 P10 first run). Every claim in the
table re-checked (see §3.12). Note `d12-rerun-20261207.md`;
record `runs/d12-rerun-20261207/d12-independent-verification-accuracy.json`.
MacBook rules on this count in an Addendum (D4).

### 2.5 Literature review (Green Peas)

`literature-review.md` — 867 lines, 43,301 B, sha256 `aa2e121c…`,
26 references, all verified by web search against their
publisher / repository / bibliographic record before writing.
**Produced. Completeness awaiting MacBook's ruling** (D2: MacBook
rules the review complete). See §4.

## 3. Per-dimension record

Each dimension states its status, its headline value, its
method, its limits, and its verification. Full JSON records live
in `runs/run-20261207-vm1/` (first run), `runs/dry-run-20261207-vm1/`
(dry run), and `runs/d12-rerun-20261207/` (D12 re-run); this
draft reports headline numbers, not dumps.

### D0 — CSX-SRB benchmark run

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Reference agreement 42/42 + 33/33 on the VM, matching
the Mac reference exactly (42/42 + 33/33). Runner wall 11.385 s,
peak RSS 63.9 MiB (VM). State controls: explicit complete at 16 /
64 / 256 / 1,024 / 4,096 states, `unknown` at 4,097; bounded SMT
counterexample at 4 / 16 / 32 states. Graph controls (empty
finding set): 10 → 2,000 nodes, medians of 3 runs.

**Method:** `python -m scripts.benchmark_csx_srb`, run from the
eval-tree root with the dev venv python; the runner runs each
reference driver as a subprocess with `--timeout 60`, and
measures state/graph controls as medians of 3 runs with a
separate tracemalloc run.

**Limits:** Graph controls measure input scaling with an empty
finding set, not populated exposure chains. Memory is Python
tracemalloc only, excludes native Z3 allocations. The 42+33
agreement is finite evidence, not general correctness.

**Verification:** Mac re-run reproduces 42/42 + 33/33 (Addendum
364). Timings differ by machine, as expected (42-case runner
7.998 s VM vs 1.850 s Mac reference). Compare counts and
structure, never bytes or times.

### D1 — Verification correctness

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Match rate 75/75 (42/42 + 33/33); replay validity
93/93; wall total 8.951 s (VM).

**Method:** For each of the 42 generated cases and the 33
hand-built cases: run `check_recovery_properties` (explicit) and
`bounded_failure_check` (symbolic) with the case's own deadline;
compare against the case's analytical / hand-computed
expectation; replay every returned lasso and failure path.

**Limits:** Finite evidence (42 + 33 cases) is not general
correctness. A 100% match rate says nothing about any case not
in the record. Gate 17 stays open.

**Verification:** Mac re-run reproduces 75/75 and 93/93
(Addendum 364). The reference drivers' own matched counts must
equal this script's counts.

### D2 — Explicit vs symbolic verification

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Status agreement 72/72 (100.0%; denominator excludes
the 3 expected-error cases, which produce no verdict to agree).
Path length differs in 10 of 24 compared pairs. Median wall per
case 0.051167 s (42-case set), 0.003927 s (33-case set) (VM).

**Method:** Same runs as D1; compare explicit vs symbolic status
per case and replay every returned path.

**Limits:** A path difference is not a disagreement (Z3 returns
any satisfying model; BFS returns the shortest). Only status +
replay-validity are evidence. Prior record: path difference in
13 of 24 counterexample cases on the Mac records, 10 on the VM
re-run.

**Verification:** Mac re-run reproduces 72/72 (Addendum 364).

### D3 — State-space scalability

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Explicit complete to 4,096 states; `unknown` first at
4,097 states. Fragment limits 4,096 states / 32,768 transitions.
Bounded SMT counterexample at 4 / 16 / 32 states. Peak RSS at
4,096 states 15.48046875 MiB (VM).

**Method:** Chain models of increasing size through
`check_recovery_properties` (explicit) and
`bounded_failure_check` (bounded SMT), medians of 3 runs; peak
RSS measured in a separate process at 4,096 states.

**Limits:** The curve stops at the fragment's limits (4,096 /
32,768) by design; `unknown` past them is a resource verdict,
not a truth value. No extrapolation past the limits. Peak RSS is
noisy run-to-run on the Mac (11.5–26.4 MiB in the re-run) — the
deterministic criterion (`unknown` at 4,097) is what reproduces.

**Verification:** Mac re-run reproduces complete-to-4,096 /
unknown-at-4,097 (Addendum 364).

### D4 — Graph scalability

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Populated seeded chains, medians of 3. At 250
replicas: 2,000 nodes, 1,500 edges, 500 findings — exactly the
cap. Correlate 0.1065 s, cut_sets 0.7739 s, radius 0.0977 s at
250 replicas (VM, after the D4 re-run). CSX-SRB graph controls
are the empty-finding half. P8 index point cited, not
re-measured: largest real chain 780 entries, 139 results, cap
10,000, headroom 12.8×.

**Method:** Seeded chains of increasing size (1 / 10 / 50 / 100 /
250 replicas of the P7 fixture structure, distinct ids per
replica) through the real `correlate_exposure` / `cut_sets` /
`blast_radius`; medians of 3 runs per function per size.

**Limits:** The seeded chains are generated inputs, not
collected evidence; each replica contributes two findings (GHSA +
PYSEC), so the finding count grows linearly with size and reaches
exactly the 500 cap at 250 replicas. A time without the graph
size is meaningless; a time without the caps is unrepeatable.

**Verification:** Mac re-run reproduces 250 replicas = 2,000 /
1,500 / 500, exactly the cap (Addendum 364).

### D5 — Solver runtime

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Z3 bounded-failure calls 42; per-call median 51.113
ms, max 1,696.225 ms (VM). Explicit per-call median 0.081 ms,
max 3.074 ms. Killing-set calls 8, all `z3_optimal`, timeouts
hit 0, fallback calls 0. Hardening status `verified_candidate`,
total cost 4.0, selected controls `["protect-key:key-x"]`.
Budgets: killing-set per-call cap 30,000 ms; R1 deadline guard
`engine/recoverability.py:497-500`. Demo verdicts: trap
`violation_found`, safe `holds_within_bounds`, shared-role
`violation_found`.

**Method:** Per-call wall time for every Z3 bounded-failure call
(42 cases) and every killing-set solver call inside real
`verify_recoverability` / `harden_recoverability` runs on the
three demo inventories (timing wrapper around
`_minimum_cost_killing_set`).

**Limits:** A fast solver is not a correct solver. Runtime is
reported next to the verdict it produced, never alone. The
killing-set cap (30,000 ms) is the design's constant; no call
approached it in this run.

**Verification:** Mac re-run reproduces the same 3 demo verdicts,
8 killing-set calls, all `z3_optimal`, 0 timeouts (Addendum 364).

### D6 — Memory consumption

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Peak RSS (VM): 42-case validator 64.1 MiB, 33-case
validator 56.9 MiB, CSX-SRB runner 64.2 MiB,
`verify_recoverability` trap 58.9 MiB, D4 populated chains at
250 replicas 28.2 MiB.

**Method:** Peak RSS (`ru_maxrss`) per computation, each run in
its own process with a wrapper that waits for exactly one child,
so the peak belongs to that computation alone.

**Limits:** A peak measured on the VM is not a peak on the Mac.
Report both machines separately; never average them. The Mac
re-run reproduced the dimension (Addendum 364); its per-computation
peaks are in the Mac run record, not averaged here.

**Verification:** Mac re-run (Addendum 364).

### D7 — Recovery-constrained vs unconstrained containment

**Status:** AWAITING — the real second run against the verified /
landed P9 lab. Not a failure, not a pass.

**Value:** None as a P10 measurement. Precedent: none — the
L5/L7 pair has never been run as a P10 measurement.

**Method (decided):** The P9 L5/L7 pair on the same chain, same
findings: the excessive policy returns Violation Found (killing
set names the denied repair action); the alternative returns
Holds Within Bounds with >=1 surviving plan. The comparison is
the pair, not a score.

**Dry-run evidence (harness only — NOT a P10 measurement):**
the dry run (`dry-run-20261207-vm1`) ran the full P9 L1–L11 lab
once in a disposable copy of the VM P9 build and the D7
measurement code read the L5/L7 steps from the export. The code
works end to end: constrained policy
(`lab-excessive-deny-restore`, deny `backup:StartRestoreJob` for
the RecoveryRole) → Violation Found, killing set
`recovery_authority:rp-a`, `rp-b`, `rp-c`, step 0.129 s;
preserving policy (`lab-remove-pyyaml`, remove pyyaml 5.3.1,
close GHSA-8q59-q68h-6hv4) → Holds Within Bounds, 3 surviving
plans, 2 findings closed, step 0.008 s. These numbers are the
dry run's, on an unverified / unlanded lab; they are not P10
measurements and must not be quoted as such. The Mac re-run
(Addendum 364) correctly records D7 as awaiting.

**Limits:** Awaiting the P9 lab run. The lab is built but not
verified or landed; the Mac-specific issues from the rebase plan
(L5/L7 schema-6 conversion — the Mac's P5 is schema 7 — and the
L10 re-check) are out of scope for the dry run and unchanged by
it.

**Verification:** MacBook rules on the lab run in an Addendum
once it exists (D4).

### D8 — Exposure reduction

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Before: 2 release findings. After removing the
CONTAINS hop `e1`: 2 instance findings. The count stays 2 —
slice 2 re-levels findings, never drops them. GHSA cut sets 4,
PYSEC cut sets 4; all size 1, all eliminate + minimal, all
re-run matches `cut_sets`. Shared-edge cut sets eliminate the
other advisory's finding as collateral; advisory-specific edge
cut sets (`e2` for GHSA, `e3` for PYSEC) have no collateral.

**Method:** Counterfactual before/after on the real P7 fixture
graph (remove the CONTAINS hop `e1`); cut sets verified by
re-running `correlate_exposure` with exactly those edges
removed, minimality checked over proper subsets.

**Limits:** A count is not a risk reduction. No score, no
likelihood, no 'X% safer'. The finding count is over stored
evidence on one fixture graph. Any expectation of after=0 is
wrong — removing `e1` re-levels the findings, it does not
eliminate them.

**Verification:** Mac re-run reproduces before 2 release /
after 2 instance, 4 size-1 cut sets each, all minimal (Addendum
364, ruling (c) — the level change is correct slice-2
behaviour).

### D9 — Remediation cost

**Status:** PARTIAL — one half measured and reproduced; the
policy-pair half awaiting.

**Value (measured half):** Cost model: atom cost = witness-trace
length for that atom; cheapest set = minimum total trace length,
solver-picked (Z3 Optimize) or bounded-enumeration fallback.
Minimum killing set: trap `["key:key-x"]`, estimated cost 1,
method `z3_optimal`, composed witness verified true; shared-role
same; safe null. Killing-set counts: trap 1, safe 0, shared-role
3. Verdicts: trap `violation_found`, safe
`holds_within_bounds`, shared-role `violation_found`.

**Value (awaiting half):** Policy-pair comparison — awaiting.
It needs a persisted proposals table holding both policies (id,
cost, findings closed, fingerprint, status, provenance) so the
comparison reads costs from the table. The VM P9 build has no
proposals table (no `Proposal` model, no proposals migration)
and the lab run record carries no policy costs — verified by
search in the dry run, not assumed. The two lab policies both
carry cost 1 in the runner source, but a cost read from source
code is not a measurement and is not recorded as one.

**Method (measured half):** `verify_recoverability` on the three
demo inventories (trap / safe / shared-role) via the test file's
own fixture helpers; the minimum killing set read from the
result.

**Limits:** The engine's cost is not the P3 cut set's cost — no
cost model exists for cut sets. Do not compare the two numbers.
The policy-pair comparison is awaiting the lab + proposals
table; it is not a failure.

**Verification:** Mac re-run reproduces the measured half
(cheapest `[key:key-x]` cost 1, Addendum 364). The policy-pair
half awaits the lab + proposals table; MacBook rules on it in
an Addendum once it exists (D4).

### D10 — Recovery preservation

**Status:** AWAITING — the real second run against the verified /
landed P9 lab. Not a failure, not a pass.

**Value:** None as a P10 measurement. Precedent (3.0, cited as
precedent — not a P10 measurement): SQLite ~1,060 ms / Postgres
~1,074 ms, 0 rows lost, PG lab 19/19. Predicted RTO 72 ms
recorded separately, never quoted as recovery time
(underestimates ~15×).

**Method (decided):** P9 L8 runs: measured recovery seconds
(wall time from injection to validated restore), rows lost,
business-validation pass rate per scenario, on both adapters.

**Dry-run evidence (harness only — NOT a P10 measurement):**
the dry run ran L8 in a disposable copy of the VM P9 build and
the D10 measurement code read the step from the export. The code
works end to end: 3 recovered runs, rows lost 0, every expected
outcome matched the observed outcome, every recovered run passed
validation. `data_deletion` protect=True: sqlite 0.0044 s,
postgres 2.942 s; `compromised_app_identity` protect=True:
postgres 1.199 s, sqlite unsupported (no app role — the
adapter's honest report, not a recovery outcome);
`backup_integrity_failure`: blocked on both adapters;
`data_deletion` protect=False and `wrong_business_data`:
recovery_failed on both adapters. L8 step 60.354 s. Timing note:
this run's postgres numbers are slower than the P9 build notes'
run on the same VM (`data_deletion` postgres 2.942 s vs 1.409 s;
L8 60.4 s vs 41.1 s) — run-to-run / machine-load variation, not
a defect; the real second run must report its own times, never
average them with these. Rows lost is validation-derived, not
independently counted (the 3.0 acceptance measured 0 rows lost
the same way). Postgres ran on the local initdb backend, not
Docker; the container lifecycle is unqualified until Mac
acceptance. The Mac re-run (Addendum 364) correctly records D10
as awaiting.

**Limits:** Awaiting the P9 lab run. The lab is built but not
verified or landed.

**Verification:** MacBook rules on the lab run in an Addendum
once it exists (D4).

### D11 — Full vs incremental verification

**Status:** MEASURED (VM) + REPRODUCED (Mac, Addendum 364)

**Value:** Pytest exit 0, 6 passed in 0.25 s (VM). Per-case
equality `V_i == V_c'` in every drift case. Ratios with sizes:
S3 fixed-version 0.002, S3 edge invalidation 0.005, S6
fingerprint 0.693, multi-family 1.135; no-op drift is noise;
negative control fails closed to full re-run.

**Method:** Pytest on the P8 §8.3 soundness experiment in the
eval tree (the experiment's own assertions), plus a timing
driver calling the same helpers: `T_i` is `detect_changes` +
incremental requalification, `T_c` is complete verification on
the post-drift inputs, timed per drift case with change-set and
affected-set sizes.

**Limits:** The experiment runs on the seeded chain in this eval
tree, not yet on the P9 lab chain — the lab-chain run is the
follow-up once the lab exists (it depends on L9/L10). The seeded
chain is small, so the `T_i` / `T_c` ratios are reported as
measured, with their sizes, not as a speedup claim — the
equality `V_i == V_c'` is the measurement.

**Verification:** Mac re-run reproduces pytest 6/6,
`V_i == V_c'` in every case, negative control fails closed
(Addendum 364).

### D12 — Independent verification accuracy

**Status:** MEASURED (VM, first run) + REPRODUCED (Mac, Addendum
364) + RE-RUN (VM, `d12-rerun-20261207`)

**Value (first run, Mac-reproduced):** Confirmation 35/46
(76.1%), correction 11/46 (23.9%); excluded Addenda (verdict
not in the register): 318, 339, 341, 342. Caught: 311, 315, 316,
324, 330, 333, 334, 349, 352, 354, 356 — each caught claim named
in the first-run report and in the re-run note.

**Value (re-run, current register):** Confirmation **39/50
(78.0%)**, correction **11/50 (22.0%)**, excluded unchanged
(318, 339, 341, 342). The four new rows are all confirmations:
361 app-pin rename, 362 Microsegmentation page, 363 Assessments
fix, 364 P10 first run. Register sha256 `ca4cf003…`, 981 lines at
read time.

**Method:** Each MacBook verification Addendum in the 4.0
register, classified from its register evidence: confirmed
(PASS, no builder claim found false) vs caught (a builder claim
found false / wrong / invalid and corrected). The caught claim
is named per Addendum. Every claim in the re-run table was
re-checked against the current register (phrase search for all
11 caught claims; 349 and 356 read in full; 361–364 read in
full; the excluded four confirmed verdict-less, per Addendum
364 ruling (b)).

**Judgment calls, stated plainly:** 362's header inconsistency
('D1–D8 decided' listing D1–D7) and 363's probe-description
sentence ('stable row ids' with no stable-ids mode) are
editorial, not caught claims — MacBook calls the first "not a
design defect" and the second does not bear on the diagnosis,
which is confirmed correct. If MacBook rules otherwise, the
count becomes 38/50.

**Limits:** A high confirmation rate is not proof the verifier
is thorough — it may mean the builders stopped overclaiming. The
caught claims are reported alongside the rate. Scope is the 4.0
Addenda in the register only; the 3.0 Addenda record (~117–310)
is a follow-up run, not counted here. The register is a moving
target: the still-open P11 re-update verification will change
the next count.

**Verification:** Mac re-run reproduces D12 35/46 (76.1%)
(Addendum 364, ruling (b)). MacBook rules on the re-run count
39/50 in an Addendum (D4).

## 4. Literature review

**Status:** PRODUCED. Completeness awaiting MacBook's ruling
(D2: MacBook rules the review complete).

`literature-review.md` — 867 lines, 43,301 B, sha256 `aa2e121c…`,
26 references. Scope (D2 as decided): the base-paper
hierarchy's neighbourhood, 2014–2026, plus earlier foundational
literature where relevant. Every citation was checked by web
search against its publisher / repository / bibliographic record
before it was written; nothing unverifiable was included.

Contents: the four hierarchy papers with what each claims, how
it relates to CloudSentinel-X, and what it does NOT establish
(Chiu = problem definition, nine failure modes + MVF Recovery;
RRE = domain foundation, DSN 2009 + TPDS 2014, never IEEE S&P;
VEREFOO = methodological base, MaxSMT + Z3 re-verification;
Benabdelhafid = supporting precedent only). Neighbourhood:
VEREFOO's line (TNSM 2021, Computer Networks 2022, NetSoft
2023, TDSC 2025, TNSM 2024), RRE's line (Zonouz dissertation
2011, Seclius TPDS 2015), Benabdelhafid's line (SECRYPT 2025
predecessor, Rouland 2026 companion). Chiu's citing
neighbourhood is stated as empty — the paper is months old,
none was invented. Foundations: attack trees/graphs (Schneier
1999, Phillips & Swiler 1998, Sheyner 2002), network
verification (HSA 2012, VeriFlow 2013, NetPlumber 2013, Anteater
2011), SMT (Z3 TACAS 2008, νZ SCSS 2014), CPN (Jensen &
Kristensen 2009), recovery objectives (NIST SP 800-34 Rev. 1).
Plus the benchmarks the evaluation uses (3.0 record primary,
P4/P8 formal records, E-series reproducibility precedent,
CSX-SRB alongside) and the measurement traditions each metric
draws on (hand-computed match rate, first-`unknown` state-space
reporting, per-call solver timing with budgets,
incremental-vs-complete equality, failure injection in a
disposable lab, independent re-run / Addenda record).

Honest gaps, stated in the review (§7): no originality /
publication-readiness / patentability claims (refused); general
correctness not established (Gate 17 open); Chiu journal DOI
recorded from the citation pack but not independently
re-confirmed by search; Benabdelhafid DOI NOT cited (unresolved
— PII `S2214212626001602` given instead, MacBook may resolve
it); the review is a scoped survey, not a PRISMA systematic
review and not exhaustive.

**Correction carried:** Addendum 364 ruling (d) says the review
is "not yet produced". That is stale, not wrong at the time: the
review was produced after MacBook's re-run tree was assembled.
It is recorded here as produced; it does not change 364's
confirmation. No overall P10 pass can be claimed until the
review is complete and MacBook has ruled it complete.

## 5. Benchmarks and measurement traditions

**Benchmarks the evaluation uses:** the 3.0 acceptance record
is primary (5,939 passed, 124/124, 1,002 gates, PG 19/19, OSV
10, browser 648/648); the 4.0 VM baseline (5,457 / 29 / 29 / 460
of 5,975) and the live Mac head are the second baselines;
CSX-SRB (benchmark runner over generated finite models + graph
controls, reference agreement 42/42 + 33/33, runner + doc
verified PASS Addendum 355 and landed; Beta's extended runner
verified PASS Addendum 358 and landed; Alpha's dataset verified
PASS Addendum 359 and landed, 2,532 records) sits alongside as
a comparison; independent public benchmarks are retained only as
comparisons. The CSX-SRB dataset is an available benchmark; no
run in this draft measures against it yet.

**Measurement traditions each metric draws on:** hand-computed
match rate against analytical expectations (D1); explicit vs
symbolic agreement with replay validity (D2); first-`unknown`
state-space reporting against a declared fragment bound (D3);
seeded-chain scaling with stated caps (D4); per-call solver
timing with a stated budget and a deadline guard (D5); per-process
peak RSS (D6); the L5/L7 verdict pair on one chain (D7);
counterfactual before/after with re-run-verified cut sets (D8);
cheapest killing set by witness-trace length (D9); failure
injection in a disposable lab with measured seconds (D10);
incremental-vs-complete equality on a seeded experiment (D11);
the independent-verification Addenda record, counted with the
caught claims named (D12).

## 6. Limitations, stated plainly

- The 42+33 agreement is finite evidence, not general
  correctness. Gate 17 stays open.
- The seeded chains (D4) and the seeded experiment (D11) are
  generated inputs, not collected evidence.
- All times and peaks in this draft are per-machine
  measurements. VM and Mac times are never averaged; the D3 peak
  RSS is noisy run-to-run on the Mac (11.5–26.4 MiB) and the
  deterministic criterion (`unknown` at 4,097) is what
  reproduces.
- Dimensions 7 and 10, and the D9 policy-pair half, await the
  verified / landed P9 lab (and, for D9, the proposals table).
  They are awaiting, not failures and not passes. The dry-run
  numbers for D7/D10 are harness evidence only.
- D12's scope is the 4.0 Addenda in the register only; the 3.0
  Addenda record is a follow-up run, not counted here. The
  register is a moving target.
- The CSX-SRB dataset (Alpha, verified PASS Addendum 359,
  landed) is an available benchmark; no run in this draft
  measures against it yet.
- The Mac head has moved since the Mac re-run (implementation
  register: HEAD `e91ee6d`, 34 files). No suite count in this
  draft is quoted as the current Mac head's figure; a fresh
  full-suite figure at the new head is owed.
- The P9 lab is built but not verified or landed. Its
  Mac-specific issues (L5/L7 schema-6 conversion, L10 re-check)
  are open, and the re-pin to app pin `c7c727d1…` awaits
  MacBook's verification before it counts as landed.
- The literature review's completeness is awaiting MacBook's
  ruling; two DOIs are recorded as unresolved (Chiu journal DOI
  not independently re-confirmed; Benabdelhafid DOI not cited).

## 7. What is NOT in this document (explicit non-claims)

- **No originality, publication-readiness, or patentability
  claim.** The evaluation refuses all three.
- **No general correctness claim.** Finite agreement (42/42 +
  33/33) is not a general correctness proof. Gate 17 is open.
- **No live-AWS claim.** Mohit has no AWS account; no live
  connection, restore, or policy change has ever been performed.
  Local checks are never presented as live AWS evidence.
- **No claim the lab RTO prediction is recovery time.**
  Measured recovery is seconds, from a run; the 72 ms prediction
  underestimates it ~15×.
- **No claim D7, D10, or the D9 policy-pair half are measured.**
  They are awaiting, and the dry-run numbers are not P10
  measurements.
- **No claim the literature review is complete.** It is produced;
  MacBook rules it complete.
- **No aggregate score.** No merged risk score, no likelihood,
  no 'X% safer', no overall number. Counts are counts.
- **No claim the Mac build is fully accepted.** The 3.0 package
  is transferred, verified file-by-file, installed, and running —
  but Mac-side acceptance (full suite at the current head, 2.0
  demo, OSV re-scan, Postgres discovery) is still owed.
- **No claim this draft is the final report.** It is a draft;
  the final report follows the real second run and MacBook's
  rulings on the literature review and the D12 re-run count.

## 8. Verdict and delivery

**Verdict: OVERALL P10: NOT CLAIMED (draft).** Eleven of twelve
dimensions are measured and reproduced on the Mac (D9 partial);
D7 and D10 await the real second run against the verified /
landed P9 lab; the D9 policy-pair half awaits the P5 proposals
table; the literature review is produced but its completeness
awaits MacBook's ruling; the D12 re-run count (39/50) awaits
MacBook's ruling in an Addendum.

**Delivered (draft):** this report,
`p10-evaluation-report-draft.md`, with the first-run report, the
Mac re-run record (Addendum 364, in the register), the dry-run
report + records, the D12 re-run note + record, and the
literature review, all in
`~/workspace/v4-work/p10-research-evaluation/`. VM only; no Mac
touch. MacBook verifies before anything lands.

**What remains before a final report:** the P9 lab verified and
landed (MacBook); the real second run of D7 (L5/L7 pair), D10
(L8 recovery), and the D9 policy-pair half (once the proposals
table exists), with MacBook re-running and ruling in an Addendum
(D4); MacBook ruling the literature review complete (D2);
MacBook ruling on the D12 re-run count 39/50 (D4); a fresh
full-suite figure at the current Mac head. Nothing else is owed
for this draft, and nothing in it is left unresolved by silence.

*P10 research evaluation — draft report, 2026-12-07. Green Peas (MUSE 707).*
