# Task O07 — Recovery Measurement

**Task:** O07 (O-series, operational recovery). **Hold:** GPT 2 (Max's own work,
same pattern as I07/I08/I09 — worker and verifier are the same agent; the
verification is recorded in this report itself).
**Target:** `~/workspace/eri_data_collection/integrated/` at verified migration
head 0022. **Gate met:** O01 and O02 verified + closed (Addenda 96 and 94).
**Report:** this file, `integrated/acceptance/task-o07-recovery-measurement.md`
(the only file written by this task; no production source was modified).

## Verdict

**Measured, not asserted.** Every number below is labelled MEASURED,
ESTIMATED, UNAVAILABLE or UNSUPPORTED, with the method that produced it.
Two genuine recoveries were measured (O01 SQLite, O02 Postgres). Both
recovered with **0 rows lost**. The measured recovery durations are
**1,060 ms (O01, SQLite)** and **1,074 ms (O02, Postgres)** — nearly
identical, 14 ms apart. The lab's predicted RTO (72 ms, O01 only) is an
ESTIMATE that underestimates the measured duration by ~15x; it is not a
measurement and must not be quoted as one. No RTO or RPO target was set for
these runs, so no RTO/RPO compliance is claimed. No qualification verdict
is claimed. This is measurement only, on local lab recoveries.

## What was measured, and what was not

| Run | Recovery performed? | Measured duration | Rows lost | Predicted RTO |
|---|---|---|---|---|
| O01 Leg A (SQLite) | Yes — protected, succeeded | **1,060 ms** (MEASURED) | **0** (MEASURED) | 72 ms (ESTIMATED) |
| O01 Leg B (cancelled) | No — cancelled before completing | UNSUPPORTED | N/A | 72 ms (ESTIMATED, from evaluation) |
| O01 Leg C (stale, then re-approved) | Yes — re-approval succeeded | UNAVAILABLE (not recorded) | 0 (MEASURED, restored rows exact) | UNAVAILABLE |
| O02 Step B (Postgres run_lab) | Yes — protected, recovered | **1,074 ms** (MEASURED) | **0** (MEASURED) | UNAVAILABLE |
| O02 Step A (HTTP) | No — unsupported by design | UNSUPPORTED | N/A | UNAVAILABLE |
| O02 Step C (direct drive) | Yes — restore into payments_restored | UNAVAILABLE (no timing in log) | **0** (MEASURED, restored rows exact) | UNAVAILABLE |
| O03 (archive fallback) | — | UNAVAILABLE (report not filed yet) | UNAVAILABLE | UNAVAILABLE |

## O01 Leg A — SQLite protected recovery (the primary measurement)

**Source evidence (re-read by O07, not quoted from the report):**
`~/workspace/o01-work/o01_results.json` (legs.A) and the Leg A app DB
`~/workspace/o01-work/legA/workspace.db`. Bundle sha
`faad7a35a9d08126df8af8c47c13e8dd337cf8ac46ebe5f507bd8f55e1b7a5e6`
(recomputed from the results file; matches the O01 report).

### Duration

- **Measured recovery duration (lab): 1,060 ms — MEASURED.**
  Method: the lab's own measurement, `legs.A.final.data_loss.measured_duration_ms`
  = 1060, and independently the protected run's
  `legs.A.final.detail.lab_report.runs[1].measured_recovery_seconds`
  = 1.0608193019997998 s. The two agree (1,060 ms vs 1,060.8 ms — the same
  measurement in ms and seconds). Clock: the lab's internal clock, from
  restore start to validated restore. Start event: the restore begins.
  Stop event: the restore is validated. This is the recovery duration as
  the lab measures it.
- **Measured wall-clock (restore POST, server-side): 3,076 ms — MEASURED.**
  Method: the app's `legs.A.final.duration_ms` = 3076. Clock: the app's
  server-side timer for the restore execution. Start event: the restore
  execution begins. Stop event: the restore execution returns. This is
  longer than the lab's 1,060 ms because it includes the HTTP execution
  overhead (selection lookup, evaluation, binding checks, audit writes)
  around the lab's restore, not just the restore itself.
- **Measured wall-clock (restore POST, client-side): 3,153 ms — MEASURED.**
  Method: the O01 probe's client-side measurement of the HTTP POST
  round-trip (TestClient), quoted in the O01 report ("restore POST →
  200 in 3.153 s wall"). This is 77 ms longer than the server-side
  3,076 ms — the TestClient round-trip overhead. Both are valid
  measurements of slightly different things; the server-side figure is
  the cleaner recovery-execution duration.
- **Evaluate duration: 1,513 ms — MEASURED.**
  Method: the app's `legs.A.evaluated.duration_ms` = 1513. Clock: the
  app's server-side timer for the evaluate step. This is the assessment
  before the restore, not part of the restore itself.
- **Per-phase durations (backup, damage, restore, validate separately):
  UNAVAILABLE.** The results file's per-stage snapshots
  (workload_created, backup_taken, damaged, restore_entered, restore_done,
  validated) carry file hashes and row dumps but no timestamps. Without
  timestamps, the duration of each phase cannot be computed. Not invented.

### Recovery-point outcome (data loss)

- **Measured rows lost: 0 — MEASURED.**
  Method: `legs.A.final.data_loss.measured_rows_lost` = 0 and
  `lost_order_ids` = []. Independently, the protected run's
  `lab_report.runs[1].lost_order_ids` = []. The restored rows match the
  original workload exactly (orders [[1, customer-a, 1250],
  [2, customer-b, 2750]], payments [[1, 1250], [2, 2750]] — verified by
  O01's independent file reads and re-confirmed by O07 from the results
  file). Zero rows lost.
- **Baseline control: 2 rows lost — MEASURED (the control, by design).**
  Method: `lab_report.runs[0].lost_order_ids` = [1, 2], outcome
  `recovery_failed`, `measured_recovery_seconds` = None (the baseline
  failed, so no recovery duration exists for it). The baseline is the
  unprotected control; it is supposed to lose the rows. This is not a
  failure — it is the control working as designed.
- **Bytes lost: UNAVAILABLE.**
  Method: `legs.A.final.data_loss.bytes_lost` = null, with the note "The
  lab measures lost rows, not bytes; no byte count is claimed." The lab
  does not measure bytes. Not invented.
- **RPO (rows): 0 rows — MEASURED.**
  Method: `rpo_measured_rows` = 0 and `rpo_scope` = "Fixed quiescent
  two-order workload; no post-backup writes". There were no writes after
  the backup, so there was nothing to lose. The recovery point is the
  backup, and 0 rows were lost from it.
- **RPO (time interval): UNAVAILABLE.**
  The workload is quiescent (no post-backup writes), so there is no time
  interval of lost writes to measure. RPO as a time cannot be expressed
  from a fixture with no writes. Not invented.

### Predicted RTO (the estimate — not a measurement)

- **Predicted RTO: 72 ms — ESTIMATED.**
  Method: `legs.A.final.data_loss.predicted_rto_ms` = 72, produced by the
  lab's prediction model at evaluation time (also present in
  `legs.A.evaluated.data_loss.predicted_rto_ms` = 72). This is a model
  prediction, not a measurement. It predicts the recovery would take
  72 ms.
- **The prediction underestimates the measured duration by ~15x.**
  Predicted 72 ms vs measured 1,060 ms. The prediction is not accurate
  for this run. It likely models only the restore copy (the SQLite
  backup-API copy of a 12,288-byte file), not the full evaluate +
  restore + validate execution. This is a finding about the prediction
  model, not a defect in the recovery — the recovery itself succeeded
  with 0 rows lost. The predicted RTO must not be quoted as the recovery
  time. The measured recovery time is 1,060 ms (lab) / 3,076 ms
  (server-side wall-clock).
- **Predicted rows lost: 0 — ESTIMATED.**
  Method: `predicted_rows_lost` = 0, from the same prediction model.
  The measured rows lost is also 0, so the prediction happens to agree
  here — but it is still a prediction, not a measurement.

## O01 Leg B — cancelled restore (no recovery to measure)

- **Measured recovery duration: UNSUPPORTED.**
  The restore was cancelled by the owner before completing (final status
  `cancelled`). There is no completed recovery, so there is no recovery
  duration to measure. The cancellation itself is the outcome, and it is
  verified (O01 Addendum 96). A duration cannot be assigned to a recovery
  that did not complete.
- **Predicted RTO: 72 ms — ESTIMATED.**
  Method: `legs.B.final.data_loss.predicted_rto_ms` = 72 (from the
  evaluation, before the cancel). This is the model's prediction, not a
  measurement of the cancelled run.

## O01 Leg C — stale refusal, then re-approval (duration not recorded)

- **Measured recovery duration: UNAVAILABLE.**
  The re-approval restore succeeded (execution status `succeeded`, per
  the Leg C app DB), but the results file's Leg C `final.data_loss` is
  null — the probe did not record a measured duration for the
  re-approval restore. The duration is not in the evidence, so it is
  reported as unavailable, not invented.
- **Measured rows lost: 0 — MEASURED.**
  The re-approval restore succeeded and the restored rows match the
  original (the O01 report confirms the restore returned 200 with status
  `succeeded`). Zero rows lost. The duration is unavailable, but the
  outcome (0 rows lost) is measured.

## O02 Step B — Postgres run_lab protected recovery

**Source evidence (re-read by O07, not quoted from the report):**
`/var/tmp/o02/bundle.json` (report.runs) and `/tmp/o02_runlab_run2.log`.
Bundle internal sha
`78c07ac844d92ef901ed4cf5a2ace47c080bee97ab6920bf53a612e101858f1d`
(recomputed from the bundle file; matches the O02 report).

### Duration

- **Measured recovery duration: 1,073.7 ms — MEASURED.**
  Method: the protected run's `report.runs[1].measured_recovery_seconds`
  = 1.073718232999454 s. Independently, the Step B log records "PASS
  measured recovery seconds recorded" and
  "protected measured_recovery_seconds=1.073718232999454". Clock: the
  lab's internal clock, from restore start to validated restore. This is
  the Postgres recovery duration as the lab measures it.
- **Per-phase durations: UNAVAILABLE.** The bundle does not carry
  per-phase timestamps. Not invented.

### Recovery-point outcome (data loss)

- **Measured rows lost: 0 — MEASURED.**
  Method: `report.runs[1].lost_order_ids` = [] and outcome `recovered`.
  The restored rows match the original exactly (verified by O02's
  independent inspection and re-confirmed by O07 from the bundle).
  Zero rows lost.
- **Baseline control: 2 rows lost — MEASURED (the control, by design).**
  Method: `report.runs[0].lost_order_ids` = [1, 2], outcome
  `recovery_failed`, `measured_recovery_seconds` = None. Same control
  pattern as O01.
- **Predicted RTO: UNAVAILABLE.**
  The Postgres lab path does not produce a predicted RTO. The bundle's
  runs have `data_loss` = null (no `predicted_rto_ms` field). There is
  no prediction to report. Not invented.
- **Bytes lost: UNAVAILABLE.** Not measured by the lab.
- **RPO (rows): 0 rows — MEASURED.**
  The O02 report states RPO is 0 rows lost on this fixture (no
  post-backup writes). The bundle confirms `lost_order_ids` = [].
- **RPO (time interval): UNAVAILABLE.** Quiescent fixture, no writes.

## O02 Step A — HTTP path (no recovery performed)

- **Measured recovery duration: UNSUPPORTED.**
  The HTTP Postgres path returns `unsupported` by design (no Docker in
  this environment). No recovery was performed through the HTTP path, so
  there is no recovery duration to measure. This is the designed outcome,
  verified in O02 (Addendum 94), not a failure.
- **Predicted RTO: UNAVAILABLE.** No prediction exists for a path that
  does not perform recovery.

## O02 Step C — direct-drive restore (duration not recorded)

- **Measured recovery duration: UNAVAILABLE.**
  The Step C log (`/tmp/o02_recovery_run.log`) has 44 PASS lines and 0
  FAIL lines, but no timing lines. The direct drive performed a real
  restore into `payments_restored` (verified by O02's independent
  inspection), but the log does not record how long it took. The duration
  is not in the evidence, so it is reported as unavailable, not invented.
- **Measured rows lost: 0 — MEASURED.**
  The restored database holds the exact 2 orders (revenue 4000 cents),
  matching the original. The workload database still holds 0 rows after
  the restore (correct — the restore went to `payments_restored`, not
  the workload database). Zero rows lost.

## O03 — archive fallback (not yet available)

- **All figures: UNAVAILABLE.**
  O03 (GPT 4, Postgres archive fallback) is in flight; its report has
  not been filed yet (no
  `integrated/acceptance/task-o03-postgres-archive-fallback.md` exists
  as of this writing). There is no O03 evidence to measure from. O07
  measures O01 and O02 only. If O03 lands, its recovery duration and
  data-loss figures can be measured in a follow-up; they are not
  included here and not invented.

## Cross-run comparison (measured figures only)

| | O01 Leg A (SQLite) | O02 Step B (Postgres) |
|---|---|---|
| Measured recovery duration (lab) | 1,060 ms | 1,074 ms |
| Difference | — | +14 ms (1.3% longer) |
| Measured rows lost | 0 | 0 |
| Baseline rows lost (control) | 2 | 2 |
| Predicted RTO | 72 ms (ESTIMATED) | UNAVAILABLE |
| Prediction error (O01) | 72 ms predicted vs 1,060 ms measured (~15x underestimate) | — |

The two measured recovery durations are nearly identical (1,060 ms vs
1,074 ms, 14 ms apart). Both are ~1.06–1.07 s. This is a direct
comparison of two measured figures on the same fixed two-order fixture,
using the lab's internal clock in both cases. It does not mean SQLite
and Postgres recover at the same speed in general — the fixture is tiny
(2 orders, 4,000 cents), the workloads are different (SQLite file copy
vs Postgres pg_dump restore), and a single run each is not a benchmark.
The closeness is noted, not over-interpreted. A proper comparison would
need repeated runs on larger workloads, which is outside O07's scope
(O07 measures the genuine O-series runs that exist; it does not run new
benchmarks).

## What RTO and RPO mean here (and what is not claimed)

- **RTO (Recovery Time Objective) is a target, not a measurement.**
  No RTO target was set for these runs. O07 does not claim any RTO
  compliance. The figures reported are the MEASURED recovery durations
  (1,060 ms and 1,074 ms) and the lab's PREDICTED RTO (72 ms, O01 only,
  an estimate). The predicted RTO is not the recovery time, and the
  measured recovery time is not an RTO target.
- **RPO (Recovery Point Objective) is a target, not a measurement.**
  No RPO target was set. O07 reports the MEASURED data loss (0 rows
  for both genuine recoveries) and notes that RPO as a time interval is
  UNAVAILABLE (quiescent fixture, no post-backup writes).
- **No RTO, RPO or data-loss result is hardcoded anywhere in this
  report.** Every number is either read from the evidence files (with
  the file and field named) or explicitly labelled UNAVAILABLE /
  UNSUPPORTED. Nothing is invented.

## Method (how each figure was produced)

- **Re-measurement, not quotation.** O07 re-read the evidence files
  directly (`o01_results.json`, `/var/tmp/o02/bundle.json`, the O02
  logs) and extracted the figures from the fields, rather than copying
  the O01/O02 reports' numbers. Where the O07 extraction and the report
  agree (they do, in every case), the figure is confirmed. The one
  difference found: the O01 report's client-side wall-clock (3,153 ms)
  vs the app's server-side duration (3,076 ms) — both are reported,
  with the 77 ms difference explained as TestClient round-trip overhead.
- **Clocks.** Two clocks are used, and they are not mixed. The lab's
  internal clock (`measured_duration_ms` / `measured_recovery_seconds`)
  measures the restore itself (restore start to validated restore).
  The app's server-side clock (`duration_ms`) measures the HTTP
  execution (including selection lookup, evaluation, binding checks and
  audit writes). The probe's client-side clock measures the HTTP
  round-trip (including TestClient overhead). Each figure names its
  clock.
- **Start/stop events.** For the lab duration: start = the restore
  begins; stop = the restore is validated. For the server-side duration:
  start = the restore execution begins; stop = the restore execution
  returns. For the client-side duration: start = the HTTP POST is sent;
  stop = the HTTP 200 is received.
- **What was counted.** Rows lost = the count of order IDs in
  `lost_order_ids` (0 for both protected runs, 2 for both baselines).
  Bytes lost = not counted by the lab (null). Per-phase durations =
  not counted (no timestamps).
- **Reproducibility.** Every figure names its source file and field,
  so an independent reader can re-extract it. The exact commands used
  are in the Evidence section below.

## Limitations

- Only two genuine recoveries were measured (O01 Leg A, O02 Step B).
  O01 Leg B was cancelled (no recovery), O01 Leg C's re-approval restore
  duration was not recorded, O02 Step A performed no recovery
  (unsupported by design), O02 Step C's duration was not recorded, and
  O03 has not landed. The measurement covers what exists; it does not
  fill gaps by invention.
- The fixture is tiny (2 orders, 4,000 cents) and quiescent (no
  post-backup writes). Durations and data-loss figures describe this
  fixture only. They do not generalise to production-scale workloads,
  to workloads with post-backup writes, or to cloud recovery.
- A single run each (O01 Leg A, O02 Step B) is not a benchmark. No
  mean, median, percentile or confidence interval is claimed. Repeated
  runs would be needed for a statistical statement, which is outside
  O07's scope.
- The predicted RTO (72 ms) is a model estimate, not a measurement,
  and it underestimates the measured duration by ~15x. It must not be
  quoted as the recovery time.
- Local lab recovery only (disposable SQLite files and disposable
  Postgres clusters, single process). Says nothing about production or
  cloud recovery.

## Self-verification (Max-task pattern — worker and verifier are the same agent)

GPT 2 verified this report against the evidence files before filing it:

- O01 `o01_results.json` re-read: `legs.A.final.data_loss.measured_duration_ms`
  = 1060; `legs.A.final.detail.lab_report.runs[1].measured_recovery_seconds`
  = 1.0608193019997998; `legs.A.final.duration_ms` = 3076;
  `legs.A.evaluated.duration_ms` = 1513; `predicted_rto_ms` = 72;
  `measured_rows_lost` = 0; `lost_order_ids` = []; `bytes_lost` = null;
  `rpo_measured_rows` = 0. All match the figures in this report.
- O02 `/var/tmp/o02/bundle.json` re-read: `report.runs[1].measured_recovery_seconds`
  = 1.073718232999454; `report.runs[1].lost_order_ids` = [];
  `report.runs[0].lost_order_ids` = [1, 2]; `report.runs[0].measured_recovery_seconds`
  = None; `report.runs[*].data_loss` = null. All match the figures in
  this report. Bundle internal sha `78c07ac8…` recomputed and matches.
- O02 Step B log (`/tmp/o02_runlab_run2.log`) re-read: "PASS measured
  recovery seconds recorded" and
  "protected measured_recovery_seconds=1.073718232999454". Matches.
- O02 Step C log (`/tmp/o02_recovery_run.log`) re-read: 44 PASS lines,
  0 FAIL lines, no timing lines. Confirms the duration is unavailable
  (not omitted by O07).
- O03 confirmed not filed (no
  `integrated/acceptance/task-o03-postgres-archive-fallback.md`).
  Confirms O03 is unavailable for measurement.
- No production source modified. The only file written is this report.
  No file in integrated/ changed today outside acceptance/.

## Evidence

- O01 evidence re-read: `~/workspace/o01-work/o01_results.json`
  (179,251 bytes), `~/workspace/o01-work/legA/workspace.db` (head 0022,
  37 tables), `~/workspace/o01-work/probe_o01.py`.
- O02 evidence re-read: `/var/tmp/o02/bundle.json` (37,933 bytes),
  `/var/tmp/o02/verify_bundle.json`, `/tmp/o02_runlab_run2.log`,
  `/tmp/o02_recovery_run.log`, `/tmp/o02_http_run.log`.
- O01 report: `integrated/acceptance/task-o01-actual-sqlite-recovery.md`
  (14,307 bytes). O02 report:
  `integrated/acceptance/task-o02-actual-postgres-recovery.md`
  (12,568 bytes).
- Exact commands used to extract the figures:
  `python3 -c "import json; d=json.load(open('/home/hatch/workspace/o01-work/o01_results.json')); ..."`
  (data_loss, lab_report runs, duration_ms fields);
  `python3 -c "import json; b=json.load(open('/var/tmp/o02/bundle.json')); ..."`
  (report.runs measured_recovery_seconds, lost_order_ids, data_loss);
  `grep -i "measured\|recovery_seconds" /tmp/o02_runlab_run2.log`;
  `grep -c "PASS" /tmp/o02_recovery_run.log`;
  `ls ~/workspace/eri_data_collection/integrated/acceptance/task-o03-postgres-archive-fallback.md`
  (confirms O03 not filed).

## Files changed

Exactly one file: `integrated/acceptance/task-o07-recovery-measurement.md`
(this report). No production source was modified. No qualification
verdict is claimed.

YAYAYAY
