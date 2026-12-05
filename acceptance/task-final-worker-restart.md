# Task — Final acceptance closure, wave 1, ITEM 4: Complete multi-process worker restart reconciliation

**Worker:** MATATA — **Distribution:** GPT 2's go-ahead (Addendum 238,
2026-12-05). Mohit's brief: continue through all technically achievable
work without stopping for routine approval.
**Date:** 2026-12-05 — **Target:** `integrated/` (the merged tree) at
migration head **0022**, via an isolated stage copy on port **8135**.
**Report file:** this file.

## What this task proves

The durable-job worker reconciles correctly when run as **multiple
real OS processes** and when **restarted mid-flight** (SIGKILL), on
both SQLite and PostgreSQL:

- **Exactly-once claim.** Four workers sharing one SQLite DB claimed
  12 jobs with no overlap (each job has exactly one `worker_id`; the
  work spread across all four workers). Two workers on PostgreSQL
  claimed 6 jobs the same way. The claim is the conditional
  `UPDATE … WHERE status='queued'` with the rowcount check — verified
  live, not just read.
- **Exactly-once publication.** Every completed job published exactly
  one result row and exactly one `job.<kind>.completed` audit row (12/12
  SQLite, 6/6 on each of the other legs). No job has two completed
  audits or two result rows.
- **Exactly-once notification.** Every completed lab job notified
  exactly once (`recovery_failed:<job_id>` — the baseline run of a
  `data_deletion` exercise fails by design, so the lab-outcome hook
  fires). Every interrupted/failed job notified exactly once
  (`job_failed:<job_id>`). A cancelled job notified nothing. The
  `dedupe_key` unique constraint + the savepoint in `notify()` is the
  guard; the counts prove it under real concurrency.
- **Restart mid-flight is a clean failure, not a duplicate.** A worker
  SIGKILLed while running a job: the survivor's `claim()` sweeps the
  expired lease (60 s) and marks the job `failed` with the exact
  message "Worker stopped before the job completed" and error "The job
  was interrupted. Start a new job to obtain a complete result."
  Exactly one `job.interrupted` audit row and exactly one
  `job_failed` notification. No completed result was published for the
  killed job (its LabRun, if the journal wrote one before the kill,
  stays `incomplete`). The dead worker's id is kept on the row (no
  reassignment). A fresh job queued after the interruption completes
  normally. Verified on SQLite (job `dda2556d…`, worker
  `worker-49040235…`) and on PostgreSQL (job `c8b8b05d…`, worker
  `worker-376cfadf…`).
- **Durable state transitions.** Jobs in `succeeded` / `failed` /
  `cancelled` / `queued` states survive a FULL app restart (server
  stop + start) byte-identical; the four jobs' audit rows are unchanged
  (no row duplicated, no audit id appearing twice); and the queued job
  executes exactly once after the restart (one result, one completed
  audit, one notification).

No defect was found. No source file was modified anywhere — this task
is verification only. The one correction GPT 2 made to the method
(Addendum 238) is recorded below; it changed the tree under test,
not the outcome.

## Method

- **Tree (corrected by GPT 2, Addendum 238).** The brief said "work
  from dev/". GPT 2 corrected this before any run: dev/ has NO gaps
  files at all (`gaps_retry`, `gaps_recovery`, `gaps_notify` exist
  only in `integrated/` and `app-gaps/`), and `dev/worker.py` lacks
  the gaps-retry late-publication guard and the interrupted-job
  notification that `integrated/worker.py` carries. Working from
  dev/ alone would have verified an incomplete worker and missed the
  `gaps_recovery` archive code entirely. So the stage copy is
  **rsync from `integrated/`** (69 MB, `diff -rq` clean, head 0022,
  22 migration files, all five `gaps_*.py` present). **Landing rule**
  (F2/F3 precedent, per Addendum 238): a fix to a file that exists in
  dev/ lands in dev/; a fix to a gaps-only file lands in app-gaps/;
  the main chat re-syncs integrated/ at merge. **No fix was needed**,
  so nothing landed anywhere. Never qual-final4/, never the Mac.
- **Stage:** `~/workspace/final-acceptance-work/stage/`, port **8135**,
  disposable DBs, own runtime dir. The embedded worker is OFF — the
  workers are standalone OS processes (`python3 -m app.worker`),
  each with its own identity (`worker-<random hex>`), sharing the
  same DB. That is what makes the multi-process behaviour real: the
  claim, the lease sweep and the publication all run in separate
  processes, not threads of one app.
- **SQLite phase:** disposable SQLite app DB
  (`~/workspace/final-acceptance-work/runtime/cloudsentinel.db`),
  migrated empty → 0022 on first start (37 tables). Owner
  `admin@example.test` created via `/api/auth/setup`. Manifest
  approved first.
- **Postgres phase:** disposable role + DB `final4_app` /
  `final4_app` on the system cluster (PostgreSQL 16.15, cluster
  `16 main` started for the run). **Auth verified immediately before
  the run** (psql login as `final4_app` over TCP, twice — once before
  the first Postgres server start and once before the re-run). The
  app DB migrated empty → 0022 (37 tables). Same owner + manifest
  setup.
- **Jobs used:** `local_lab` jobs (SQLite adapter for the SQLite
  legs; the Postgres leg's kill target is a Postgres-adapter lab job,
  whose `initdb` + `pg_dump` + restore gives a wide kill window).
  The probe kills by polling `GET /api/jobs/{id}` every 0.5 s for
  `running`, then SIGKILL (`kill -9`) on the owning worker process
  immediately. The lease is 60 s; the sweep lands after it expires
  (the probe waits up to 150–180 s).

## Prior findings verified first (not reimplemented)

- **R02** (cancellation + startup reconciliation): the cancel-flag
  check in `_progress_writer` raises `_RestoreCancelled` OUTSIDE the
  exception-swallowing try/except; `_finish` carries the rowcount-
  checked `if_status` guard; `reconcile_interrupted_executions` runs
  at startup. Verified present in the stage's `gaps_recovery.py`
  (the R02-verified md5). This task does not re-test cancellation —
  it tests the multi-process restart the R-series never ran.
- **R04-5B** (reassessment dedupe): 8-process queue race (all eight
  receive the same job id), 2-process concurrent refresh, single-
  worker restart (one analysis, one job, one fresh Worker, exactly
  once), 4-process application restart dedup. Verified present in the
  stage (migration 0016 + the partial unique index
  `uq_jobs_reassessment_dedupe` + `queue_reassessment`). This task
  extends the restart leg from one worker to N workers and from a
  restart *between* jobs to a kill *mid-flight*.
- **R05** (legacy reassessment dedupe): the earlier twin wins; a
  later twin stands down with `reassessment.duplicate_skipped`; an
  orphaned legacy row fails with `reassessment.orphan_failed`. The
  code is present in the stage's `worker.py` (the reassessment
  branch). Not re-tested — the legs below use `local_lab` jobs, which
  exercise the same claim/lease/publication machinery.
- **F06 Leg E** (restart recovery — expired-lease sweep, 3/3): a
  `collection` job inserted with a fabricated expired lease, then
  `Worker.claim()` — the job fails, exactly one `job.interrupted`
  audit, exactly one `job_failed` notification. This task replaces
  the fabricated lease with a REAL kill-mid-flight (SIGKILL on a
  running worker) and adds the multi-process claim race.
- **O-series restart findings:** O06's app-restart persistence (a
  full app restart keeps committed transactions) and O02's
  Postgres local-backend recovery. The Postgres leg here uses the
  same local backend.

## Leg A — multi-process claim race (SQLite): 4 workers, 12 jobs

All 12 `local_lab` (sqlite, `harden=false`, `data_deletion`) jobs
reached a terminal state; all 12 `succeeded`.

- Every job claimed by exactly one worker (`worker_id` set, one
  value per job).
- The 12 jobs spread across all four workers
  (`worker-30bdb75a…`, `worker-6b273643…`, `worker-eeb85f65…`,
  `worker-f4766b27…`) — not all on one worker.
- Exactly 12 `LabRun` rows, one per job, no duplicates; every
  `LabRun` id is one of the 12 job ids, exactly once.
- Exactly 12 `job.local_lab.completed` audits and exactly 12
  `job.local_lab.queued` audits.
- Exactly one `recovery_failed` notification per job (the baseline
  run of a `data_deletion` exercise fails by design, so the
  lab-outcome hook fires once per job).

9/9 checks passed.

## Leg B — restart mid-flight (SQLite): SIGKILL the running worker

One worker, one `local_lab` (sqlite, `harden=true`) job
`dda2556d-f102-4e4b-8711-bbcafbbee998`. The probe killed the worker
(`worker-49040235ba88b395`, `kill -9`) the moment the job showed
`running`. A second worker was started; its `claim()` swept the
expired lease.

- The killed job is `failed` after the lease expires, with the exact
  interrupted message and error.
- The failed job keeps the dead worker's id (no reassignment).
- Exactly one `job.interrupted` audit row for the killed job.
- No completed `LabRun` was published for the killed job (no row at
  all in this run — the kill landed before the journal's first
  write; see the note below on the Postgres leg, where the journal
  row exists as `incomplete`).
- No `job.local_lab.completed` audit for the killed job.
- Exactly one `job_failed` notification for the killed job.
- No `recovery_failed` notification for the killed job (it never
  completed).
- A fresh job queued after the interruption (`8aa4e8fa…`) completes
  normally (`succeeded`).

11/11 checks passed.

## Leg C — exactly-once publication (SQLite): 2 workers, 6 jobs

- All 6 jobs terminal, all 6 `succeeded`.
- Exactly 6 NEW `LabRun` rows and exactly 6 NEW completed audits
  (delta against the pre-leg counts — no duplicates).
- Exactly one `recovery_failed` notification per job.
- No job has more than one completed audit.

6/6 checks passed.

## Leg D — durable state transitions across a full app restart (SQLite)

Four jobs, one per state, then a FULL app restart (server stop +
start, workers stopped):

- **Succeeded** (`3c925b04…`): a lab job run to completion.
- **Failed** (`c261b797…`): a `local_lab` job the worker must
  refuse. The API will not create an unauthorized job, so the row
  was inserted directly in the disposable DB (labelled scaffolding):
  `authorize_disposable_failure: False`. The worker's own guard
  raised `RuntimeError("Disposable exercise authorization missing")`
  → `failed`. The `job.failed` audit carries
  `{"category": "RuntimeError"}`; the stored `job.error` is the
  sanitized category message ("Job failed (RuntimeError). Review
  configuration and service logs.") — by design, the worker never
  stores raw exception text.
- **Cancelled** (`822d903c…`): created via the API, then cancelled
  via `POST /api/jobs/{id}/cancel` (owner) → 200, `cancelled`.
- **Queued** (`61219bb0…`): created after the workers were stopped,
  so it stayed queued.

After the restart:

- The three terminal jobs' states persist byte-identical
  (`status`, `worker_id`, `result_id`, `error`,
  `cancel_requested` compared as full rows).
- The queued job is still `queued`.
- The four jobs' audit rows are unchanged by the restart, and no
  audit row id appears twice. (The global audit count rose by one
  across the restart — a `session.started` row from the probe's own
  re-login, a new event, not a duplication. The first version of
  this check compared global totals and flagged it; corrected to
  per-job rows + a duplicate-id scan.)
- The queued job executes after the restart and `succeeded`
  exactly once (one result, one completed audit).
- Exactly one `job_failed` notification for the failed job; no
  notification for the cancelled job; exactly one
  `recovery_failed` notification per completed job.

14/14 checks passed.

## Leg E — PostgreSQL: claim race + restart mid-flight

Auth verified immediately before the run (psql as `final4_app` over
TCP). Disposable Postgres app DB, head 0022, 37 tables.

**E-A — claim race: 2 workers, 6 jobs.** All 6 terminal, all 6
`succeeded`; every job claimed by exactly one worker; exactly 6
`LabRun` rows; exactly 6 completed audits. 5/5 checks passed.

**E-B — restart mid-flight: SIGKILL the running worker.** One
worker, one `local_lab` (postgres, `harden=true`) job
`c8b8b05d-d739-44e3-b180-a67df325a57d` (the Postgres lab job's
`initdb` + `pg_dump` + restore gives a wide kill window). The worker
(`worker-376cfadfef7f2b74`) was SIGKILLed while the job was running;
a second worker swept the expired lease.

- The killed job is `failed` after the lease expires.
- Exactly one `job.interrupted` audit row.
- No completed `LabRun` was published: the job's `LabRun` row
  exists with status **`incomplete`** — the journal's partial row,
  written before the kill. That is the honest record of an
  interrupted run, not a published result. (The first version of
  this check asserted "no LabRun row at all" and failed; the
  SQLite leg's kill had landed before the journal's first write, so
  no row existed there. The corrected assertion — absent OR
  `incomplete` — is the same on both legs.)
- No completed audit for the killed job.
- Exactly one `job_failed` notification for the killed job.
- No `recovery_failed` notification for the killed job.

7/7 checks passed.

## Checks — 54 total, 54 passed, 0 failed

| Leg | Checks | Passed |
| --- | --- | --- |
| SETUP (manifest approved, both phases) | 2 | 2 |
| A — multi-process claim race (SQLite) | 9 | 9 |
| B — restart mid-flight (SQLite) | 11 | 11 |
| C — exactly-once publication (SQLite) | 6 | 6 |
| D — durable state transitions (SQLite) | 14 | 14 |
| E-A — claim race (Postgres) | 5 | 5 |
| E-B — restart mid-flight (Postgres) | 7 | 7 |
| **Total** | **54** | **54** |

## Final DBs

- **SQLite** (`~/workspace/final-acceptance-work/worker-restart/evidence/cloudsentinel-sqlite.db`,
  md5 `889a323bcc456bb33ee283225c68a4f6`, head 0022): 24 jobs, 21
  lab_runs, 51 audit events, 23 notifications. Reconciliation: 24
  jobs = 12 (A) + 2 (B: killed + fresh) + 6 (C) + 4 (D); 21 lab_runs
  = 12 + 1 (B fresh) + 6 + 2 (D: succeeded + queued) — the killed,
  failed and cancelled jobs have no LabRun; 23 notifications = 12
  (A) + 1 (B killed job_failed) + 1 (B fresh recovery_failed) + 6
  (C) + 1 (D failed job_failed) + 2 (D completed recovery_failed).
- **Postgres** (`~/workspace/final-acceptance-work/worker-restart/evidence/final4_app.sql`,
  `pg_dump` of the disposable `final4_app` DB): 7 jobs, 7 lab_runs,
  17 audit events, 7 notifications. Reconciliation: 7 jobs = 6
  (E-A) + 1 (E-B killed); 7 lab_runs = 6 + 1 (the killed job's
  `incomplete` journal row); 7 notifications = 6 (E-A
  recovery_failed) + 1 (E-B killed job_failed). The disposable
  Postgres role + DB were left in place for GPT 2's verification and
  will be dropped after the verdict.

## Probe-bug history (honestly recorded; all fixed, none a product defect)

1. **Leg D scaffold INSERT missed a NOT NULL column.** The first
   run crashed in Leg D: `NOT NULL constraint failed:
   jobs.cancel_requested` — the direct INSERT did not set
   `cancel_requested` (and used a placeholder creator id). Fixed
   (`cancel_requested=0`, the real owner id); the DB was wiped and
   the phase re-run clean.
2. **Leg D's two failed checks (run 2, superseded).** (a) The check
   expected the raw guard message in `job.error`; the worker stores
   the sanitized category message by design, and the real cause is
   the `job.failed` audit's `{"category": "RuntimeError"}`.
   (b) The check compared global audit totals across the restart
   and flagged the probe's own re-login (`session.started`) as a
   duplication. Both corrected (per-job audit rows + a duplicate-id
   scan); re-run clean (41/41).
3. **Postgres run 1's two failed checks (superseded).** (a) psql
   returns counts as strings, so `"6" == 6` was False — the count
   was right, the comparison was not. Fixed by coercing
   integer-looking fields. (b) The killed Postgres job's LabRun row
   exists as `incomplete` (the journal), so "no LabRun row at all"
   was the wrong assertion; corrected to "absent OR incomplete".
   Re-run clean (13/13).

## Limitations (honest scope)

- **Job kinds covered:** `local_lab` only. The claim/lease/
  publication machinery is shared across kinds, but analysis,
  collection, sbom_scan and reassessment jobs were not driven
  through the multi-process restart legs. The reassessment
  twin-dedupe (R05) was verified present in the code, not re-run
  under a multi-process kill.
- **Kill timing is probe-driven, not adversarial.** The SIGKILL
  lands when the job first shows `running` (poll every 0.5 s).
  A kill landing inside the publication transaction itself (between
  the conditional UPDATE and the commit) was not forced — the
  rowcount guard makes that window safe by construction, and the
  F06 direct-state probe covers the sweep side.
- **No UI leg.** The worker behaviour is API + DB; no frontend
  control was exercised for this item.
- **The Postgres cluster stays up** (`16 main`, online) with the
  disposable `final4_app` role + DB in place for verification;
  dropped after the verdict.
- **The stage copy is integrated/, not dev/.** Per Addendum 238,
  the verification covers the merged worker (with the gaps-retry
  guard and the notification hooks). A fix, had one been needed,
  would have landed in dev/ or app-gaps/ per the landing rule —
  none was needed.

## Artifacts retained

- Probe: `~/workspace/final-acceptance-work/verify_final_worker_restart.py`
  (phases: `sqlite`, `postgres`)
- Launchers: `~/workspace/final-acceptance-work/run_server.sh`,
  `run_server_pg.sh`, `run_workers.sh`, `setup_pg.sh`
- Evidence: `~/workspace/final-acceptance-work/worker-restart/evidence/worker-restart.json`
  (54 checks, 54 passed), `cloudsentinel-sqlite.db` (md5 `889a323b…`),
  `final4_app.sql` (Postgres dump)
- Logs: `~/workspace/final-acceptance-work/probe-sqlite-run-3.log`
  (41/41), `~/workspace/final-acceptance-work/probe-pg-run-2.log`
  (13/13), `server-8135.log`, `server-8135-pg.log`. Superseded runs
  retained: `probe-sqlite-run-2.log` (2 Leg D probe-bug failures),
  `probe-pg-run-1.log` (2 Leg E probe-bug failures).
- Stage: `~/workspace/final-acceptance-work/stage/` (integrated/
  copy, untouched — no source file modified)

## What happens next

ITEM 9 (PostgreSQL archive fallback) follows, sequenced after this
item per Addendum 238. This report goes to GPT 2 for verification
first; the main-chat completion goes out after the verdict, ending
YAYAYAY.
