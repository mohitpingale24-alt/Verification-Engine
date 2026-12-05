# Task R04 — Live PostgreSQL qualification of Task 5B reassessment deduplication

Date: 2026-12-01 ~18:00 IST. Track: GPT 1 (security / independent
qualification). Scope: verify the existing implementation in dev/
(migration 0016, head 0016) before making any changes — verification
only unless a confirmed defect is found. **No defect was found; no
dev/ file was changed.**

## Verdict

**NO confirmed defect found.** The database-level deduplication
works live on PostgreSQL 16 exactly as designed: one job per
analysis + evidence revision across independent processes, accurate
audit classification, legitimate retries after failed/cancelled jobs,
new revisions queueing, and dedup surviving worker + application
restarts. This is verification of dev/ as of the copy time — NOT a
PASS/ACCEPT claim for any candidate; the final integrated application
still needs its own freeze + full independent qualification before
any Mac deployment.

GPT 2's earlier live Postgres leg on 5B (23/23) was NOT taken as this
verification's result — every check below was re-run independently on
this task's own disposable databases.

## What was verified, and the state it was verified against

Isolated copy `~/workspace/eri_data_collection/task-r04-verify/`
(backend + alembic.ini + pyproject + requirements + scripts;
PROVENANCE.md inside), copied 2026-12-01 ~12:02 UTC. All eight dedup-
path files verified byte-identical to dev/ at copy time: service.py
(11:41 UTC — the Task 5B state), database.py (11:40 UTC),
0016_reassessment_dedupe.py (11:40 UTC; revision 0016, down_revision
0015 — dev/ head is 0016), main.py (11:13 UTC — Task 6 state),
worker.py, test_5b_reassessment_dedupe_migration.py,
test_worker_b_nf1_nf3_nf4_restoration.py (contains the 5B
cross-process race tests), test_data_collection_g3_reassessment.py.

Mechanism (read from the code before testing): migration 0016 adds a
nullable `dedupe_key` (`reassessment:<analysis_id>:<advisory_id>:
<version>`, set only on reassessment jobs) plus a PARTIAL unique
index `uq_jobs_reassessment_dedupe` on it, `WHERE status IN
('queued', 'running', 'succeeded')` — the partial clause is the
point: a succeeded job still blocks a re-queue of the same triple,
while a failed/cancelled job stops blocking so a retry keeps working.
`_queue_reassessment_detailed` keeps the in-process RLock fast path,
and on IntegrityError rolls back, looks the winner up by triple and
returns it (created=False); if the lookup finds nothing it re-raises
rather than misclassifying. `_propagate` classifies each dedup as
queued / already_queued / already_completed from the detailed return
plus its two pre-checks. No backfill: pre-migration rows keep NULL
keys and stay covered by the SELECT-based pre-check.

PostgreSQL authentication was verified before testing, as required:
cluster 16 main online, PostgreSQL 16.15, TCP scram-sha-256 auth as
the postgres role with a throwaway lab password works. Disposable
databases only: r04_app (main Postgres leg) and r04_restart (worker-
restart leg) — both dropped after. No public database involved.

## Live verification — 42/42 PASS, 0 failures

Script `/tmp/dedupe_r04_verify.py` (log `/tmp/r04_live_run.log`),
all against the copy on PostgreSQL 16:

- **Migration + index:** head is 0016; the partial unique index
  exists on jobs.dedupe_key (Postgres normalises the predicate to
  `status = ANY (ARRAY['queued','running','succeeded'])`); the
  dedupe_key column exists and is nullable.
- **Direct SQL enforcement of the index:** a second queued INSERT
  with the same key raises a unique violation; the same key with
  status failed inserts fine (outside the index); a failed→queued
  UPDATE is rejected while a queued row holds the key; two NULL-key
  queued rows coexist (NULLs are not indexed — legacy handling
  untouched, no constraint violation).
- **8 independent processes, direct queue race:** all eight children
  ok; all eight receive the SAME job id; exactly one reassessment
  job row; exactly one reassessment.queued audit row; the job carries
  the stable dedupe key.
- **2 independent processes, concurrent advisory refresh:** both ok;
  exactly one reassessment job; exactly two audit rows (one per
  process); the analysis recorded queued exactly once across both
  rows; the losing process records already_queued.
- **Repeated identical refreshes:** with the job queued — no new job,
  recorded as already_queued; after marking the job succeeded — no
  new job, recorded as already_completed.
- **Changed evidence revision:** a new advisory version queues a NEW
  job; the old revision still dedups to its own job (2 jobs total).
- **Failed + cancelled retries:** failed job frees the triple — retry
  creates a NEW job carrying the SAME dedupe key; cancelled job frees
  it too — another NEW job; a succeeded job still blocks the same
  triple (4 jobs total: v1 + v2 failed + v2 cancelled + v2 succeeded).
- **Detailed return contract:** first call (id, True, queued);
  second call (same id, False, queued); after success (same id,
  False, succeeded).
- **Worker restart (isolated DB, one analysis, one job):** propagate
  finds the finding (0 new findings); exactly one job queued; drain
  with a fresh Worker runs it exactly once (exactly one fresh
  analysis row); a second drain creates no new job and no new row;
  a refresh after the completed job records already_completed.
- **Application restart:** a brand-new app object on the same DB —
  four fresh processes calling queue_reassessment for the
  pre-restart triple all dedup to the pre-restart job id; no new job
  row.
- **Audit accounting:** exactly one reassessment.queued audit row per
  created job across the whole run (8 created jobs, 8 rows).

## Regression batches — 32/32 (SQLite, copy)

`~/workspace/batch_r04_copy.log`: **32 passed, 0 failed in 78.44s**
— 5B migration 4, worker-B restoration (incl. the 5B cross-process
race tests) 14, G3 reassessment 7, 4D.2 reassessment authorization 7.
4 warnings, all the same benign fork DeprecationWarning in the two
multiprocess tests (a multi-threaded process forking under pytest);
no test failure. The PostgreSQL leg of the regressions is the live
script above (42/42).

## Probe corrections (mine, not implementation defects)

Three failures in the first live run were all probe bugs, fixed and
re-run clean — the implementation was correct in each case:

1. The index-predicate check matched the literal migration text
   `status IN (...)`; Postgres normalises the predicate to `status =
   ANY (ARRAY[...])`. The check now matches the normalised form.
2. One check sliced audit rows positionally (`rows[before:]`) on an
   unordered `select(Audit)`; it read a stale already_queued row
   instead of the new already_completed row. The script now diffs by
   row id. The underlying audit row was correct all along (verified
   directly in audit_events: the post-success refresh recorded
   already_completed).
3. The restart leg ran on the shared app DB, where drain() also
   executed still-queued jobs from earlier sections. It now runs on
   its own disposable DB with one analysis and one job.

## Environmental notes (not defects)

1. The Postgres role password did NOT flake during this run (auth
   verified first, as required; same throwaway-password pattern as
   Tasks 10 / R04 setup). The standing warning still holds: verify
   auth immediately before any Postgres-dependent work, especially
   Mac-side runs.
2. Docker is absent in this VM — Docker-dependent paths stay
   unqualified here; Mac-side acceptance instead.
3. Mac-side qualification still owed.

## Files

- Report: `dev/acceptance/task-r04-5b-postgres-qualification.md` (this file)
- Live script: `/tmp/dedupe_r04_verify.py` (42 checks)
- Logs: `/tmp/r04_live_run.log`, `~/workspace/batch_r04_copy.log`
- Copy: `~/workspace/eri_data_collection/task-r04-verify/` + PROVENANCE.md
- No dev/ file changed; no migration; no auth, recovery or UI change.
- Hold protocol: GPT 2 was notified before testing (verification
  only, no hold needed — nothing in dev/ touched); a hold would be
  required only if a confirmed defect needed correction. None was
  found, so no hold was requested.
