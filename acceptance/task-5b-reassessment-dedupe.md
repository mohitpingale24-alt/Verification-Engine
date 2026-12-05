# Task 5B — Database-level automatic reassessment deduplication

**Worker:** GPT 4. **Date:** 2026-12-01. **Scope:** `dev/` only.
**Status: COMPLETE in dev/ under GPT 2's Addendum 41 hold.** The draft
was verified in an isolated scratch copy first, then re-based onto the
post-8B `dev/service.py` and re-verified in `dev/` — every number
below was re-run against `dev/` after application. This is a
verification report on this implementation only — NOT an independent
qualification verdict; merge + freeze + full qualification still owed.

## 1. Original reproduction (cross-process race — pre-fix, dev/ state)

Live probe `/tmp/verify_task5b_race.py` (two INDEPENDENT processes,
own engines/connections, same SQLite file, barrier-synchronised):

- Direct `queue_reassessment`, 3/3 rounds: both processes got
  DIFFERENT job ids → **2 reassessment jobs for one analysis** every
  round. The Task 5 RLock is process-local and cannot arbitrate this.
- Full `_propagate_refreshed_findings`, 3 rounds: rounds 2–3 gave
  **2 jobs** with the analysis listed under `queued` in BOTH audit
  rows; round 1 drifted apart in timing and deduped to 1 job. The
  current code is timing-dependent, not deterministically safe.
- Findings stayed at 1 per scan in all rounds — the finding-half race
  did not trigger here; it remains a separate recorded limitation,
  out of this task's scope.

## 2. Mechanism (approved by GPT 2, Addendum 33)

- **Revision 0016 owned** (`0016_reassessment_dedupe.py`, down `0015`).
  Dev/ is the main line; the app-gaps provisional 0016–0019 chain is
  renumbered at merge time (mechanical, parent-level work, not here).
- `jobs.dedupe_key` (nullable `String(500)`):
  `reassessment:<analysis_id>:<advisory_id>:<version>`, set only on
  reassessment jobs. No backfill: pre-migration rows keep NULL keys
  and stay covered by the SELECT-based pre-check.
- Partial unique index `uq_jobs_reassessment_dedupe` on `dedupe_key`,
  `WHERE status IN ('queued', 'running', 'succeeded')` — matches the
  existing SELECT dedup exactly: a succeeded job still blocks a
  re-queue of the same triple; a failed/cancelled job stops blocking,
  so a retry after a worker failure keeps working. Created portably
  (Alembic `create_index` with the dialect where-clauses); downgrade
  drops the index, then the column.
- `queue_reassessment` keeps its return contract (job id or None);
  the work moved into `_queue_reassessment_detailed` returning
  `(job_id, created, status)`. On `IntegrityError` at flush: roll
  back, look the triple up — if found return the winner's id/status
  (created=False); if NOT found, re-raise (GPT 2 condition, never
  silently misclassify).
- `_propagate` calls the detailed variant and classifies by
  created-ness + status: created → `queued`; not created +
  queued/running → `already_queued`; not created + succeeded →
  `already_completed`; not created + failed/cancelled (micro-race
  only) → `already_completed` with the analysis staying flagged, so
  a later refresh retries it.
- The Task 5 RLock stays as the in-process fast path and
  classification source; the index is the cross-process arbitrator.
- No auth, recovery, relationship or UI changes.

## 3. Defect caught by the draft verification itself

The first draft shadowed `_propagate`'s `created` (finding count)
with the loop variable `created` from the detailed call — the
function's return value (documented as the finding count, consumed
by the vuln-intel sync as `propagated_findings` telemetry) came back
as a bool (True/False) whenever the queueing loop ran. The
multi-process probe caught it (children returned True/False instead
of 0/1). Fixed by renaming the loop variable to `was_created`, and
pinned by a type assertion in the restart test (`type(created) is
int`). No other caller of the return value exists.

## 4. Changed files (dev/ — applied under Addendum 41)

11 files, verified by mtime + diff after application. The re-base
was exact: `diff dev/service.py scratch/service.py` shows ONLY 8B's
two additions (the `_refresh_restored_edge_provenance` helper and its
call site); every 5B hunk is in place and 8B's work is intact.

- `backend/app/data_collection/service.py` — reassessment path only
  (detailed variant + wrapper, `_propagate` classification,
  `_existing_reassessment_job_for_triple` now returns (id, status),
  RLock comment).
- `backend/app/database.py` — Job model only (`dedupe_key` column +
  module-level partial unique index).
- `backend/migrations/versions/0016_reassessment_dedupe.py` — new.
- `backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` — 6 new
  tests + multiprocess helpers.
- `backend/tests/test_5b_reassessment_dedupe_migration.py` — new
  (chain, fresh install, downgrade/re-upgrade, both-dialect compile).
- Pin files, head assertion 0015 → 0016 (SIX files, not the four GPT 2
  named — the grep test in `test_data_collection_gate_original_defects`
  covers five, and `test_workspace_backup` + `test_step2a_relationships`
  pin the head too, plus its own second disjunct `"'0015'"` →
  `"'0016'"`): `test_data_collection_g2_osv_correctness.py`,
  `test_data_collection_gate_original_defects.py`,
  `test_evidence_monitoring_migration.py`,
  `test_evidence_review_migration.py`, `test_workspace_backup.py`,
  `test_step2a_relationships.py`.
- NOT touched: `test_9_migration_reconciliation.py` (GOT 3's Task 9
  file) — it pins head 0015 in 6 tests (chain, fresh install, both Mac
  upgrades, 0013 alter, full cycle) and will fail after 0016 lands;
  flagged to GPT 2 for GOT 3 to update, not edited here.

## 5. Exact test results

### Scratch copy (draft verification)

- Independent multi-process probe `/tmp/verify_task5b_race.py`
  post-fix: scenario A 3/3 rounds, both processes the SAME job id,
  1 job; scenario B 3/3 rounds, 1 job, `queued` exactly once across
  both audit rows, children returning int finding counts.
- Worker-B file: **14 passed** (8 pre-existing + 6 new), re-run 2×
  stable.
- Migration tests: **4 passed** (chain, fresh install + empty
  autogenerate diff + index SQL, downgrade/re-upgrade with job-row
  preservation + NULL key for old rows, both-dialect compile).
- Pin-files batch (6 files): **121 passed, 1 skipped, 0 failed** —
  the single failure (`test_b6_migration_tests_expect_0009`, the grep
  test) was the already-diagnosed disjunct; after the fix both B.6
  tests re-run **2 passed**.
- Regression batch (Task 5's 14 files + the new migration test file,
  15 files): **151 passed, 0 failed** in 555.93s — exactly Task 5's
  141 + the 10 new tests (6 worker-B + 4 migration), so no
  pre-existing test broke.

### dev/ after application (Addendum 41 hold, re-based onto the
### post-8B service.py)
- Multi-process probe `/tmp/verify_task5b_race.py` re-run against
  dev/ (log `/tmp/task5b_race_dev.log`): scenario A 3/3 rounds, both
  processes the SAME job id, jobs_for_analysis=1; scenario B 3/3
  rounds, jobs=1, findings_on_scan=1, audit_rows=2, queued_total
  exactly one job id. The 0015 → 0016 upgrade ran on the probe's
  scratch app.
- Worker-B + migration tests: **18 passed** in 38.55s.
- Pin files (6): **121 passed, 1 skipped** (skip = pre-existing live
  OSV check, env-gated) in 66.57s.
- Regression batch (15 files): **151 passed, 0 failed** in 314.18s
  in dev/ — identical to the scratch run (Task 5's 141 + the 10 new
  tests), so no pre-existing test broke on application.

## 6. Remaining limitations

- The lock is process-local by design; the index is the
  cross-process arbitrator. A deployment running several worker
  processes against one database gets exactly-one per triple from the
  index, not from the lock.
- `_propagate`'s finding-row dedup is still select-then-insert
  outside the lock — a different defect class, not observed
  duplicating in these runs, not hardened here.
- Postgres leg, CLOSED by GPT 2's independent verification (Addendum
  42, hold lifted ~17:50 IST): live on real PostgreSQL 16 after a
  reinstall (the VM restart had wiped Postgres entirely) — GPT 2's
  check script `~/workspace/t5b_pg_check.py` against disposable DBs,
  **23/23 passed**: 0015 → 0016 upgrade (column + partial unique
  index present), two concurrent duplicate-key inserts with exactly
  one winner and a 23505 UniqueViolation for the loser, same key with
  status='failed' inserts fine, marking the queued row failed frees
  the key for a retry, 0016 → 0015 downgrade (column + index gone,
  job rows survive), re-upgrade (column + index back, no backfill —
  pre-migration rows keep NULL keys), autogenerate diff empty on the
  upgraded DB and on a fresh install. One first-run correction
  (22/23): Postgres stores the predicate as `= ANY (ARRAY[...])`,
  not the literal `IN (...)` — the check string was wrong, not the
  index; corrected and re-run from scratch to 23/23. The SQLite busy
  timeout (30s) is what lets the loser wait for the winner's commit
  and then hit the unique violation instead of "database is locked".
- No independent qualification verdict — merge + freeze + full
  qualification still owed at the end.
