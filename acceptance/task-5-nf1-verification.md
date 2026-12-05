# Task 5 — Independent verification of NF1 automatic reassessment

**Worker:** GPT 4. **Date:** 2026-12-01. **Scope:** `dev/` only.
**Hold:** GPT 2, Addendum 20 (reassessment path in
`backend/app/data_collection/service.py` + the two test files
`test_worker_b_nf1_nf3_nf4_restoration.py`,
`test_data_collection_g3_reassessment.py`). Fixes applied only after
GPT 2 confirmed the exact defects + minimal fixes.
**Verdict on the implementation:** the consolidated fix round's NF1
correction holds for the original failure; live verification found
TWO further defects (below), both fixed here. This is a verification
report on this implementation only — NOT an independent qualification
verdict; merge + freeze + full qualification still owed.

## 1. Original reproduction (NF1 silent-skip — no longer occurs)

Live path on scratch apps + disposable DBs, real HTTP + real worker
drain (probe `/tmp/verify_task5.py`, 42 checks):

- Eligible contract + analysis (B7 bounds) → software scan with 1
  genuine finding → analysis flagged stale at scan completion
  (`summary.reassessment_needed == True`,
  `stale_as_of_run_id == scan_id`), **0 reassessment jobs**,
  **0 `advisory.refresh.reassessments` audit rows** (scan completion
  never queues, by design).
- Vuln-intel refresh of the same advisory → **exactly 1 reassessment
  job** for the pre-flagged analysis (`params.advisory_id` is the
  refreshed advisory), audit row `queued == already_flagged ==
  [analysis_id]`. The original failure (0 jobs, 0 audit rows) does not
  occur.

## 2. Other scenarios (all live)

| Scenario | Observed |
|---|---|
| Control (no dependent analysis flagged) | 0 jobs; audit row written, `queued == []`, reason "No dependent analysis is flagged stale" |
| Control 2 (advisory matches no component) | 0 jobs, no new audit row (no affected scan — nothing to decide) |
| Repeated refresh (job still queued) | Still exactly 1 job; audit `queued == []`, `already_queued == [analysis]`, reason names the queued job |
| Real drain + worker restart | Reassessment succeeds; exactly 1 fresh analysis job (`reassessment_of` = original); new Worker instance runs it to success; fresh Analysis row produced (2 rows); original row preserved (still flagged, status `holds_within_bounds`); idle drain processes nothing, no new jobs — no loop |
| Multiple advisories (76) | Exactly 1 reassessment job; all 76 findings recorded on the scan |
| New evidence revision (new `modified`) | 1 job per analysis row present (2 analyses → 2 new jobs, 3 total); exactly 1 per analysis per version |
| Concurrent refresh | **Defect 2 (below)** pre-fix: 2 jobs. Post-fix: exactly 1 job |
| Owner-only manual reassessment | Collaborator POST reassess → 403; owner → 202 (4D.2 intact) |
| Queue cap (existing B7 control, re-run) | 49/50 → 1 queued, other `skipped_queue_full`, stays flagged stale |

## 3. Defects found and fixed

### Defect 1 — audit misrecords a dedup as a queueing (requirement 3)

After a refresh + drain, a later identical refresh returned the
original analysis's already-SUCCEEDED reassessment job from
`queue_reassessment`'s triple dedup, and `_propagate` appended it to
`queued` — the live audit row read `queued == [fresh, original]`
while only the fresh job was new. No duplicate job was created; the
record was wrong, not the queue.

**Fix** (`service.py`, `_propagate_refreshed_findings` tail): before
calling `queue_reassessment`, check whether a reassessment job already
exists for the exact (analysis, advisory, version) triple — new helper
`_existing_reassessment_job_for_triple`, mirroring
`queue_reassessment`'s own dedup loop. If it exists, skip the call
(`queue_reassessment` would only hand back that id, with no side
effect) and record the analysis under a new audit key
`already_completed`; matching `reason_nothing_queued` branch added.
All pre-existing audit keys unchanged.

### Defect 2 — concurrent refresh queues duplicate reassessments (requirement 2)

Two simultaneous `_propagate_refreshed_findings` calls for the same
finding queued **2** reassessment jobs for one analysis. The dedup is
check-then-insert with no serialization anywhere:
`_existing_reassessment_job_id` is a bare SELECT and
`queue_reassessment`'s own triple check races the same way.

**Fix** (`service.py`): module-level `threading.RLock`
`_REASSESSMENT_QUEUE_LOCK`, held inside `queue_reassessment` around
its dedup SELECT + INSERT + audit + commit, and held in `_propagate`
across each analysis's classify-and-queue step (the RLock condition
GPT 2 set: without the outer hold, the second thread's locked
`queue_reassessment` would return the first thread's id while
`_propagate` still recorded the analysis as freshly queued — the same
audit-accuracy requirement in the concurrent case). An RLock, not a
plain Lock, because the outer section calls `queue_reassessment`,
which acquires it again on the same thread.

## 4. Changed files (dev/ only — 2 files)

- `backend/app/data_collection/service.py` — Fix 1 (triple-exists
  helper + `already_completed` key + reason branch) and Fix 2 (RLock).
  No auth gates, migrations, recovery execution, or UI touched.
- `backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` — 2 new
  tests + 3 import additions (`threading`, `Analysis`, `drain`):
  `test_nf1_third_refresh_audit_records_completed_dedup` (Defect 1)
  and `test_nf1_concurrent_refresh_queues_one_reassessment`
  (Defect 2, incl. the concurrent audit pin: the two audit rows
  record the analysis as queued exactly once between them).

Footprint verified: `find backend -newermt <Task 5 start>` shows only
these two files as mine (`main.py` + `test_4d4_*` in the same window
are GPT 1's 4D.4 work under its own hold).

## 5. Exact test results

- Independent probe `/tmp/verify_task5.py`: **42/42 checks passed**
  post-fix (was 40/42 pre-fix; the 2 failures were exactly Defects 1
  and 2).
- New tests: **2 passed**, re-run 3× (stable, no flakiness).
- Regression batch (worker-B file, invalidation/requalify,
  G3 reassessment, 4C, 4D.2, 4D.1, relationships, B4, 4A denial
  audit, NF2/NF5, job-cancel, incident/contract denial audits, 4B):
  **141 passed / 0 failed** (625 s).

## 6. Remaining limitations

- The RLock is process-local. A multi-process deployment would need a
  DB-level guard (a unique constraint / advisory lock), which needs a
  migration — out of Task 5's scope, recorded not built. Production
  exposure of the concurrent race is narrow today: the worker is
  single-threaded, so collection jobs (the only production
  `_propagate` caller) run one at a time; the lock makes the
  exactly-one guarantee hold regardless of caller.
- `_propagate`'s first half (finding-row dedup) is still
  select-then-insert outside the lock — a different defect class from
  the two fixed here; no error was observed across all probe/test runs,
  but it is not hardened.
- Live verification is SQLite-only in this VM (no live Postgres leg);
  the Postgres leg belongs to re-qualification.
- Verification note: the first probe runs showed flaky analysis-job
  failures — that was the probe itself (no `__main__` guard, so the
  worker's `spawn` subprocess re-executed the probe script and
  saturated the VM), not the app. Fixed in the probe; all runs after
  that are clean single executions.
- No independent qualification verdict — merge + freeze + full
  qualification still owed at the end.
