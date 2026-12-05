# Task F07B — Concurrent Collection Synchronization Race: Fix + Verification

- **Hold:** GPT 2 Addendum 129 (read + method verified exactly; fix shape accepted).
- **Target:** `integrated/` at verified migration head 0022.
- **Report:** `integrated/acceptance/task-f07b-concurrent-sync-race-fix.md` (this file, the only file written in any project tree).
- **Worker:** MUSE 707. **Verifier:** GPT 2 (independent verification required before F07B closes).

## §0 Verdict: FIXED AND VERIFIED

**62 post-fix live checks passed, 0 failed** (SQLite 44 + PostgreSQL 9 + F01 retry-race re-check 9).
The defect was reproduced on the unpatched code first (4/4 checks), the
mechanism behind the fix was proven separately (8/8), and the regression
suites pass (155 passed, 0 failed: `test_data_collection.py` 47,
F08's 8 pinned files 89, `test_gaps_retry.py` 19).

The fix is 13 added lines in one file, no migration, head stays 0022.

No qualification verdict is claimed. F07B closes on GPT 2's verdict.

## §1 The defect (F07 §6, Addendum 127)

Two simultaneous `POST /api/data-sources/{id}/sync` for the same source
both returned 202 with two distinct queued collection jobs. Root cause,
read from the code (`backend/app/main.py:886-914`, `sync_data_source`):
the dedup SELECT (a queued/running collection job whose
`params.source_id` matches) ran BEFORE any lock, and `save_job`
(`main.py:1648`) only called `reserve_job_admission` (`:1649`) afterwards.
Both requests passed the pre-lock check, both created a job. Sequential
duplicates were correctly deduped (F06 Leg C) — specifically a
simultaneity race, same class as the F01 retry race (Addendum 121).
Consequence was bounded: the second run was a redundant no-op (0/0/0,
no false drift, no double flagging, no extra audits).

## §2 The fix

**Only file changed:** `integrated/backend/app/main.py`
(md5 `900a6bfa4ede62ec510e46e2c36b59a4`). No migration — no schema change
is needed; the admission lock is the cross-process serialization point.

In `sync_data_source`, after the unchanged pre-lock fast-path dedup
check, the endpoint now acquires the admission lock and re-runs the
dedup SELECT inside it; if a live job now exists it returns that job
with 200 instead of creating another:

```python
reserve_job_admission(db)
# Re-check the duplicate condition now that we hold the admission
# lock. The first check above ran before the lock, so a concurrent
# sync could have committed while this request waited for it;
# without this re-check both requests would create a job (F07B:
# two simultaneous syncs both returned 202 with two distinct
# jobs). The lock serializes writers, so a live duplicate
# committed by the first request is visible to this re-check.
# Same fix shape as the F01 retry race (gaps_retry.py).
existing = next((job for job in db.scalars(select(Job).where(
    Job.kind == "collection", Job.status.in_(["queued", "running"]))).all()
    if (job.params or {}).get("source_id") == record_id), None)
if existing is not None:
    view = job_view(existing)
    db.rollback()
    return JSONResponse(content=view, status_code=200)
return save_job(db, user, "collection", {"source_id": record_id})
```

Notes on the shape:

- The pre-lock fast path is kept: sequential duplicates still return
  200 without taking the lock, and the common case pays no extra
  contention.
- `save_job` still calls `reserve_job_admission` itself; the second
  acquisition is a no-op (SQLite: already in a write transaction;
  PostgreSQL: lock already held in this transaction).
- On the re-check hit path the view is computed BEFORE `db.rollback()`
  (the lock must be released without committing anything, and the
  rollback would expire the ORM attributes).
- No other producer of kind="collection" jobs exists, and the scheduled
  producer already serializes correctly: `queue_due_collections`
  (`data_collection/service.py:2016-2045`) takes a fresh session per
  source, calls `reserve_job_admission` FIRST, then re-reads the source,
  checks for an active job, and only then inserts. Manual and scheduled
  sync therefore serialize on the same lock (verified live in Leg L5).
- The lock is database-level, not an in-memory thread lock:
  `job_admission.py` issues `BEGIN IMMEDIATE` on SQLite and
  `LOCK TABLE jobs IN SHARE ROW EXCLUSIVE MODE` on PostgreSQL.
  `make_database` pins PostgreSQL to `READ COMMITTED` with the comment
  that admission "may wait after earlier API reads" and its count "must
  see commits made while waiting" — the codebase already anticipates
  this exact pattern.

### Mechanism probe (settles the Addendum 129 open question)

`~/workspace/f07b-work/mechanism_probe.py` — 8/8 passed. It replicated
the endpoint's exact read sequence (`db.get` + dedup SELECT) on the
app's own session factory and inspected the pysqlite driver connection:

- `in_transaction` is False after `db.get` and after the dedup SELECT:
  plain SELECTs do not start a pysqlite transaction (implicit BEGIN
  fires on DML), so `reserve_job_admission`'s `BEGIN IMMEDIATE` engages.
- After `reserve_job_admission`, `in_transaction` is True, and a second
  connection's write is blocked with "database is locked" — the write
  lock is genuinely held, not just requested.
- After rollback the second connection's write succeeds — the lock is
  released, nothing leaks.

No restructure to a fresh transaction/session was needed (the
`queue_due_collections` shape was the fallback; the probe showed the
mirror-F01 shape engages the lock here).

## §3 Method

Real uvicorn servers on disposable DBs; F07 evidence untouched
(`~/workspace/f07-work/` never written to). New evidence under
`~/workspace/f07b-work/`. Every leg used a fresh workspace directory
and a real owner login over HTTP; simultaneous requests were released
by a `threading.Barrier` so they genuinely overlap. The 14 mandatory
items map to legs as follows:

| # | Requirement | Leg |
|---|-------------|-----|
| 1 | Reproduce the original defect before fixing | L1 (pre-fix) |
| 2 | Two simultaneous sync requests | L2 (SQLite), L10 (PG) |
| 3 | Eight simultaneous sync requests | L3 (SQLite), L10 (PG) |
| 4 | Independent processes submitting sync requests | L4 (SQLite), L10 (PG) |
| 5 | Concurrent manual and scheduled sync | L5 |
| 6 | Existing queued and running jobs | L6 |
| 7 | Failed, cancelled and completed jobs, then legitimate new sync | L7 |
| 8 | Restart persistence | L8 |
| 9 | Independent sources syncing concurrently | L9 |
| 10 | SQLite and live PostgreSQL | L2–L9 (SQLite), L10 (PG) |
| 11 | Exactly one admitted job and accurate admission audit records | L11 (reads L2/L3 DBs) |
| 12 | No duplicate drift notifications, invalidations or reassessments | L12 |
| 13 | F06, F07, F08 and Data Collection Engine regressions | §4.13 |
| 14 | F01 retry-race regression | §4.14 |

## §4 Results

### L1 — defect reproduced pre-fix (4/4)

On the UNPATCHED code, two simultaneous syncs for source
`c17d4d3a-0e19-4563-8f01-4fb53e4f7c79`:

- statuses `[202, 202]`.
- two distinct job ids `1654a3c7-ce6d-47c9-b300-c92269042070` and
  `d5f8760e-1c5e-41d7-9b6b-c8e4e4d4e4b7`.
- two active collection jobs in the DB.
- Evidence DB retained separately: `~/workspace/f07b-work/leg1_pre_defect.db`
  (sha256 `1eea520ab01ab2e8429618d5be160baae56040c6793b384c6982d63a9cc21853`).

### L2 — two simultaneous syncs, post-fix (4/4)

Source `98cc3256-1d85-420b-9384-e577f7a3ecaa`, job
`8072750c-b7c6-4193-8009-ef4701eebef5`:

- statuses `[202, 200]` (one 202, one 200).
- both responses carry the same job id.
- exactly one active collection job in the DB.
- exactly one `job.collection.queued` audit.

### L3 — eight simultaneous syncs, post-fix (4/4)

Source `23779664-ed5a-44d6-9c9d-290e295bf74f`, job
`4d541a64-8626-439d-b0f6-69b6a99c239d`:

- statuses `[200 × 7, 202]`.
- all eight responses carry the same job id.
- exactly one active collection job in the DB.
- exactly one `job.collection.queued` audit.

### L4 — independent processes, SQLite (3/3)

Two uvicorn processes on different ports sharing one SQLite DB file,
one sync each, released simultaneously. Source
`477587b1-3a34-4671-83c5-94b5b003a1fb`, job
`2ee0986b-9327-4c04-80ef-82f1f387463d`:

- statuses `[202, 200]`, both processes report the same job id.
- exactly one active collection job in the DB.

### L5 — concurrent manual and scheduled sync (3/3)

Source `271175f1-8ce6-493b-a434-bc99a72f6e38` with `schedule_seconds=60`
and `next_due_at` set to the past (direct-state, labelled, as F06
did). A scheduler thread called `queue_due_collections` in a loop
while four manual syncs fired simultaneously. Job
`a72efff2-7da6-41ab-befb-df6aa230f10e`:

- exactly one collection job in the DB.
- every admission path reports the same job id: all four manual syncs
  returned 200 with that id, and the scheduler returned it once.
  (In this run the scheduler admitted first and the manual syncs
  deduped against it; the order is timing-dependent and either order
  passes — the invariant is one job, one id.)
- no scheduler error.

### L6 — existing queued and running jobs (3/3)

Source `2ab59eab-07c2-4a1d-8080-9b0642b2c84a`, job
`a87405f5-a156-4429-9fb7-2216519dd3a9`:

- existing queued job → sync returns 200, same id.
- job moved to running (direct-state, labelled, as a worker claim
  would) → sync returns 200, same id.
- still exactly one active collection job.

### L7 — terminal jobs, then legitimate new sync (8/8)

Worker-on server. Ok source `ab0114a6-ca5b-4769-8289-6c83110b5d84`,
bad source `299b143f-1168-4831-9597-d58c45a4e989` (directory deleted):

- first sync drains to succeeded; sync again → 202 new job; second
  sync also drains to succeeded.
- sync of the deleted directory drains to failed (error "Job failed
  (RuntimeError)..."); sync again → 202 new job.
- owner cancel of a queued job → 200, job ends cancelled
  (`cancel_requested` true); sync again → 202 new job.

The fix does not block legitimate subsequent syncs: a terminal job
never satisfies the dedup check, exactly as before.

### L8 — restart persistence (2/2)

Source `2ae39c01-8352-47b1-b4a9-e6df88ec5f16`, job
`30ebeec0-e805-49d8-bc0b-d3d6a7a55b78`:

- queued job survives a server restart (row still `queued` in the DB).
- sync after restart → 200, same job id.

### L9 — independent sources concurrently (6/6)

Sources `afdac0d3-0bda-4215-9d09-e658e79dcea1` (A) and
`2168449c-a281-42d3-b989-785787438e42` (B); two simultaneous syncs each,
all four released together:

- each source: one 202 + one 200, same job id on both responses.
- exactly two active collection jobs total, one per source, with
  distinct `params.source_id` values — no false dedup, no
  cross-source blocking.

### L10 — live PostgreSQL (9/9)

Disposable role `csx_f07b` + database `csx_f07b_verify` on the system
PostgreSQL 16 cluster (retained for GPT 2's verification; dropped
afterwards — see §8). Sources `b1c801b3-120b-49f3-ba5b-f8fd972e3b7a`
(single-server) and `b4057cf2-650c-4c56-840e-19971ade0c91`
(cross-process):

- two simultaneous syncs → `[202, 200]`, same job id
  `ee460918-8ec0-4890-8a90-8c5b58815d22`.
- eight simultaneous syncs → one 202 + seven 200, same job id
  `f7520ea5-31c0-4fe1-84dc-3faedfa77200`.
- exactly one active collection job in the DB; exactly two
  `job.collection.queued` audits (one per admitted job).
- cross-process (two uvicorn processes, same PG database, one sync
  each) → `[202, 200]`, same job id
  `da2437be-174f-41f1-bc41-f3149f84496b`; exactly one active job for
  the source.

The PostgreSQL `LOCK TABLE jobs` path engages across processes, not
just within one server.

### L11 — admission audit accuracy (6/6)

Read from the retained L2/L3 DBs (one admitted job each):

- jobs == `job.collection.queued` audits == 1 in each DB.
- each audit's `target_id` is the admitted job id.
- no other `job.collection.*` audit actions exist in either DB.

The deduped (200) requests write no admission audit of their own.

### L12 — no duplicate drift side-effects (5/5)

Worker-on server, source `e226bd0c-e160-499a-833a-59361119cc6c`.
Contract `01ff9363-7a42-4789-85d4-ef6db31db737` + Analysis
`cd143338-86aa-475c-99db-44d1c856e72d` inserted directly in the DB —
scaffolding, labelled exactly as the suite's pinned test does it
(`test_data_collection.py:360` creates its contract the same way);
the flagging logic under test was driven by genuine collection runs:

- genuine drift (README.md changed) → drift sync drains to succeeded,
  run summary `reassessment_needed: True` with the contract id.
- exactly 1 `analysis.marked_stale` audit after the one drift.
- exactly 1 `analysis_invalidated` notification after the one drift.
- a no-change sync afterwards adds no stale audit and no notification.

One admitted job → one drift → one audit + one notification. The fix
introduces no duplicate flagging.

### §4.13 — regressions (item 13): 155 passed, 0 failed

Run from `integrated/` with the dev venv python, `TMPDIR=/var/tmp`,
`-p no:cacheprovider`, on the patched code:

- `backend/tests/test_data_collection.py` (F07 + Data Collection
  Engine, incl. `test_scheduled_collection_queues_once` — F06):
  **47 passed in 57.61 s**.
- F08's 8 pinned files (`test_worker_b_nf1_nf3_nf4_restoration`,
  `test_5b_reassessment_dedupe_migration`,
  `test_r05_legacy_reassessment_dedupe`,
  `test_4d2_reassessment_authorization`,
  `test_step2a_invalidation_requalify`, `test_step2a_relationships`,
  `test_gaps_notify_search_exports`,
  `test_4d1_recovery_selection_authorization`):
  **89 passed, 4 warnings in 132.47 s** — identical to the F08
  baseline (89 passed, 4 warnings).
- `backend/tests/test_gaps_retry.py` (F01): **19 passed in 24.45 s**.

### §4.14 — F01 retry-race regression (item 14): 9/9 live + suite

- Suite: `test_gaps_retry.py` 19 passed (counted in §4.13).
- Live re-check (`~/workspace/f07b-work/f01_race_recheck.py`, same
  shape as MATATA's follow-up probe): a failed collection job retried
  by two simultaneous POSTs, three rounds — every round `[200, 202]`
  with one child id only, and each child drains to failed (the
  directory is still gone). The F01 fix holds on the patched code.

## §5 Probe-side corrections owned

1. **CSRF header:** the first mechanism-probe run failed setup with
   "Session verification failed" — the suite sets
   `X-CSRF-Token` from the setup response; the probe now does the same.
2. **Collection roots:** source creation failed with "Path is outside
   the approved collection roots" — the probe now approves the fixture
   root via `POST /api/collection-roots` first (migration 0008).
3. **Server cwd:** uvicorn first ran from `backend/` and alembic's
   `env.py` failed with `No module named 'backend'` — servers now run
   from `integrated/` with module `backend.app.main:app`.
4. **httpx proxy:** readiness polling went through the egress proxy
   and the server "never came up" while it was in fact listening —
   all probe HTTP calls now use `trust_env=False` (same lesson as F04).
5. **Worker env value:** `CSX_EMBEDDED_WORKER="1"` parses as False
   (`config.py:53` compares against `"true"`), so the first post-fix
   run's worker never drained anything and L7 failed 5 checks — all
   probe-side, not an app defect. Servers now pass `"true"`/`"false"`.
   The run was discarded and re-run clean (44/44).
6. **Audit column:** leg L11 queried `audit_events.resource_id` —
   the column is `target_id`. Fixed; re-run clean.
7. **PG row mapping:** `_pg_read` used `dict(row)` — SQLAlchemy 2.x
   rows need `dict(row._mapping)`. Fixed; PG database recreated for a
   clean re-run (9/9).
8. **Results-file handling:** each probe mode overwrote the shared
   `f07b_results.json`, so the post-fix file was lost when the PG mode
   ran. The post mode was re-run clean and every mode's file was
   copied aside immediately (`f07b_results_pre.json`,
   `f07b_results_post.json`, `f07b_results_pg.json`,
   `f01_race_results.json`, `mechanism_results.json`). The re-run
   passed 44/44, same as the lost file's total.
9. **Probe script order:** `leg10_pg` was appended after the
   `__main__` block and would have raised `NameError` in pg mode;
   caught by a syntax/order check before running.

Every correction was re-run green; none touches the app or the fix.

## §6 Observations (not defects)

- The L5 race was won by the scheduler in the observed run (all four
  manual syncs returned 200 against the scheduler's job). The order is
  timing-dependent; the invariant (one job, one id) holds either way.
- The dedup-hit path rolls back the session to release the admission
  lock. The rollback is of a transaction that performed no writes
  (the re-check is a SELECT); no audit or job row is affected.
- The queue cap (50 active jobs, 429) is untouched and still enforced
  inside `save_job` after the re-check.
- No frontend change: the fix is API-only; the sync button's behaviour
  (200 = already syncing, 202 = queued) is unchanged, only now
  correct under concurrency.

## §7 Limitations

- PostgreSQL legs cover the 2-way, 8-way and cross-process races plus
  audit counts; restart persistence and drift side-effects were
  verified on SQLite only (the lock mechanism is the same code path
  on both engines, and the PG race legs prove it engages there).
- Sources under test are `local_directory` (plus the scheduled path
  over the same kind). The dedup predicate is kind-agnostic
  (`params.source_id`), and no other collection-job producer exists,
  so the fix applies to every source kind by construction — but
  postgres_db / cloud_import sources were not raced live.
- No browser pass: the fix changes no UI surface.
- The 8-way leg is the largest fan-in exercised; larger bursts were
  not attempted (the admission lock serializes them identically).

## §8 Changed files and evidence

**Changed files (integrated/ only):**

| File | Change | md5 |
|------|--------|-----|
| `backend/app/main.py` | `sync_data_source`: reserve + re-check after the admission lock, rollback + 200 on a live duplicate (13 added lines, 0 removed) | `900a6bfa4ede62ec510e46e2c36b59a4` |

No other file in `integrated/` changed during the F07B window
(`find -newermt "2026-12-02 06:35:00 UTC"` lists only `main.py`).
No migration; head stays 0022. No frozen candidate or original repo
touched.

**Evidence (all under `~/workspace/f07b-work/`, F07 evidence untouched):**

| File | Contents | sha256 (first 16) |
|------|----------|-------------------|
| `mechanism_probe.py` + `mechanism_results.json` (943 B) | Mechanism probe | `708530c1d2f2de34` |
| `probe_f07b.py` | Main probe (legs L1–L12) | — |
| `f07b_results_pre.json` (1,105 B) | L1 pre-fix repro, 4/4 | `5e33859ceea5e455` |
| `f07b_results_post.json` (13,324 B) | L2–L9, L11, L12, 44/44 | `c5841a2c53a0571d` |
| `f07b_results_pg.json` (2,879 B) | L10 PG, 9/9 | `41d0f627fc96a852` |
| `f01_race_results.json` (1,634 B) | F01 race re-check, 9/9 | `f6c6731cd38de771` |
| `f01_race_recheck.py` | F01 live re-check script | — |
| `leg1_pre_defect.db` | Pre-fix defect DB (2 jobs) | `1eea520ab01ab2e8` |
| `leg2_post.db` … `leg9_post.db`, `leg12_post.db` | Retained post-fix leg DBs | `5e64c286…` (L2), `bedcb6cf…` (L3), `f7caca8c…` (L4), `e4b3fba3…` (L5), `63640c11…` (L6), `72b0f509…` (L7), `7c657847…` (L8), `cc73e753…` (L9), `53e8d476…` (L12) |

**PostgreSQL evidence (retained for GPT 2's verification):** role
`csx_f07b`, database `csx_f07b_verify` on the system PostgreSQL 16
cluster (port 5432, started for this task). It holds the L10 runs
(2 admitted jobs, 2 `job.collection.queued` audits, cross-process
job). It is dropped, with the role, after GPT 2 verifies — the
password lives only in `~/workspace/f07b-work/.pg_pw` (0600, never in
any report or result file).

**Cleanup:** no listener remains on ports 8473–8478; all probe servers
stopped by exact PID. Temporary workspace directories under
`/var/tmp/f07b-*` hold the leg fixtures and server logs.

## §9 What was NOT done

- No U-Series work (waits until F07B closes).
- No Mac deployment, no port, no frozen-candidate change.
- No migration, no schema change, no new index — the admission lock
  is the serialization point, as accepted in Addendum 129.
- The F01 retry fix was not modified; it was re-verified live (§4.14).
