# Task F06 — Automated Collection Schedules

**Worker:** MUSE 707 · **Hold:** GPT 2 Addendum 110 · **Target:** `integrated/` at
migration head 0022 (verified: `alembic heads` → `0022 (head)`) ·
**Report file:** `integrated/acceptance/task-f06-automated-collection-schedules.md` (this file) ·
**Date:** 2026-12-02

**Verdict: automated collection schedules work for real. 58 live checks, 0 failed,
no defect found.**

## 1. What was verified, and how

The scheduler was driven live, not mocked. Two disposable SQLite app databases,
real temp-dir fixture projects (3 files each), the real `Worker` loop, real HTTP
via `TestClient`, and a real headless-Chromium pass against the served app with
its embedded worker on.

- **API probe** `~/workspace/f06-work/probe_f06.py` → `f06_results.json`: **51/51**.
- **Browser probe** `~/workspace/f06-work/browser_check.py` → `browser/browser_results.json`:
  **7/7** (Playwright + Chromium on the VM, app served by uvicorn on 127.0.0.1:8471
  with the built frontend dist, fresh disposable DB).
- **Existing suite:** `tests/test_data_collection.py::test_scheduled_collection_queues_once`
  still passes (**1 passed**).

Code read first (verified from the files, confirmed by GPT 2 in Addendum 110):
`DataSource.schedule_seconds` (0 or ≥ 60, CHECK `schedule_seconds = 0 OR schedule_seconds >= 60`),
`next_due_at` (Float, indexed, nullable); `queue_due_collections` (`service.py:2016`,
limit 100) selects due enabled sources, skips any with an active collection job,
creates one `Job(kind="collection")` and sets `next_due_at = instant + schedule_seconds`
(missed periods coalesce); `Worker.run_once` (`worker.py:323`) calls it before `claim()`,
`loop()` (`:679`) ticks continuously with a 1 s idle wait; `run_collection` (`service.py:566`)
discovers via `adapters.discover` and promotes an inventory; PUT reschedule is
owner-only (Task 4B); job cancel is owner-or-creator (NF2); `claim()`'s expired-lease
sweep (lease 60 s, heartbeat 10 s) fails stale running jobs with a `job.interrupted`
audit + `job_failed` notification. Frontend: `DataSources.tsx` "Schedule (seconds)"
inputs on create (`:250`) and edit (`:288`), stat "Every N s" / "Manual only" (`:446`).

## 2. Legs

### Leg A — live worker loop over a real interval (A0–A4, 5/5)

Source "Scheduled project" (`local_directory`, `schedule_seconds=60`) on a real
3-file fixture project. `next_due_at` was forced to now+3 s so the **live loop**,
not a manual queue call, had to pick it up.

- A0: create → 201, `next_due_at ≈ now+60`.
- A1: the live loop queued and ran the scheduled collection; run 1 `succeeded`.
- A2: run 1's job is a scheduler-created collection job, `succeeded`, with a
  `job.collection.completed` audit.
- A3: `next_due_at` advanced by exactly one interval from the queue instant
  (`next_due_at 1796190782.9` vs `job created 1796190722.9` + 60).
- A4: the second scheduled run fired on its own after one real interval —
  job 2 created **60.4 s** after job 1 (tolerance was 55–75 s), run 2 `succeeded`.
  (First probe run: gap 60.7 s; second run: 60.9 s before the timing fix — see §4.)

### Leg B — missed-run behaviour (B1–B4, 4/4)

`next_due_at` set 3 intervals (180 s) in the past.

- B1: exactly **1** job queued — no backlog of 3.
- B2: `next_due_at = now + 60` exactly (1796190844.0 vs t0+60 1796190844.0), not
  now+180 and not old-due+60.
- B3: immediate re-queue while the job is active → none.
- B4: the coalesced run `succeeded`.

### Leg C — duplicate prevention (C1–C4, 6/6)

- C1: first queue creates exactly one job.
- C2: three repeat queues while the job is queued → none each time.
- C3: queue while the job is (direct-state) `running` with a live lease → none.
  Same guard covers both statuses (`status in ("queued", "running")`).
- C4: the single job ran to `succeeded`.

### Leg D — persistence across a full app restart (D1–D2, 2/2)

- D1: a fresh app instance on the same DB file reads back `schedule_seconds=60`
  and the identical `next_due_at` (sub-millisecond equality).
- D2: the due source fires after the restart — runs 2 → 3, the new run `succeeded`.

### Leg E — restart recovery: expired-lease sweep (E1–E3, 3/3)

Direct-state probe, labelled as such (a real collection finishes in ~1 s, too
fast to kill mid-run reliably — the same class of scaffolding as O02's Step A
insert): a `collection` job inserted with `status=running` and `lease_until` 10 s
in the past, then `Worker.claim()`.

- E1: the job is failed by the sweep ("Worker stopped before the job completed").
- E2: exactly one `job.interrupted` audit row.
- E3: exactly one `job_failed` notification (`dedupe_key job_failed:<id>`).

### Leg F — cancellation (F0–F8, 9/9)

- F0: one job queued for the source.
- F1: owner cancels a queued scheduled job → **200, `cancelled`**.
- F2: scheduling still works after the cancellation — forcing due queues a new job.
- F3: collaborator cancels the owner's job → **403** (NF2 owner-or-creator).
- F4: the job is still queued after the denied cancel.
- F5: owner disables the source → 200.
- F6: the job queued before the disable ends with a **cancelled** run
  (`run_collection` raises `Cancelled` on a disabled source).
- F7: `data_source.collection.cancelled` audit recorded.
- F8: a disabled source is skipped by the scheduler even when forced due.

### Leg G — interval handling / validation (G1–G8, 8/8)

- G1/G2: create with schedule 30 / 59 → **422** ("Scheduled synchronization
  needs at least 60 seconds between runs").
- G3: create with 60 → 201, `next_due_at ≈ now+60`.
- G4: create with 0 → 201, `next_due_at` None (manual only).
- G5: PUT reschedule to 30 → 422.
- G6: PUT 60 → 120 → 200, `next_due_at ≈ now+120`.
- G7: PUT to 0 → `next_due_at` None and the scheduler queues nothing.
- G8: collaborator reschedule of the owner's source → **403** (Task 4B).

### Leg H — genuine results + audits (H1–H8, 9/9)

Source A ("Scheduled project", id `da3c5d93-0524-4a93-80c4-4247c12e5f1f`):

- H1: 3 succeeded scheduled runs (2 live-loop + 1 post-restart), each
  `discovered=4`.
- H2: collected resources are exactly the real directory — 1 `local_directory`
  + 3 `local_file`, paths identical to the fixture.
- H3: every file resource's `details.sha256` matches the actual file on disk
  (recomputed independently). Fixture hashes: `src/app.py`
  `03e693d9…`, `requirements.txt` `eecb2c83…`, `README.md` `f19fa084…`.
- H3b: run 2 reports `new=0, changed=0` — unchanged files detected, no duplicates.
- H4: every file resource's recorded `size_bytes` matches the actual file.
- H5: each run promoted a real inventory (3 inventories, `resource_count=4`,
  payload lists 4 resources).
- H6: one `data_source.collection.completed` audit per run (`discovered=4`).
- H6b: one `job.collection.completed` audit per scheduled job (3 for source A;
  5 total across sources A/B/C).
- H7: source state after the runs: `ok`, `last_success_at` set,
  `coverage={resources: 4, kinds: [local_directory, local_file], new: 0,
  changed: 0, removed: 0, gaps: 0}`.
- H8: no `data_source.collection.failed` audit for the scheduled sources.

### Leg I — worker stopped mid-run (I1–I4, 4/4; preserved evidence)

First probe run: the worker was stopped while run 2 was still executing.
`Worker._should_cancel` includes `self.stopping.is_set()`, so the in-flight run
was cancelled **by design**. Preserved DB:
`~/workspace/f06-work/run1_stop_midrun_evidence.db`
(sha256 `5da6b756b5e3c47cf60c815b4d01be7e966119b2aae9c6b42d8f3e01c4a34c11`).

- I1: exactly one run ended `cancelled`.
- I2: the cancelled run promoted nothing (`inventory_id` None, `discovered` 0).
- I3: still exactly 4 resources — no partial rows.
- I4: the schedule continued after it (a later run `succeeded`).

### Leg U — frontend controls, live browser (U1–U7, 7/7)

Headless Chromium against the served app (uvicorn 127.0.0.1:8471, fresh
disposable DB, embedded worker on). Screenshot: `~/workspace/f06-work/browser/detail.png`.

- U1/U2: setup ("Create your administrator") creates the admin and lands in the app.
- U3: UI-created source with schedule 60 shows **"Every 60 s"** on its detail page.
- U4: Configure dialog prefills the schedule with **60**.
- U5: reschedule to 120 in the UI shows **"Every 120 s"**.
- U6: reschedule back to 60 shows **"Every 60 s"**.
- U7: a scheduled run appears in the UI on its own (live embedded worker, real
  interval) — the browser DB ends with 1 succeeded run, source status `ok`.

## 3. Findings

**No defect found.** Every behaviour in the brief held live: actual scheduled runs
through the real worker loop, exact one-interval advancement, missed-run
coalescing to a single job, duplicate prevention in both queued and running
states, persistence across a restart, restart recovery via the lease sweep,
owner/collaborator cancellation rules, interval validation on create and update,
genuine collection results with recomputed hashes, and the audit trail for
completed/failed/cancelled paths.

Observations (not defects):

1. **Stopping the worker cancels an in-flight run by design** (`_should_cancel`
   includes `stopping.is_set()`). The cancelled run promotes nothing and the
   schedule continues — verified in Leg I. Operators stopping the app mid-run
   should expect the in-flight collection to land `cancelled`, not `succeeded`.
2. **`CollectedResource.content_sha256` is a digest of the resource's details
   dict** (`service.py:667`), not the raw file hash. The file hash lives in
   `details.sha256` and matches the file exactly (H3). Change detection compares
   the details digest, which is why run 2 reports 0 changed.
3. **The job's terminal status lags the run's commit by milliseconds**: the run
   row commits `succeeded` inside `run_collection`; the worker writes the job's
   `succeeded` plus the `job.collection.completed` audit immediately after.
   A reader polling the job at that instant can briefly see `running`.

## 4. Probe-side corrections (owned)

Three first-run failures were my probe's bugs, not app defects — corrected and
re-run green:

1. **A1/A2/A4 (run 1):** the probe read the run row the moment it appeared,
   while its status was still `running` (the row is created at collection start).
   Fixed to wait for terminal status before asserting.
2. **H3:** the probe compared `content_sha256` to the file hash; the file hash
   is in `details.sha256` (see observation 2). Fixed the comparison.
3. **Run 2 cancelled in the first run:** the probe stopped the worker thread
   while run 2 was still executing, which cancelled it by design (observation 1).
   Fixed to wait for run 2 to finish before stopping the worker — and kept the
   cancelled run as Leg I evidence instead of discarding it.
4. **A2 (second run):** the job status read landed in the millisecond window of
   observation 3. Fixed by polling the job to terminal status. One extra check
   added: H6b (`job.collection.completed` audits).

## 5. Limitations (explicit)

- **SQLite only.** No `postgres_db` source was scheduled (the kind is
  allowlist-gated and needs a live destination; the scheduler itself is
  kind-agnostic — `queue_due_collections` never branches on kind — but the
  Postgres leg was not exercised).
- **Interval range:** 60 s and 120 s exercised live; 0 (manual) exercised;
  the 31,536,000 s maximum and multi-day intervals were validated only by the
  schema (`le=31536000`), not by waiting them out.
- **Leg E** is a direct-state probe (labelled in §2), because a real collection
  is too fast to kill mid-run reliably.
- **Leg C3** is likewise direct-state for the running-status guard.
- **Browser pass** ran in headless Chromium on the VM, not in the user's Chrome;
  the frontend dist was used as built, not rebuilt.
- **No qualification verdict** is claimed for any candidate. This is a
  functionality verification of `integrated/` at head 0022, not a freeze or
  an acceptance.

## 6. Evidence

- Probe: `~/workspace/f06-work/probe_f06.py` (446 lines) →
  `~/workspace/f06-work/f06_results.json` — 51 checks, 51 passed, 0 failed.
- Browser probe: `~/workspace/f06-work/browser_check.py` →
  `~/workspace/f06-work/browser/browser_results.json` — 7 checks, 7 passed,
  0 failed; screenshot `~/workspace/f06-work/browser/detail.png`.
- API probe DB: `~/workspace/f06-work/legA/workspace.db`
  (sha256 `d92954ab0bd4b60d9d45eb187a3f56c346764372a41d68d82d99792727628028`,
  37 tables, head 0022; fixture project alongside it).
- Browser DB: `~/workspace/f06-work/browser/workspace.db`
  (sha256 `2c5e3454c6d149b7925ae800647d0dac573a9d679a1d1da62e07f941cd0e87ba`,
  37 tables, head 0022; 1 succeeded run, source `ok`).
- Stop-mid-run evidence DB: `~/workspace/f06-work/run1_stop_midrun_evidence.db`
  (sha256 `5da6b756…`, see §2 Leg I).
- Server log: `~/workspace/f06-work/browser/server.log` (uvicorn, stopped after
  the browser pass; no uvicorn processes remain).
- Existing suite: `test_scheduled_collection_queues_once` — 1 passed.

## 7. Cleanup

- The uvicorn server was stopped; no uvicorn processes remain; no listeners
  left on 8471.
- No temp dirs left (`/var/tmp/f06` was never created; the probe needed none).
- **Only the report file was written in any project tree.** No production
  source was modified; dev/, app-gaps/, mseries/, frozen candidates and the
  Mac are untouched. The disposable DBs, probe, browser script, screenshot and
  logs live under `~/workspace/f06-work/` only.

YAYAYAY
