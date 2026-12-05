# F01 — Job Retry: verification report

- **Task:** F01 Job Retry (F-series, Application Functionality Verification)
- **Worker:** MATATA
- **Date:** 2026-12-02
- **Hold:** GPT 2 Addendum 109 — read of the retry code verified exactly from the
  files; the ten-leg method (A–K) approved, including Leg F's honest framing
  (the late-publication guard is defensive-only; its direct-state setup is
  labelled as such).
- **Target:** `integrated/` at migration head 0022
  (`backend/app/gaps_retry.py`, `backend/app/worker.py`, `backend/app/main.py`
  retry/cancel routes, `frontend/src/Assessments.tsx` Retry button)
- **Verdict: job retry works for real — with ONE reproducible defect.**
  Every leg passed except the duplicate-prevention race (Leg I, reproduced
  4/4 attempts): two simultaneous retries of the same job both return 202
  and create two distinct retries. Everything else — genuine fail → retry →
  fail → fix → retry → succeed, limits, linkage, revalidation, authorization,
  destructive/unknown/status refusals, the late-publication guard, restart
  persistence, and the frontend button — verified live over real HTTP against
  a disposable copy of the app.

## 1. Method and environment

- Disposable copy: `rsync` of `integrated/` (excluding `runtime/`, `.venv/`,
  `__pycache__/`, `*.pyc`, `node_modules/`, `.tmp-test/`) at
  `~/workspace/f01-work/integrated-copy`, verified `diff -rq` clean (exit 0;
  the only difference was the excluded `integrated/runtime/session.key`),
  60 MB, 2,113 files. No production source was modified; the only write to
  the real tree is this report.
- Disposable server: `python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8051`
  from the copy's `backend/`, `CSX_DATA_DIR=~/workspace/f01-work/runtime`,
  `CSX_DATABASE_URL=sqlite:///<runtime>/cloudsentinel.db` (SQLite only),
  disposable test-only secret, `CSX_FRONTEND_DIST=<copy>/frontend/dist`,
  `CSX_EMBEDDED_WORKER=true`, `CSX_AUTO_CREATE_SCHEMA=true`.
- Probe: `~/workspace/f01-work/verify_f01.py` (httpx clients, `trust_env=False`;
  direct SQLite reads only to inspect state, never to change app behaviour
  except the labelled fixture seeding described below) plus a follow-up probe
  `~/workspace/f01-work/verify_f01_followup.py`. Evidence:
  `~/workspace/f01-work/evidence/f01.json` (84 checks) and
  `~/workspace/f01-work/evidence/f01_followup.json` (12 checks).
- Users: owner via `/api/auth/setup` (`admin@example.test`), collaborator and
  reviewer created via `/api/team` and logged in over the API.
- Seeded fixtures (labelled as such in the probe, same pattern as the ported
  test): failed `requalification`/`analysis`/`sbom_scan`/`collection`/`hardening`/
  `reassessment` Job rows inserted directly into the disposable DB, a running
  job with an expired lease and a dead worker, and a cancelled parent with a
  queued requalification retry. Everything else — sources, syncs, imports,
  contracts, cancels, retries — was driven through the real API and the real
  embedded worker.
- Checks: **96 live checks in total** — main probe 84 (80 passed), follow-up
  12 (6 passed; the other 6 are the reproduced race). Ported suite:
  `tests/test_gaps_retry.py` **19/19 passed** (at I06 close it ran 18/1 on the
  wired tree; the single failure was the stale 0017 head pin, retargeted by
  I09 to 0022).

## 2. Results by leg

### A. Genuine collection fail → retry → fail → fix → retry → succeed (18/18)
- Collection root approved via API (`92e8b584…`, path
  `~/workspace/f01-work/fixture-dir`); a `local_directory` source was created
  via API pointing at a path that did not exist (`a2200c8b…`).
- `POST /api/data-sources/{id}/sync` queued collection job `7c3d35f3…`; the
  embedded worker ran it and it genuinely **failed** with error
  `Job failed (RuntimeError). Review configuration and service logs.`, and a
  failed `CollectionRun` row (`7589d9d9…`) exists.
- Retry → **202**, new job `12d47887…`, `retried_from_job_id` = the original,
  `retry_depth` 1; the original row is untouched except `retry_count` 1 and
  status still `failed`; one `job.retried` audit row with depth 1.
- The retry re-ran and failed again (path still bad); retrying the failed
  retry → **202**, new job `1a608e16…` depth 2 linked to the first retry,
  first retry `retry_count` 1, original still 1.
- The missing directory was then created on disk (the operator fix); the
  second retry **succeeded**, a succeeded `CollectionRun` row (`44b8f9a6…`)
  exists, and **2 resources were actually collected**. Parent linkage walks
  R2 → R1 → A via the API.

### B. Requalification retry (4/4)
- Seeded failed `requalification` job → retry **202** → new job `ad06edd7…`
  **succeeded** via the worker (message `Requalified 0 stored OSV scan(s)`),
  one `job.requalification.completed` audit row, `result_id` None by design.

### C. Analysis retry against a real contract (8/8)
- Inventory imported via API (`b0d805bc…`, with a real `ec2_instance` resource
  `i-1` and a `recovery_point` `b-1` plus the two principals the contract
  references); contract created via API (`a96b44f5…`, version 1).
- Seeded failed `analysis` job → retry **202** → new job `c6f75c11…`
  **succeeded** via the worker, produced a real `Analysis` row (`9c12f77d…`)
  readable via the API, and one `job.analysis.completed` audit row.

### D. Limits (6/6)
- 4th retry of a root → **409** (`This job has already been retried 3 times`).
- Retry past depth 3 → **409**. (Observation, not a defect: the depth-cap
  message is unreachable in a linear chain — a depth-3 job implies 3
  descendants of its root, so the per-root budget check fires first. The
  ported test asserts 409 only, and the refusal itself is correct.)
- Duplicate live retry → **200** with the same job id and `duplicate: true`;
  no extra child row, no `retry_count` bump.
- Queue full: 60 seeded queued jobs → retry **429**; the worker then drained
  the seeded queue.

### E. Revalidation at retry time (11/11)
- Collection source deleted → **409**; source disabled via API → **409**.
- Postgres destination approved, postgres source created via API, destination
  revoked via API → source flagged `destination_revoked` → retry **409**.
- Analysis with a missing contract → **409**; contract moved (direct
  `UPDATE recovery_contracts SET version=2, body=…`) → retry **202** with
  refreshed params carrying `contract_version` 2 and the new body, flagged
  `snapshot_refreshed`/`contract_refreshed`, and the retry ran to **succeeded**.

### F. Authorization (7/7)
- Collaborator retrying the owner's job → **403**; reviewer → **403**;
  unauthenticated → **401**; missing job → **404**.
- Collaborator retrying their **own** job → **202**, and it ran to succeeded.
- Collaborator retrying an owner-only `requalification` job → **403**.

### G. Destructive / unknown / status refusals (8/8)
- `release_rebuild` → **409** `cannot be retried`; `local_lab` → **409**
  `cannot be retried`; unknown kind `teleport` → **409** `Unknown job kind`.
- Queued job cancelled through the real cancel endpoint → **200**;
  cancelled job → **409** `cannot be retried`; succeeded / queued / running
  jobs → **409** `Only failed jobs can be retried`.

### H. Late-publication guard (5/5)
- Seeded **cancelled** parent + queued `requalification` retry → the retry
  ends **cancelled**, not succeeded; it published **no** result row, wrote
  **no** `job.requalification.completed` audit, wrote one `job.cancelled`
  audit, and the parent stayed cancelled.
- Framing (as approved in the hold): this guard is defensive-only. No API
  path can create a cancelled-after-retry parent — retry requires `failed`,
  and failed jobs cannot be cancelled — so the leg uses direct-state setup,
  labelled as such, exactly as the ported test does.

### I. Concurrency — THE DEFECT (see §3)
- Main run: two simultaneous retry POSTs → **both 202** with two distinct
  new ids (`42c9f9f4…`, `f099f5ee…`), two child rows.
- Follow-up: reproduced **3/3 rounds** — every round `[202, 202]`, 2 children.
- The one duplicate that ran to completion in the main run succeeded; the
  other was cancelled by the leg-J server restart mid-run (a probe-timing
  artifact, not a retry defect — §5). In the follow-up, all 6 duplicate
  retries ran to **succeeded**.

### J. Restart persistence (7/7)
- Linkage snapshot before the restart is identical after it for all five
  tracked jobs (ids, kinds, statuses, `retried_from_job_id`, `retry_count`,
  `retry_depth`, `result_id`) and the `job.retried` audit count stayed 7.
  (`audit_total` legitimately grew by 2 — the sweep and the queued retry's
  completion — and is asserted individually, not compared across the restart.)
- A stale running job seeded while the server was stopped was marked
  **failed** by the restart sweep with the message naming the interrupted
  worker and one `job.interrupted` audit row.
- A queued retry seeded while stopped was claimed and run after the restart
  to **succeeded** with its completion audit; the swept job was retryable
  after the restart (**202**) and its retry **succeeded**.

### K. Frontend (6/6 in the follow-up; 5/6 in the main run — see §4)
- In a real Chromium (Playwright, cached build 139.0.7258.5), logged in via
  the API session cookie, on `/#/assessments?tab=jobs`: the failed retryable
  job's row renders, its **Retry** button is present, clicking it shows
  **"Retry queued"**, the API confirms `retry_count` 0 → 1 (a real retry was
  created through the UI), and that retry ran to **succeeded**. No Retry
  button on the succeeded or cancelled job rows. No console/page errors.

## 3. Defect: duplicate prevention is racy under simultaneous retries

**Finding.** The module promises (gaps_retry.py docstring) that if an
identical retry is already queued or running for the same job, the existing
retry is returned (200) instead of creating another. Under true simultaneity
that promise fails: two concurrent `POST /api/jobs/{id}/retry` calls both
return **202** and create **two distinct retries**. Reproduced 4/4 attempts
(1 main run + 3 follow-up rounds), always `[202, 202]` with 2 child rows.

**Root cause (read from the code).** In `retry_job`, the duplicate check
(`SELECT` for a queued/running child) runs *before* `reserve_job_admission`,
which is the only serialization point (SQLite `BEGIN IMMEDIATE` / Postgres
table lock). Both requests pass the check before either has committed, then
both serialize through admission and both insert. The admission lock
serializes writers; it does not re-check the duplicate condition.

**Observed consequences (all measured, not inferred).**
- Both duplicate retries run the same work to completion: all 6 follow-up
  duplicates ended **succeeded**.
- `retry_count` on the original is **1**, not 2: both threads read 0 and set
  1 (last-writer-wins), so the count under-reports the number of retries
  actually created.
- The per-root budget still caps the damage: each duplicate is a descendant
  of the same root, so two simultaneous retries consume 2 of the 3 allowed
  retries for that root.
- The frontend mitigates the common case — the Retry button disables itself
  while a retry is in flight (`disabled={retrying === job.id}`) — but two
  different users, tabs, or API clients can still race.

**Suggested fix (not applied — no production source changed).** Re-check the
duplicate condition after acquiring the admission lock (or add a unique
partial index on live retries), and increment `retry_count` atomically
(`retry_count = retry_count + 1`) instead of read-then-set.

## 4. Probe corrections (own bugs, not app defects)

1. **Contract `validation` field missing.** The first run crashed in Leg C:
   contract creation returned 422 `Field required` for `validation`, and the
   probe KeyError'd on the missing `id`. Fixed by reading the `Validation`
   schema (`schemas.py:153` — requires at least `description`) and adding it
   to the probe's contract body.
2. **Contract references empty.** Contract creation then returned 422
   `Select an EC2 instance or EBS volume from this inventory` — the inventory
   payload had no resources. Fixed by seeding the inventory with a real
   `ec2_instance` (`i-1`), a `recovery_point` (`b-1`), and the two principals
   the contract references.
3. **Bad path existed on re-run.** The second run's Leg A collection
   *succeeded* against the "bad" path because the first run's fix step had
   created it. Fixed by using a fresh never-created bad path
   (`fixture-dir/still-missing`) and wiping the runtime between runs.
4. **Depth-cap message assertion.** The probe asserted the detail would
   contain "limit of 3"; the server returns the per-root budget message
   instead (see §2 D). Corrected to assert 409, matching the ported test.
5. **Restart snapshot too strict.** The probe compared `audit_total` across
   the restart; the worker legitimately writes new audit rows after a
   restart. Corrected to compare job linkage + `job.retried` count only.
6. **Frontend leg: origin allowlist.** The main run's Leg K failed with a
   30 s timeout waiting for "Retry queued": the browser POST carried
   `Origin: http://127.0.0.1:8051`, which is not in the default
   `CSX_ALLOWED_ORIGINS` (`:8020`/`:5173` only), so `check_origin` refused
   the mutation with 403. The app behaved as designed; the disposable server
   was simply on a non-allowlisted port. The follow-up re-ran the server with
   the disposable port allowlisted, and the leg passed 6/6. The UI POST
   response was observed as **202** in the follow-up.
7. **Frontend pagination.** The main run's positive case used the early leg-A
   job, which is off the first page of the newest-first Jobs table (rows=0).
   The follow-up seeds a fresh failed job immediately before the browser
   step, and uses the newest succeeded job as the negative case.

## 5. Notes for the verifier

- The leg-I duplicate `f099f5ee…` ended **cancelled** in the main run because
  the leg-J server restart (SIGTERM) landed while the embedded worker was
  running it: the worker's shutdown path raises `Cancelled`, which writes
  `job.cancelled`. That is a probe-timing artifact, not a retry defect — in
  the follow-up, where no restart intervened, all 6 duplicate retries
  succeeded.
- The `retry_count` under-report (1 after two simultaneous retries) is part
  of the same race, recorded in §3.
- All direct-DB writes are fixture seeding or state inspection, labelled in
  the probe; no app behaviour was changed by writing to the DB directly.
  The one direct `UPDATE recovery_contracts` (Leg E) is the "moved contract"
  setup itself and is the point of that check.

## 6. Limitations

- SQLite only; no PostgreSQL run (the retry code paths are backend-agnostic
  except `reserve_job_admission`'s Postgres table lock, which was not
  exercised).
- Seeded-fixture legs (B, C, E-moved-contract, H, I, J-seeded rows, K) are
  labelled; legs A, D, F, G are fully API-driven.
- This is a functionality verification of the retry feature on the
  disposable copy, not a qualification verdict for any candidate, and not a
  Mac deployment. Nothing was ported to the Mac.

## 7. Changed files

- `integrated/acceptance/task-f01-job-retry.md` — this report (only write to
  the real tree). No production source changed.

## 8. Reproduction

```bash
# Disposable copy (from ~/workspace/eri_data_collection)
rsync -a --exclude runtime/ --exclude .venv/ --exclude __pycache__/ \
  --exclude '*.pyc' --exclude node_modules/ --exclude .tmp-test/ \
  integrated/ ~/workspace/f01-work/integrated-copy/
# Probe (full run; wipes its own runtime first)
cd ~/workspace/f01-work && rm -rf runtime evidence fixture-dir/still-missing
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages timeout 1500 python3 verify_f01.py
# Follow-up (race reproduction x3 + frontend re-run with the port allowlisted)
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages timeout 900 python3 verify_f01_followup.py
# Ported suite (on the disposable copy)
cd ~/workspace/f01-work/integrated-copy/backend
TMPDIR=/var/tmp PYTHONPATH=/home/hatch/workspace/f01-work/integrated-copy:/home/hatch/.local/lib/python3.12/site-packages \
  python3 -m pytest tests/test_gaps_retry.py -q -p no:cacheprovider
# => 19 passed in 39.76s
```

Probe and evidence: `~/workspace/f01-work/verify_f01.py`,
`~/workspace/f01-work/verify_f01_followup.py`,
`~/workspace/f01-work/evidence/f01.json`,
`~/workspace/f01-work/evidence/f01_followup.json`.
Runtime DB retained at `~/workspace/f01-work/runtime/cloudsentinel.db`.
