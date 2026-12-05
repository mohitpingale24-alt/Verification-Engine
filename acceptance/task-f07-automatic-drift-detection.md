# Task F07 — Automatic Drift Detection

- **Task:** F07 (wave 2, after F06 closed). Target: `integrated/` at verified
  migration head **0022**.
- **Hold:** GPT 2 Addendum 124 (read verified line-by-line, method accepted,
  Leg E fallback accepted, F08 boundary confirmed).
- **Worker:** MUSE 707. Date: 2026-12-02.
- **Report file:** `integrated/acceptance/task-f07-automatic-drift-detection.md`
  (the only file written in any project tree).

## Verdict

**Automatic drift detection works for real — 96 live checks passed, 0 failed —
with ONE reproducible defect found** (the parallel-sync dedup race, §6).
The defect is narrow and bounded: simultaneous manual syncs of the same source
can both queue a collection job; the second run is a redundant no-op that
produces no false drift, no double flagging, and no extra audits or
notifications.

- API probe: **89 passed, 0 failed, 1 finding** (`~/workspace/f07-work/probe_f07.py`,
  results `f07_results.json`).
- Browser pass: **7/7 passed** (`browser_check.py`, `browser/browser_results.json`,
  screenshots `browser/assessments.png`, `browser/datasource.png`).
- Regression: `tests/test_data_collection.py` **47/47 passed** (includes the
  pinned reassessment test).
- No qualification verdict is claimed by this report.

## 1. What the code does (verified from the files before running)

- `run_collection` (`backend/app/data_collection/service.py`) compares every
  discovered resource against its previous observation via
  `content_hash(details)` and counts `new_count` / `changed_count` /
  `removed_count` per run, stored on the `CollectionRun` and on the source
  `coverage` (`{resources, kinds, new, changed, removed, gaps}`), with
  `last_change` per resource (`collected_resource_view`, `:86`) and one
  `ResourceObservation` row per resource per run.
- `_reassessment_contracts` (`:441`) intersects the run's changed canonical
  resource ids with each contract's assessed snapshot payload; the run summary
  gets `{"reassessment_needed": bool, "contract_ids": [...]}` (`:747`).
  `_mark_flagged_analyses_stale` (`:475`) sets each flagged contract's analyses'
  `summary.reassessment_needed=True`, `stale_as_of_run_id`,
  `stale_reason`, writes audit `analysis.marked_stale`, and notifies
  `analysis_invalidated` ("Assessment flagged stale — reassessment needed",
  dedupe `analysis_invalidated:{analysis}:{run}`), once per (analysis, run).
  The analysis result, status and contract snapshot are left untouched.
- `_drift` (`backend/app/evidence_reviews.py:110`) compares two inventory
  snapshots + contracts per group (resources by id, principals by arn,
  relationships/gaps as canonical-hash multisets, inventory_metadata, contract),
  with disclosure capped at `maximum` and `ordering_changed` detection.
- The live environment (`live_env.py`) ticks every 10 s, inserting a genuine
  order + payment + auth event + health check into `live-env/live.db`; the
  `_sqlite_db` adapter discovers one `sqlite_table` resource per table with
  `row_count` + `schema_sha256` in details.

## 2. Method

Own probe under `~/workspace/f07-work/`, one disposable SQLite app DB
(`legA/workspace.db`, head 0022, 37 tables), real temp-dir fixture projects,
real HTTP via TestClient + worker drain (`Worker.run_once()`), no production
source edits. Three sources on the same app:

- **Local** (`local_directory` on a 3-file project: `src/app.py`,
  `requirements.txt`, `README.md`): file-level drift legs A–D.
- **Cloud** (`cloud_import` on a JSON file holding the suite's
  `_joint_fixture` snapshot, names added exactly as `saved_assessment` does):
  the full genuine chain — contract via API, analysis via the analyze job,
  drift, stale marking, audit, notification.
- **Live** (`sqlite_db` on the live environment's `live.db`): genuine
  live-workload drift.

The local contract is direct-DB scaffolding (inserted exactly as the suite's
pinned test `test_reassessment_flagged_when_collected_resource_changes` does
it): `POST /api/contracts` 422s on a local snapshot by design, because
`validate_contract_references` (`main.py:196`) requires EC2/EBS workloads,
`recovery_point` backups and snapshot principals, which a local inventory has
none of. The cloud contract and analysis are fully genuine (API + worker);
the Leg E fallback was not needed.

## 3. Results

### Leg A — changed file (local): 7/7

Run 1: succeeded, discovered 4, new 4, coverage new=4, all resources
`last_change=new`. Changed `README.md` on disk → run 2
(`c589b02a-1c09-4706-9a4e-1f03bb78492d`): succeeded, changed=1, new=0,
removed=0; summary `reassessment_needed=True` with the local contract
(`d8423e62-7776-4287-97f6-61459af867e0`) in `contract_ids`; the README
resource `last_change=changed` with `details.sha256`
`fce0d0eb32cc23f205d7bd03ba93c200ab3e86028f857efd26c81b5156bc0e51`
recomputed from the actual file and matching; unchanged files keep
`last_change=new` (the column records the last change, not this run's);
run-2 observations: README `changed`, others `unchanged`; coverage
changed=1.

### Leg B — removed file (local): 6/6

Deleted `requirements.txt` → run 3 (`c2855247-1412-485b-906a-68811acf511d`):
succeeded, removed=1, discovered=3, **changed=1** — the directory resource
itself changed because its `file_count` went 3 → 2 (verified:
`last_change=changed`, `details.file_count == 2`). Summary flags the
contract (a removed id is in the changed ids). The removed resource row is
kept with `last_change=removed` (not deleted); observation `removed`;
coverage removed=1.

Run 4 (file still gone): 0/0/0, `reassessment_needed` False — the
already-removed guard means a still-missing file is not counted again.

### Leg C — added file (local): 4/4

Added `NEWFILE.md` → run 5 (`c00ad611-ad65-4131-ae57-feddfb5a63c5`):
succeeded, new=1, **changed=1** (directory `file_count` 2 → 3),
`last_change=new` for the new file, coverage new=1. Summary flags the
contract — because the *changed directory* is in the snapshot, not because
of the new file (the pure-addition negative is Leg E, run C5).

### Leg D — no-change run (local): 3/3

Run 6 (`640f9d63-90e2-4cd4-80f8-6d335ab6f813`): 0/0/0,
`reassessment_needed` False, coverage all zero. No false drift.

### Leg E — cloud drift → genuine stale marking, audit, notification: 22/22

- Run C1 (`15036e1d-7984-4509-bda9-3fb13d902879`): succeeded, discovered 6,
  new 6; the promoted payload keeps the fixture's ARN ids (workload
  `arn:aws:ec2:…:volume/vol-00000000000000001`, 2 × `kms_key`,
  `backup_vault`, 2 × `recovery_point`) and 3 principals.
- `POST /api/contracts` with the fixture body → **201** (genuine);
  `contract.created` audit written.
- `POST /api/jobs/analyze` → **202**; drained → job succeeded; Analysis
  `491e0e34-526f-468a-82b2-71640b2280d2` exists via API, status
  `holds_within_bounds` ("Recovery holds in the declared finite operation
  model", 0 findings), not stale before drift.
- Edited the inventory file (volume's properties gained
  `f07_drift: "run-C2"`) → run C2 (`8e379338-42cd-45ab-a260-322408493ff5`):
  succeeded, changed=1 (the volume), new=0, removed=0; summary flags **only**
  the cloud contract (`contract_ids == [38ccd779-263e-4f7e-891b-0018a07d7aee]`,
  the local contract is not leaked in); volume `last_change=changed` with the
  drift in details.
- The Analysis summary gains `reassessment_needed=True`,
  `stale_as_of_run_id == run C2`, `stale_reason` set; **result and status
  are byte-identical to before**; exactly **1** `analysis.marked_stale`
  audit; exactly **1** `analysis_invalidated` notification with dedupe key
  `analysis_invalidated:491e0e34…:8e379338…` and link
  `#/assessments/491e0e34…`; `GET /api/notifications?kind=analysis_invalidated`
  lists it (title "Assessment flagged stale — reassessment needed").
- Second drift (a `kms_key`'s properties) → run C3
  (`d1baffc3-d5df-4452-b372-e8a0651e115a`): changed=1;
  `stale_as_of_run_id` moves to run C3; audits **2**, notifications **2**
  (one per run, new dedupe key per run — no duplicate for the same run).
- No-change re-collect → run C4 (`34850dab-4fab-4870-af28-3351c7779c51`):
  0/0/0, `reassessment_needed` False, audits/notifications still 2/2.
- Pure addition (a third `kms_key` appended to the file) → run C5
  (`9926a355-572e-4220-a00f-6a43f539c1f0`): new=1, changed=0, removed=0,
  `reassessment_needed` **False** (the new id is not in the assessed
  snapshot), audits/notifications still 2/2. This is the clean negative
  the local source cannot give (its directory aggregates file counts).

### Leg F — live-environment drift: 10/10

`POST /api/live-environment/start` → 200, status `running`; live DB at
`legA/live-env/live.db`. `sqlite_db` source on it → run L1
(`02ac824b-3e6d-4c04-b69f-0abda001b820`): succeeded, 6 resources
(1 database + 5 tables); the `orders` table resource `row_count == 0`,
matching a direct read of the live DB. After 25 s of real ticks the live
DB grew 0 → **2 orders** (direct read). Run L2
(`9ed75c0a-8dc8-442b-a9f8-c7532393bf3f`): succeeded, changed=4 (all four
ticking tables: orders, payments, auth events, health checks); the orders
resource `last_change=changed`, `row_count == 2`, matching the live DB;
coverage changed=4. `POST /api/live-environment/stop` → 200.

### Leg G — `_drift` engine on genuine snapshots: 10/10

Called directly on run 1's vs run 2's real inventory payloads (same contract
body both sides, `maximum=100`):

- resources: changed=`[local://local_file/…/project/README.md]`, added/removed
  empty; principals empty; relationships unchanged (edges carry no file
  content); metadata: `collected_at` changed; **total 2, reported 2, not
  truncated**; contract unchanged.
- `maximum=1` → reported 1, truncated True.
- Reordered resources → `ordering_changed == ["resources"]`.
- Contract with an added key → `contract.added == ["f07_extra"]`.
- Cloud snapshots (run C1 vs C2): changed=`[volume ARN]`, **total 1** —
  the file's declared `collected_at` is identical in both runs, so there is
  no metadata drift for a re-collected file (correct behaviour, not a miss).

Labelled as a pure-function check on genuine snapshots, not a driven
requalification (F08's flow was not touched).

### Leg H — reporting surfaces, authz, persistence, concurrency, failure: 17/17 + 1 finding

- `GET /runs` exposes run 2's summary (`reassessment_needed` + contract ids);
  `GET /resources` exposes per-resource `last_change` (README `changed`,
  requirements.txt `removed`, NEWFILE.md `new`, directory `changed`);
  `GET /api/analyses/{id}` shows the stale summary; source coverage reflects
  the latest run.
- Collaborator: GET runs/resources/analyses/notifications → 200;
  `POST /sync` → **403**, `POST /api/contracts` → **403** (both owner-only);
  unauthenticated GET runs → **401**.
- Persistence: a fresh app on the same DB still shows the stale flag and the
  run summaries.
- Failure: a source whose directory was deleted after a successful run →
  next run **failed** (0/0/0, no false drift), audit
  `data_source.collection.failed`, source status `error`, no new stale
  audits. The failed run also produced one `job_failed` notification
  (dedupe `job_failed:5a49feb6…`) — observed, not a separate leg.
- Concurrency: see §6 (the finding).

### Leg U — frontend (read-only browser pass, worker off): 7/7

Real uvicorn server on port 8472 serving the real built dist, headless
Chromium, real owner login:

- `#/assessments`: banner **"1 assessment needs reassessment — their
  evidence changed after they were run. Reassess before relying on the
  result."**; "Show only assessments needing reassessment" checkbox;
  per-row **"Stale — needs reassessment"** on "F07 cloud drift contract"
  (result "Holds within bounds"); **Reassess** button present — **not
  clicked** (F08's flow). Screenshot `browser/assessments.png`, read back.
- `#/data-sources/{local}`: runs table **"Reassessment needed"** column
  (headers render uppercased) with Yes for drifted runs and No for clean
  runs — all 8 runs' values match the API probe. Screenshot
  `browser/datasource.png`.

The browser pass necessarily logs in (writes a session +
`session.started` audit); the evidence counts are unchanged afterwards
(runs 17, jobs 18, analyses 1, `marked_stale` 2, notifications 3).

## 4. Probe-side corrections (owned)

All four first-run failures were my probe's bugs, corrected and re-run green:

1. Cloud run C1 failed validation — the fixture snapshot has no `name`
   fields; `saved_assessment` adds them the same way I now do.
2. `POST /api/jobs/analyze` 422 — the fixture bounds' `max_states`
   exceeds the current Bounds cap; clamped to 20000 / timeout 10 exactly
   as `saved_assessment` does.
3. The analyze job failed with EOFError — the worker spawns the analysis
   in a subprocess that re-imports `__main__`; my flat probe script
   re-ran on import. Wrapped the probe body in `main()` + the
   `__name__ == "__main__"` guard; the genuine analyze job then succeeded.
4. Browser pass: login button is `button.auth-submit` (not
   `button[type="submit"]`); the app does not rewrite the hash on login
   (wait on the workspace shell, not a URL change); the analyses list
   loads async (wait for the row, not the tab label); table headers render
   uppercased (match `REASSESSMENT NEEDED`, not the source casing).

## 5. Observations (not defects)

- `last_change` records a resource's last change, not this run's change:
  unchanged files keep their previous value (`new`/`changed`) across later
  runs; the per-run change is on `ResourceObservation.change_kind`.
- Adding/removing a file changes the directory resource too (its
  `file_count` is part of its details), so a local addition/removal flags
  the contract through the directory even though the new file itself is
  not in the snapshot.
- For `cloud_import`, the promoted payload carries the file's declared
  `collected_at`, so re-collecting the same file produces no metadata
  drift — only the edited resource drifts.
- The live environment's first collection can legitimately see 0 orders:
  the first tick fires 10 s after start.

## 6. FINDING — parallel syncs race: two jobs for one sync event

**Reproduced 2/2 attempts** (the first attempt and the final run, always
`[202, 202]`).

Two simultaneous `POST /api/data-sources/{id}/sync` (owner) on the local
source both returned **202** and created **two distinct queued collection
jobs** (`9eae1330-40ea-424c-b807-6343eba94725`,
`85761edd-6c91-45d5-84e6-4646824d9671`). Draining both: the first run
(`991b10be-2020-4e8e-b4ff-0588071a0a27`) absorbed the change (changed=1);
the second (`ff9cf439-ab9a-4fb5-b93d-715e3ef449b7`) is a redundant no-op
(0/0/0, `reassessment_needed` False, no false drift, no extra stale
audits or notifications).

**Root cause, read from the code** (`main.py:886-914`, `sync_data_source`):
the endpoint checks for an active collection job and then calls `save_job`
as check-then-create with no serialization — both requests pass the check
before either commits, so the "return the existing job with 200" dedup
never sees the other. Sequential duplicates are correctly deduped (F06
Leg C: repeat queues return the existing job); only simultaneity races.

This is the same defect class F01 found in the retry path (MATATA,
Addendum 121, GPT 2 confirmed): the duplicate SELECT runs before
`reserve_job_admission`, the only serialization point, so both pass the
check before either commits. The sync path shares the shape — its
duplicate check runs before any admission lock and is never re-checked
after it.

**Bounded impact:** one redundant collection run + one redundant inventory
per race; no data corruption, no false drift, no double flagging, no
duplicate audits/notifications; the scheduled path (`queue_due_collections`,
F06) re-checks per source sequentially and is unaffected. **Suggested fix
(not applied):** re-check for an active job after the admission lock (or
serialize syncs per source), the same fix F01 suggested for retries.
Whether to fix is Mohit's decision; GPT 2 flagged F01's defect the same way.

## 7. Limitations

- SQLite only; no `postgres_db` source was drifted (the scheduler and the
  drift comparison are kind-agnostic, but the Postgres leg was not run).
- Adapters exercised: `local_directory`, `cloud_import`, `sqlite_db` only
  (no `git_repo`, `app_logs`, `release_artifacts`, `backup_repo`,
  `sbom_import`, live AWS).
- The cloud inventory is the suite's `_joint_fixture` (synthetic
  AWS-shaped data, labelled as such); the drift itself is genuine — the
  file was really edited on disk and re-collected through the real adapter.
- The local contract is direct-DB scaffolding (the suite's own pinned-test
  pattern); `POST /api/contracts` cannot create one on a local snapshot
  by design (§2).
- Browser pass in headless Chromium on the VM, dist as built; the worker
  was off for the pass (read-only).
- F08 boundary respected: no reassessment was run, the Reassess button
  was not clicked, and the monitor/evidence-review requalification flow
  was not driven. `_drift` was checked as a pure function on genuine
  snapshots only.
- No Mac deployment; no qualification verdict claimed.

## 8. Evidence

- Probe: `~/workspace/f07-work/probe_f07.py` (spawn-safe, `main()` guard);
  results `~/workspace/f07-work/f07_results.json` — 89 passed, 0 failed,
  1 finding.
- Browser: `~/workspace/f07-work/browser_check.py`,
  `~/workspace/f07-work/browser/browser_results.json` (7/7),
  `browser/assessments.png`, `browser/datasource.png`; server log
  `browser/server.log` (uvicorn stopped, no listener on 8472).
- App DB (retained): `~/workspace/f07-work/legA/workspace.db` —
  sha256 `36a77b411eb30c0b3f199b3e614d4e5cc9341ef87f0d6527b6059f401d4176a5`
  at probe end (37 tables, head 0022, 17 runs, 2 `marked_stale` audits,
  2 `analysis_invalidated` notifications + 1 `job_failed`);
  post-browser sha256
  `958b9011cc4d6a45bc263cff2699a8f5d30015818c2c5994a7baf61cbeb361b1`
  (only my own browser logins' sessions/audits differ).
- Key ids: local source `c46f163b-0672-42dd-a272-94909294df49`; local
  contract `d8423e62-7776-4287-97f6-61459af867e0`; cloud contract
  `38ccd779-263e-4f7e-891b-0018a07d7aee`; analysis
  `491e0e34-526f-468a-82b2-71640b2280d2`; cloud runs C1–C5
  `15036e1d…`, `8e379338…`, `d1baffc3…`, `34850dab…`, `9926a355…`;
  live runs `02ac824b…`, `9ed75c0a…`.
- Regression: `tests/test_data_collection.py` 47/47 passed in 57.87 s
  (`TMPDIR=/var/tmp`).
- No source file in `integrated/` changed during the F07 window
  (files modified since the probe started at 06:17 UTC: only the F08 and
  F07 acceptance reports — GPT 2's F01 fix to `gaps_retry.py` landed at
  06:06 UTC, before the probe started, and touches only the retry path,
  not the sync path §6 concerns); only this report file was written by F07.
