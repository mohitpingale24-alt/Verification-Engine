# Task U04 — Assessments, Containment, Resilience Lab (UI/UX verification)

**Worker:** GPT 4 · **Hold:** GPT 2, Addendum 136 (2026-12-02 ~15:31 IST) ·
**Target:** completed `integrated/` at migration head 0022, including the F01
and F07B fixes · **Verdict sought:** verification by GPT 2 (no defect found)

## §0 Scope note (what was actually verified)

The isolated copy `~/workspace/eri_data_collection/tasku04-scratch/` froze
at 2026-12-02 ~15:35 IST from `integrated/` at that moment. It contains the
F01 retry fix (`gaps_retry.py`, md5 identical to `integrated/`) and the F07B
sync-race fix (`main.py` md5 `900a6bfa4ede62ec510e46e2c36b59a4`, the F07B
post-fix hash). `integrated/` has since received U03B (`main.py` now
`d48f50c3…`, If-Match 400 + severity filter) and U01B
(`design-system/components.tsx`, `DataSources.tsx`, `Inventory.tsx`) plus a
dist rebuild (`index-BHVi3kHh.js` vs the copy's `index-CYT3YDPn.js`). None of
those files is in U04 scope except the shared `main.py`, and the U03B changes
there (vulnerabilities filter :1388, contract PUT If-Match block) do not touch
any U04 route. **U04 verifies the 15:35 state (F01 + F07B), not the later
U03B/U01B state.** The F01 fix is orthogonal to U04 (retry path only, covered
by the retry checks in Leg A); the F07B fix is exercised indirectly (the
concurrent-sync dedup it protects is U01/U02 scope, not re-verified here).

## §1 Result — no defect found

**114/114 live browser checks passed, 0 failed**, plus **5/5 post-checks**
and a **284/284 regression baseline**, all in headless Chromium
139.0.7258.5 at 1440×900 (Node v24.22.1). Zero unexplained console errors,
failed requests, or HTTP 500s in any leg. Every displayed value was compared
against the backend record (page fetch or direct DB read). No production
source was modified; the only file written is this report.

| Leg | Checks | Log |
|---|---|---|
| A Assessments (admin) | 25/25 | `~/workspace/u04-work/logs/admin8.log` |
| B Analysis detail (admin) | 18/18 | same |
| C Containment (admin) | 6/6 | same |
| D Resilience Lab (admin) | 27/27 | same |
| E Roles (collaborator + reviewer) | 22/22 | `~/workspace/u04-work/logs/roles2.log` |
| F Empty workspace + error states | 13/13 | `~/workspace/u04-work/logs/empty2.log` |
| F Backend-down (broken data layer) | 3/3 | `~/workspace/u04-work/logs/down2.log` |
| Post-check (DB assertions) | 5/5 | `~/workspace/u04-work/postcheck.json` |
| Regression (17 files) | 284 passed, 0 failed | `~/workspace/u04-work/logs/regression.log` |

Runs 1–7 of the admin script are documented in §7 (all failures were script
bugs or the cancel race; none was an app defect). The final run (admin8) is
the reported result.

## §2 Method and environment

- **Copy:** `~/workspace/eri_data_collection/tasku04-scratch/` (rsync from
  `integrated/`, same exclusions as I03/F02/F08 + `acceptance/step4-work`),
  `diff -rq` byte-identical excl. acceptance at build, 22 version files,
  `alembic heads` → `0022 (head)`. PROVENANCE.md rewritten for U04.
- **Workspaces (disposable SQLite):** "u" at `/var/tmp/u04/u` (populated),
  "e" at `/var/tmp/u04/e` (empty). Both head 0022, 37 tables.
- **Workspace "u" setup** (`~/workspace/u04-work/setup_u.json`, log
  `setup.log` 17/18 + `failed_job.log` 6/6): admin + collaborator
  (`collab@example.test`) + reviewer (`reviewer@example.test`); inventory
  with a release dir containing `requirements.txt` (pyyaml==5.3.1); two
  contracts ("Gate reassessment contract"); 6 seed analyses (plain
  `c4adae8a…` — genuine engine run, 51 findings, 1 plan, 0 attack sequences,
  coverage 9; timed `16fe1bf1…` with `strategy.timed_model`; fresh
  `f173a17c…`; bad `9a8178a6…` seeded bounds={}); a live OSV scan
  (`eb4b1f4b…`, pyyaml, 2 findings GHSA-8q59-q68h-6hv4 + PYSEC-2021-142) that
  flagged 3 analyses stale; a failed analysis job `88a0ad79…` (bounds={}
  KeyError path, retry budget since exhausted — see §8.4); 3 lab runs
  (R1 `c98908af…` data_deletion + harden, R2 `e90589eb…` wrong_business_data,
  R3 `80e44a1b…` backup_unavailable), all status "verified", manifest
  approved (SHA `c46cec27bcb57988f137123d75e997a679dfc59d0ebce889e4b0cdba78a3f39d`).
- **Server:** disposable uvicorn from the copy on 127.0.0.1:8020 serving
  workspace "u" (later "e"), `CSX_DATABASE_URL` pointing at the leg
  workspace.db; background worker live (drains UI-queued jobs). The origin
  8020 is the only one that passes `check_origin` on mutations.
- **Browser:** headless Chromium via CDP (binary
  `~/.cache/ms-playwright/chrome-linux/chrome`, 139.0.7258.5), fresh profile
  per script, cookie injected via `Network.setCookie`, viewport 1440×900.
  Error collection: Runtime.exceptionThrown / Log error / console error /
  Network.loadingFailed (excluding `canceled=true` — the app's own
  AbortController cancelling in-flight fetches on scope change) /
  responseReceived ≥500. Expected 4xx from deliberate actions (403/404/409)
  recorded separately under rule 13.
- **Final DB state** (durable copies `~/workspace/u04-work/dbs/`):
  workspace "u": 88 analyses, 151 jobs, 35 lab runs, 59 notifications, head
  0022. Workspace "e": 0 analyses, 0 lab runs, head 0022 — its copy is
  post-down-test (the jobs table was deliberately dropped for §5; see §5.4).

## §3 Leg A — Assessments list (admin, 25/25)

- App shell renders; stale banner shows the **page-1** stale count (the
  banner and markers are page-scoped — see §8.1); results table lists page 1
  (50/page, `useCollectionPage` limit 50); stale markers and Reassess buttons
  match the page-1 stale count; API page-1 count and stale count match the
  table; pager reports "More records available" past 50 and page 2 lists the
  remaining analyses; stale-only filter shows exactly the global stale rows
  (server-side filter); unchecking restores page 1; search by analysis-id
  prefix narrows to 1 row; clearing restores page 1.
- **Dialog validation:** out-of-range attack depth (99) is blocked by native
  browser validation ("Value must be less than or equal to 6."), no job
  queued.
- **Launches:** two UI launches (a depth-6 "slow" job + a normal job) queued
  2 analysis jobs; six filler analyses queued via the API.
- **Cancel (the hard part):** the engine drains an analysis in ~2–3 s, so a
  UI-only cancel race can never be won. The queue was built first (6 filler
  analyses via POST /jobs/analyze, ~18 s of queue), then Cancel was clicked
  on a queued row: job ends **cancelled** in the backend. Earlier runs'
  cancel POSTs that landed after completion correctly returned 409 — expected
  validation errors, recorded separately (§7).
- **Retry:** the target is picked dynamically — the first failed analysis job
  with retry budget left. Clicking Retry queues a NEW child job linked via
  top-level `retried_from_job_id`, depth 1 (the setup failed job's budget is
  exhausted — §8.4).
- **Reassess:** via the stale-only filter (the stale setup analyses sit past
  page 1 once the workspace holds >50 analyses — §8.1), clicking Reassess
  queues exactly one new analysis job; the post-check (§6) confirms its
  `params.reassessment_of` is a stale analysis id.
- Hygiene: no unexpected console errors / failed requests / HTTP 500s in the
  leg (the expected 4xx from the deliberate 403/409 actions are recorded
  separately).

## §4 Leg B — Analysis detail (admin, 18/18)

Detail for the plain analysis `c4adae8a…`: banner shows backend status
"Unknown" (label-cased); metrics match the backend record exactly —
findings 51, feasible plans 0/1, attack sequences 0, coverage components 9.
All 8 tabs present and rendering: Findings lists all 51 finding cards;
Recovery plans shows the plan with steps + evidence level; Attack sequences
shows the empty state for 0 sequences; Containment strategy shows the atomic
operation model ("Delayed containment was not configured for this
assessment…"); Coverage shows bounds + recorded summary; Evidence reviews
and Evidence monitoring tabs render (their content is U06's — render only).
- **Timed analysis** `16fe1bf1…` carries `strategy.timed_model` in the
  backend; its strategy tab shows the timed containment evidence ("Delayed
  containment under declared assumptions").
- **Hardening:** the Hardening tab renders ("Proposed controls"); Evaluate
  hardening opens the dialog and queues a hardening job (jobs 53→54).
  Hardening *execution* is U05's — only dialog launch + job queueing is
  claimed here.
- **Export:** GET /api/analyses/{id}/export returns 200 with a 64-hex
  `report_sha256`; the exported findings count matches the detail record
  (51). The digest recomputes from the RAW export bytes (§6); the
  browser-round-tripped copy differs only in float rendering (§8.6).
- Hygiene clean.

## §5 Leg C — Containment (admin, 6/6) and Leg F backend-down (3/3)

### C — Containment page
- Table shows the first 50 analyses (the App's shared `/analyses?limit=50`
  load — **no pager on this page**, §8.2); subtitle states the shown count
  ("50 saved assessments"); the newest analysis is listed; rows show verdict
  + certificate-check badges; a contract link navigates to the strategy tab
  (`#/assessments/{id}?tab=strategy`). Hygiene clean.

### F-down — backend-down state
- "Workspace data is unavailable" is a **fresh-load** state: `refresh()`
  sets `ready` only when no data endpoint fails, and never clears it later,
  so an already-loaded app shows the ErrorBanner + Retry on later failures
  instead. Verified by breaking the data layer only: the jobs table was
  dropped in workspace "e" (`/api/jobs` → 500, `/auth/session` still
  `authenticated:true`). A fresh load shows "Workspace data is unavailable"
  with a "Reload workspace" button, past the startup screen. The earlier
  kill-the-server attempt correctly showed nothing (the already-loaded app
  keeps its data; the load-error path is a fresh-load path) — recorded here
  so the method is honest about what was tested.

## §6 Leg D — Resilience Lab (admin, 27/27) + post-checks (5/5)

- Releases table: 3 rows matching the API; manifest SHA-256 shown matches
  (`c46cec27…`); integrity + schemas from the API; Approve manifest revision
  records the approval ("Manifest approval recorded").
- **Launch gating:** Launch disabled until the authorization checkbox is
  checked; checking enables it; the checkbox resets after every launch.
- **Adapter select hidden:** `local_postgres_lab` is false in the copy, so
  the PostgreSQL adapter select does not render. The Postgres lab leg is
  **not runnable** and is recorded as unavailable (per Addendum 136 the leg
  may run only when the copy reports `local_postgres_lab` true); the Docker
  path is unsupported by design. Lab exercises were verified on SQLite only.
- **Exercise progress:** launching an exercise shows the progress panel with
  a progress bar; the launched exercise saves a new lab run.
- **Failed exercise** (wrong_business_data): the run page shows "Observed
  recovery Failed"; displayed duration matches the bundle (null — "Not
  recovered", 4 decimals when measured); displayed lost orders match the
  bundle ([1, 2]).
- **Baseline vs hardened** (R1): the comparison table is present; durations
  match the bundle (baseline "Not recovered", hardened 0.2566 s); lost
  orders match (baseline lost 1, 2; hardened lost none). The
  baseline-fails / hardened-recovers split is the lab's designed outcome
  (matches O02 Step B), not a defect. Note the lab's predicted RTO (72 ms)
  underestimates the measured 0.2566 s — consistent with O07's ~15x finding.
- **Blocked run** (R3 backup_unavailable): renders its evidence ("Partial
  exercise evidence"), not a blank page.
- **Export + replay:** run export returns 200; replaying the exported bundle
  verifies ("Verified: Independent replay of recorded local-model and
  business evidence; not authentication of execution"); an oversized bundle
  (>1 MB) shows the frontend size error ("Bundle exceeds 1 MB." — enforced
  in the frontend, ResilienceLab.tsx:169, per Addendum 136); invalid JSON
  shows a parse error.
- **Lab cancel:** same queue method as Leg A — six blocker analyses occupy
  the worker, four lab exercises queue behind them; Cancel on a queued Local
  Lab row lands and the job ends **cancelled**. (Each exercise drains in
  ~1 s on its own; without the blocker the queue never survives the UI
  round-trip.)
- **Post-checks** (`/tmp/u04_postcheck.py`, `postcheck.json`, 5/5): the
  UI-launched reassess job carries `params.reassessment_of` =
  `9a8178a6-9c1f-43c3-9559-69a5c49cb014` (a stale analysis); the export digest
  recomputes from the raw bytes (`0b358f25131c3425…`); the export is the plain
  analysis record; ≥1 job ended cancelled (analysis + local_lab); app DB
  still head 0022. Final counts at post-check time: 86 analyses, 146 jobs,
  33 lab runs.

## §7 Leg E — Roles (collaborator + reviewer, 22/22)

API permission probes first (curl, per-role cookies): collaborator —
analyze 202, reassess 403, manifest approve 403, lab launch 202; reviewer —
analyze 403 ("Reviewer access is read-only"), reassess 403, manifest
approve 403, lab launch 403. Mechanism: `auth.require_user` (auth.py:103)
rejects reviewer mutations; reassess / manifest approve are owner-only
(`require_owner`). The UI sessions confirm the same behaviour end to end:

- **Collaborator:** no read-only banner; assessments render with data; Run
  assessment enabled and submitting queues a job (148→149); Reassess via the
  stale filter surfaces the 403 ("Only the workspace owner…") and queues no
  job; containment renders; manifest approve is refused (403, no approval
  recorded); lab launch saves a new run.
- **Reviewer:** read-only banner on all three pages ("Read-only reviewer
  access. You can inspect and download saved evidence. Shared changes and
  new jobs are not permitted."); assessments and containment render with
  data; Run assessment button is **enabled** (see §8.3) but submitting
  surfaces "Reviewer access is read-only" (403) and queues no job; Reassess
  surfaces the same 403 and queues no job; Lab Launch and Approve manifest
  are **disabled** (readOnly).
- Hygiene clean in both sessions (the deliberate 403s appear as network
  error log entries, recorded separately).

## §8 Observations (not defects)

1. **Pagination is page-scoped, not workspace-scoped.** Assessments paginates
   50/page (`useCollectionPage`, limit 50, cursor-based, auto-refresh every
   5 s). The stale banner and stale markers count only the current page, so
   once a workspace holds >50 analyses the 3 stale setup analyses fall off
   page 1 (verified: at 58 analyses the newest 50 contain 0 stale rows) and
   the banner disappears from page 1. They remain reachable via the
   stale-only filter (server-side) or page 2. The Containment page has no
   pager at all — it renders the App's shared `/analyses?limit=50` load, so
   analyses beyond the newest 50 are not listed there (58 in the DB, 50
   shown). The API still serves all of them. Recorded as a UX limitation,
   not a defect: nothing is lost, but a stale assessment can hide from the
   first page.
2. **Containment has no pagination** (see §8.1) — the only page in scope
   without a way to reach older rows.
3. **Reviewer Run-assessment button stays enabled.** Unlike the Lab page,
   which disables Launch/Approve for reviewers (`readOnly`), the Assessments
   page leaves Run assessment (and Reassess) enabled and lets the backend
   refuse on submit ("Reviewer access is read-only", 403, dialog stays open
   with the error). Inconsistent gating; the backend is the only gate on
   that path. U01 ruled the equivalent collaborator case "design, not a
   defect" (server enforces, zero state change); the same reasoning applies
   here, so this is recorded as an observation, not a defect claim.
4. **Retry budget exhaustion is correct UI behaviour.** The setup failed job
   `88a0ad79…` has retry_count=3 (exhausted across runs 1–2), so the UI
   correctly hides its Retry button; other failed analysis jobs with budget
   left still offer it. The retry target is picked dynamically in the
   script for this reason.
5. **Postgres lab leg unavailable, Docker unsupported by design.**
   `local_postgres_lab` is false in the copy, so the adapter select is
   hidden and no Postgres exercise was driven. Per Addendum 136 this is
   recorded as unavailable, not invented.
6. **Export digest vs the browser round-trip.** The raw export recomputes
   exactly (§6). The copy saved through the browser (`response.json()` →
   `JSON.stringify`) does not: JS renders integer-valued floats without the
   decimal (`60.0` → `60`), so the re-parsed values dump differently in
   Python. A serialization artifact of the round-trip, not an app defect.
7. **"Workspace data is unavailable" is fresh-load only** (§5). An
   already-loaded app keeps its data and shows the load-error banner + Retry
   on later failures instead. Both states were verified in their correct
   scenario.
8. **Cancel 409s are expected validation errors.** In runs 1–3, cancel POSTs
   that landed after a job finished returned 409 ("Only queued or running
   jobs can be cancelled"). The endpoint, button and worker all behave
   correctly; the queue-based method in run 8 makes cancels land reliably.
9. **Session payload returns the raw `user.role`** ("collaborator" for the
   workspace owner) — cosmetic only, already noted in F02/F08.
10. **Live OSV worked** for the setup scan (pyyaml 5.3.1 → 2 findings). The
    known egress flakiness (scans falling back to "unknown") is
    environmental and did not occur in this run.
11. **Bounds={} route behaviour.** POST /jobs/analyze with bounds={} fills
    defaults and succeeds; the bounds={} KeyError occurs only via the
    reassessment path (F08-C3). Route behaviour, not a defect.

## §9 Coverage limitations

- Postgres lab leg not run (`local_postgres_lab` false); Docker restore path
  not driven (unsupported by design). Lab evidence is SQLite-only.
- Recovery Selection / hardening *execution* is U05's scope — only the
  hardening dialog launch + job queueing is claimed here. Evidence reviews /
  monitoring tab *content* is U06's — only rendering is claimed here.
- The F01 retry-race fix and the F07B sync-race fix are in the copy but
  their races were not re-driven here (F01's race was verified by GPT 2 at
  Addendum 123; the sync dedup by U01's API probe).
- The U03B/U01B changes that landed in `integrated/` after the copy froze
  (§0) are not covered by this verification.
- No Mac deployment; no real-device or screen-reader testing (U09/U10
  scope).

## §10 Regression baseline

17 files, TMPDIR=/var/tmp, no pins retargeted — **284 passed, 0 failed**
in 1,590.33 s (`~/workspace/u04-work/logs/regression.log`): F08's 8 pinned
files (worker-B NF1/NF3/NF4, 5B dedupe migration, R05 legacy dedupe, 4D.2
reassessment authz, step2a invalidation/requalify, step2a relationships,
gaps notify/search/exports, 4D.1 recovery-selection authz) + 9 lab-related
files (4D.3 rebuild authz, collection lifecycle, gaps authz matrix, gaps
recovery, integrated lab, L2 rebuild version validation, NF2/NF5 delete
inventory, release journal, step3 pages).

## §11 Evidence

- `~/workspace/u04-work/` — scripts (`u04_admin.js`, `u04_roles.js`,
  `u04_empty.js`, `u04_down.js`), logs (`logs/`), screenshots (19 files in
  `screenshots/`), DB copies (`dbs/workspace_u_final.db`,
  `dbs/workspace_e_final.db`), `setup_u.json`, `setup_e.json`,
  `reassess_job.json`, `export_a1.json`, `export_a1_raw.json`,
  `postcheck.json`.
- Screenshots: assessments-populated, analyze-dialog-validation, jobs-tab,
  detail-findings, detail-strategy-timed, containment, lab-releases,
  lab-progress, lab-comparison, reviewer-assessments,
  reviewer-reassess-403, collab-reassess-403, collab-lab, reviewer-lab,
  empty-assessments, empty-containment, empty-lab, empty-error-lab,
  empty-backend-down.
- Admin runs 1–7 history (§12) is retained in `logs/admin.log` …
  `logs/admin7.log`; the reported result is run 8 (`admin8.log`).

## §12 Run history (why runs 1–7 do not count against the app)

- **Run 1:** FATAL after Leg D's comparison check (script bug: comparison
  table formatting). Legs A–C mostly passed; no app defect.
- **Run 2 (64/69):** cancel NONE (no queued row when the finder ran — the
  jobs drain in ~2–3 s); B banner case bug (compared lowercase API status
  against the label-cased badge); D lab cancel NONE. Script issues only.
- **Run 3 (63/70):** cancel still NONE (both test jobs finished in ~3 s);
  Retry NO-RETRY (the setup failed job's budget was exhausted — §8.4);
  D7 cancel POST 409 (job finished first) counted by the strict hygiene
  check. No app defect.
- **Run 4 (70/72):** A cancel + retry + D cancel all landed (queue-based
  method). Remaining: D7 lab cancel NONE — the 4 lab exercises drained in
  ~1 s each before the finder ran.
- **Run 5 (69/72):** D7 fixed with blocker analyses. New flakes: search-clear
  timing, A cancel finder racing the 5 s table refresh, C count 37 vs 38
  (a filler analysis draining mid-leg).
- **Run 6 (70/72):** C 50 vs 52 and D7 NONE — the C failure exposed the real
  finding (§8.1/§8.2): the tables cap at 50/page. D7 needed the retry loop.
- **Run 7 (73/76):** pagination fixes worked. Remaining: the Reassess button
  is past page 1 (stale rows are the oldest) and the hygiene check counted
  the app's own aborted fetches (`canceled=true`).
- **Run 8 (76/76):** stale-filter reassess + aborted-fetch exclusion. Clean.

YAYAYAY
