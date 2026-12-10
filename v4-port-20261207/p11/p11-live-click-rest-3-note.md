# P11 live click test — batch 3: Overview, Contracts, Contract detail, Incidents, Audit Logs

Date: 2026-12-07. VM only. MacBook verifies before anything counts as landed.

## Result

**76 passed, 0 failed** in one full run, one browser session, fresh mock
(Vite 5197, mock 8024). Per leg:

| Leg | Passed | Focusable walk |
| --- | --- | --- |
| P-02 Overview | 11 | 50 |
| P-17 Recovery Contracts | 11 | 52 |
| P-18 Contract detail (incl. editor) | 22 | 53 |
| P-25 Incidents | 21 | 51 |
| P-26 Audit Logs | 11 | 41 |

No product failures found in this slice. No console/page errors except the
incidents leg's two expected refusal responses (409 illegal status jump,
404 invented decision alternative), whose failed fetches log console errors
as their mechanism — the same class as batch 2's expected 409s and batch 1's
expected 401.

Solo-leg runs before the full run gave the same counts (11/11/22/21/11);
the full run reproduced them exactly.

## Sources and limitation

- Mac checked 2026-12-07: **offline**; last seen
  `2026-12-07T13:16:29.802450196+00:00`. Do not claim a fresh Mac read for
  batch 3. The test ran against the P11 inventory's byte-copied Mac
  frontend files plus the fresh merged App from the session-expiry task.
- `App.tsx` — 56,255 B, md5 `adef916267749ad8e05a3359e22f0355` (merged
  Microsegmentation App). It contains Overview and Audit Logs. It does
  **not** contain the session-expiry fix.
- `Contracts.tsx` — 28,643 B, md5 `1a71d4247760e18e5a2b07b6ff0b6900`
  (Contracts list, ContractDetail, ContractEditor).
- `Incidents.tsx` — 12,763 B, md5 `8d6f1fecd07e416dfe067cad2c659cc5`.
- `api.ts` md5 `ae35912ebed82602d54b205e5f255781`; `types.ts` md5
  `6b10a1d6c61fddca6f3f5019704ce4e6`; `components.tsx` md5
  `01d0ecfed8ca43e9ff76c09e568d422c`; `pagination.tsx` md5
  `7e2ea900fc932bfebc5cf59b13b1acc7`.
- `ContractReadiness.tsx` copied from the P11 inventory `mac-frontend/`
  into the wired `src/`; it is imported by `Contracts.tsx`.
- `capabilities.ts` was **not** in the P11 inventory `mac-frontend/` copy
  (the inventory extractor captured `.tsx` files). The wired tree uses the
  same `capabilities.ts` copy earlier batches used, md5
  `ec707d924dbb5819215659c0549fa668` observed 2026-12-07. State this source
  limitation; the editor's capability limits were not re-read from a fresh
  Mac copy.

## Probe: real E12 data through real Mac backend code, real owner session

Script: `probe_fixtures3.py` in this work dir.

**Do not casually re-run `probe_fixtures3.py`.** It recreates the disposable
DB and every created id changes (retry job, new contract, new incident).
The captured fixtures and manifest are the evidence for this batch.

Method:

- Original E12 DB: `/home/hatch/workspace/e12-work/runtime/cloudsentinel.db`.
  It was never written.
- Disposable copy: `fixtures/e12-disposable.db`, migrated 0022 → 0026 with
  the Mac backend's own migrations (Alembic driven directly,
  `config.attributes["database_url"]` set explicitly).
- Mac backend copy: `~/workspace/v4-work/p4-extend/r2-obligations-mac/mac-backend/`
  (symlinked as `backend` in this work dir so `backend.validation...`
  imports resolve).
- Auth is **real** in batch 3, unlike batch 2's bypass: workspace
  admin/owner id read from the disposable DB
  (`e73dd591-4a36-4118-94e2-e40c0fb08c84`), a genuine `LoginSession` row
  inserted for that user, TestClient carrying a real `csx_session` cookie,
  mutations sending a real CSRF header computed by backend `auth.csrf`.
  Session user observed: `admin@example.test`, role `collaborator`; the
  owner gate passes because workspace `admin_id` equals that user id.
- GET fixtures captured before mutations; post-mutation GETs after.

Supplementary GET-only probes (safe to re-run; no mutations, pristine ids
do not change): `probe_c2_inventory.py` (second contract's inventory
detail), `probe_audit_page2.py` (audit page 2 + the cursor reaching it).
Their supplementary disposable DBs were deleted after the runs.

### Real pristine data observed

- Overview counts: inventories 37, resources 224, contracts 8, analyses
  25, active_jobs 0, findings 288, data_sources 15, telemetry_events 129,
  sbom_findings 30, live_transactions 30.
- Overview coverage_summary: 9 components. First items observed in the
  browser: Operation Semantics, Containment, Application, Timing.
- Jobs page 1: 50 rows, `has_more: true`; 49 succeeded, 1 failed. Kinds:
  analysis 14, local_lab 10, recoverability 9, sbom_scan 6, collection 4,
  evidence_review 3, reassessment 2, hardening 2. 47 jobs have `result_id`.
  The one attention job is failed `collection` job
  `43e6c6ee-bbb3-490f-8119-4e3322ef25f9`, no result_id.
- Contracts: 8. First is "Generated reference-only recovery contract",
  snapshot `5ac79598-8a7e-4bc7-90e8-7b3679c933cf`, two recovery-point ARN
  backups, required keys empty, RPO 60. Search `Generated` returns 1;
  search miss returns 0.
- Contract 1 readiness inputs: workload is an `ebs_volume` present in the
  snapshot; both backups present as `recovery_point`; compromised
  principal `ModelAttacker` present; recovery principal `ModelRecovery`
  present; independent principal not selected; restore role `ModelRestore`
  present; validation declared; incident_at and collected_at both
  `2026-10-11T00:00:00Z`; snapshot resources 6, principals 3, gaps 0.
  Expected readiness: Ready to assess.
- Contract 2: "E08 combined trap contract", snapshot
  `74ed7c5e-09b5-416b-a20a-5f1066d6b72a`, workload `i-payments`, 3 backups,
  2 keys. Its inventory detail captured separately: "E08 combined trap +
  release", resources 9, principals 2, gaps 0.
- E01 editor snapshot: "E01 demo-inventory · 2026-12-03", id
  `d8917886-b0c1-43f3-88f4-a1c59bf3aaef`; resources 8, principals 2, gaps 0;
  workloads PaymentsServer (`i-payments`, ec2_instance) and
  PaymentsDataVolume (ebs_volume); backups 3; keys 2.
- Incidents pristine: **only 2**, not 3. Resolved Requests incident and
  open PyYAML incident. The PYSEC incident in batch-2 fixtures was
  probe-created on batch 2's disposable copy. Search `PyYAML` returns 1;
  status open returns 1; status resolved returns 1; search miss returns 0.
- Requests incident pristine details: 3 evidence links; recovery decision
  alternative `1.0@archive`, source `lab`, selection_status `selected`.
- PyYAML incident pristine details: 0 evidence links; no recovery
  decision.
- Audit: original E12 DB counted **529** `audit_events`. Page 1 has 50
  rows, `has_more: true`, next_cursor begins
  `WyJhdWRpdF9ldmVudHMi`. Page 2 has 50 rows, `has_more: true`, zero id
  overlap with page 1. Search `incident` returns 9 real rows, but none are
  in pages 1–2; they live deeper in the 529-row list. Search miss returns 0.
- Capabilities: version 1. Contract limits observed from schema: name
  min 1 max 160; validation description min 1 max 5000; artifact reference
  max 2048; RPO integer min 0 max 5,256,000; RTO integer exclusive min 0
  max 5,256,000; backup_ids minItems 1 maxItems 100; required_key_ids
  maxItems 100; required_operations maxItems 200; measured restore minutes
  exclusive min 0 max 100,000.

### Real mutation results (Mac backend endpoint code, disposable DB)

- Retry failed collection job: POST `/api/jobs/{failed}/retry` → **202**,
  new job `e614038c-98a7-4333-8f6b-bcb425d4fadd`, kind `collection`, status
  `queued`.
- Create contract: POST `/api/contracts` → **201**, id
  `913fbaa9-c59a-4719-8ac2-3c72dc6dd176`, version 1. Body used the E01
  snapshot, workload `i-payments`, compromised DevOpsRole, recovery
  RecoveryRole, backup `rp-a`, key `key-x`, RPO 60, RTO 120, incident_at
  `2026-12-03T10:00:00Z`, destination account/region from the E01
  snapshot, declared validation. Contracts after create: 9.
- Edit created contract: PUT with `If-Match: 1` → 200, name "Click-test
  recovery contract (edited)", RPO 30, version 2.
- Report incident: POST `/api/incidents` → **201**, id
  `17e62c0f-a601-47fe-866b-397b8036c7e6`, kind manual, severity high,
  title "Click-test incident report", status open. Incidents after
  report: 3.
- Status moves: PyYAML open → investigating 200; Requests resolved → open
  (reopen) 200; new incident open → resolved **409**, exact message
  `Incident cannot move from open to resolved; allowed next states:
  ['investigating']`; new incident open → investigating 200.
- Attach evidence to PyYAML: note attach 200; analysis attach with
  reference `3e92f935-4998-466a-86f6-bcde6ce20e59` 200. After both, the
  PyYAML incident has 2 evidence links.
- Recovery decision: first attempt used contract 1's backup id as the
  alternative with source `analysis` and correctly got **404**
  `No recorded recovery selection for that alternative` — a contract backup
  id is not a recorded selection. E12 `recovery_selections` has 4 rows, all
  source `lab`: `1.0@archive` selected, `3.0@backup` approved,
  `2.0@backup` approved, `2.0@archive` approved. Successful decision used
  alternative `2.0@backup`, source `lab`: 200; selection_id
  `75410e93-1e8f-49ae-b25f-3ab1c024d122`, selection_status `approved`.
- Delete created contract: DELETE → **204** after the CSRF header was
  supplied. An earlier probe attempt without CSRF correctly got 403
  `Session verification failed; refresh and try again`. Contracts after
  delete: 8.
- Final incidents after all mutations: Click-test incident report =
  investigating; Requests incident = open; PyYAML incident = investigating.

Probe bugs fixed during capture, not backend defects: missing `backend`
symlink; wrong session path `/api/session` (correct: `/api/auth/session`);
initial assumption of two pristine open incidents (corrected: only 2
incidents total); create expected 200, real status 201; report expected
200, real status 201; recovery-decision alternative initially wrong;
delete initially missing CSRF, then expected 200, real status 204.

## Harness

- Work dir: `~/workspace/v4-work/p11-live-click-rest-3/`
- Mock: `verify/wired/mock_backend_8024.py` (port 8024); check script:
  `verify/wired/check_click3.py` (legs `overview`, `contracts`,
  `contract_detail`, `incidents`, `audit`, `all`); Vite port 5197,
  proxy `/api` → `http://127.0.0.1:8024`.
- Wired `npx tsc -b`: **0 errors**.
- Mock self-check: **9/9** filtered endpoints exactly matched captured
  fixtures (contracts q=Generated, contracts q=miss, incidents
  status=open, status=resolved, q=PyYAML, q=miss, audit q=incident,
  q=miss, audit page 1).
- Mock state transitions:
  - contracts: pristine 8 → create appends the real created contract
    (201) → PUT applies the real edit (200) → DELETE removes it (204).
    After create+edit+delete the list equals contracts-after-delete.
  - incidents: pristine 2 → report appends the real created incident
    (201) → status/evidence/decision POSTs apply the real captured
    responses. The status machine is enforced exactly as the backend.
    After the leg sequence the list equals incidents-after-all.
  - jobs: pristine 50; retry returns the real created job (202) and marks
    the row retried; no list re-read on retry.
  - audit: static/read-only. Page 1 and page 2 served from real fixtures
    via cursor. Tested q=`incident` and q=miss served verbatim from
    captured filter fixtures, because the real incident matches live beyond
    the first 100 rows. Other q values are computed over the known 100 rows.
  - analyses detail served from batch-2 `analysis-details.json` (a dict
    keyed by analysis id) so Overview recent-assessment click and All-jobs
    navigation render real detail/list data.
  - overview counts stay the pristine fixture; the mock does not recompute
    them after create. Recorded as a mock limit.
  - The mock ignores some request-body details and returns captured
    responses, except where it validates the status transition, evidence
    kind/reference, and decision alternative/source. In particular, the
    check script's incident message text differs slightly from the probe
    message, and the editor incident time is entered as local datetime;
    the mock still returns the captured created rows. Browser actions are
    real clicks against recorded real responses, not a live backend
    revalidation of every body field.

## Per-leg behaviour

### Overview (11/11, walk 50)

- Metrics render 37/224/8/25; compact metrics 15/129/30/30.
- Coverage lists 9 components, including Operation Semantics and
  Containment (title-cased by `label()`).
- Recent inventories show 4; the 4th click opens E08 joint fixture detail.
- Recent assessment click opens the first analysis detail, heading
  contains "E06 completed safe".
- Attention panel shows the failed Collection job; Retry queues and shows
  "Retry queued".
- All jobs opens the assessments jobs tab (checked after waiting for the
  jobs table's Retry button).

### Contracts list (11/11, walk 52)

- List shows 8 rows, "8 records shown". Search Generated narrows to 1;
  search miss shows "No matching contracts"; clearing restores 8.
- Previous/Next disabled on the single page; Refresh list keeps 8.
- Contract name is a **button**, not a link; it opens the detail.
- Create opens the editor modal ("Define a recovery contract"); Cancel
  closes it.

### Contract detail + editor (22/22, walk 53)

- c1 detail renders the readiness panel, "Ready to assess", reference
  rows, 0 recorded gaps.
- Run assessment opens the App-level Analyze dialog ("Run a recovery
  assessment"); the leg opens and cancels it and does **not** submit,
  because Assessments is a later batch.
- Back returns to the list; c2 detail renders with its readiness panel.
- Editor: account/region auto-filled from the snapshot.
- Refusals, all observed live:
  - measured validation without an artifact: refused by **native
    validation** — see finding 1 below.
  - invalid JSON metadata: refused with "Metadata must contain valid JSON."
  - no backup selected: refused with "backup ids must contain between 1
    and 100 entries."
- Create saves (201), navigates to the new detail, toast "Recovery
  contract saved.", new detail readiness "Ready to assess".
- Edit saves the new name ("Click-test recovery contract (edited)") and
  RPO 30, toast again.
- Delete returns to the list with 8 rows.

### Incidents (21/21, walk 51)

- List shows 2 rows; search PyYAML narrows to 1; search miss shows the
  empty state; filters cleared restore 2; status Open shows 1, Resolved
  shows 1, All restores 2.
- Report posts and notices; list becomes 3.
- Status moves: open → investigating succeeds; resolved → open (reopen)
  succeeds; open → resolved refused with the real 409 and exact message;
  new incident open → investigating succeeds.
- Requests row shows its recorded decision (`1.0@archive`, lab ·
  selected) and 3 attached evidence.
- Note attach succeeds and shows 1 attached; analysis attach succeeds and
  shows 2 attached (row-scoped to the PyYAML row).
- Decision refuses an invented alternative with the real 404; records the
  real lab selection `2.0@backup` / `lab · approved`.
- Final list: 3 rows, 2 investigating + 1 open; Refresh list keeps 3.

### Audit Logs (11/11, walk 41)

- Page 1 shows 50 rows; Next enabled; page 2 shows 50 different rows
  (zero id overlap); Previous returns to page 1.
- Search `incident` shows 9 rows; JsonView expands the
  `incident.reported` row details (the first incident-search row has empty
  details and no JsonView); search miss shows 0 rows; clearing restores
  50; Refresh list keeps 50.
- The table shows the action's label ("Incident Reported"), not the raw
  action string, and the JsonView summary reads "Details" (ActivityPage
  passes `title="Details"`).

## Behaviour as shipped, recorded not fixed

1. **The editor's React-level measured error is unreachable through the
   browser UI.** When evidence_status is `measured`, the restore-duration
   and artifact inputs are native-`required`, so the browser blocks the
   submit before the save handler runs. The app's message ("Measured
   validation requires a restore duration and an evidence artifact
   reference.") is dead code behind native validation. The refusal still
   happens — via the browser's own validation — and the leg asserts the
   artifact input is invalid and the modal stays open with no create
   posted. Not a product failure in the click-test sense; the message
   itself can never be shown by clicking Save.
2. **The incidents decision 404 is shown twice**: the page-level
   ErrorBanner and the modal's own ErrorBanner both render the same
   message. Cosmetic duplication, same mechanism as the status-move error
   path.
3. The contract editor's principal selects cannot be located by label
   alone in a test: their accessible names include option text, so
   "Recovery principal" matches both the Recovery principal and the
   Independent recovery principal selects. The leg pins them by XPath
   label span. This is a test-locator fact, not a page defect.
4. Same class of test-locator fact: the incidents "Note" label matches
   both the Evidence kind select (its options include "Note") and the Note
   textarea; the decision modal's "Source" label matches the nav "Data
   Sources" link as well as the modal's select. The leg scopes modal
   fields to the dialog and the Note field to the textbox role.

## Harness/script fixes during batch 3 (not page defects)

- Playwright explicit Chromium executable path (headless-shell missing).
- Coverage assertion corrected to title case ("Operation Semantics").
- Recent inventory/assessment clicks wait for the detail heading, not
  just the URL (detail data loads asynchronously).
- All-jobs assertion waits for the jobs table Retry button.
- Contracts name control is a button, not a link.
- Walk helper replaced with the batch-1/2 poll-tolerant helper (click
  body at 10,10, Tab repeatedly, no mid-page re-click). The earlier custom
  walk restarted at the top and only reached 10 focusables on Overview;
  the corrected helper reached 50.
- Principal selects pinned by XPath label span (see finding 3).
- Analyze dialog assertion uses the title "Run a recovery assessment".
- Back-to-list waits for the heading; create-save waits for the new
  contract heading after the URL change; delete waits for "8 records
  shown".
- Incidents report waits for the new row title after the notice;
  evidence/decision assertions are row-scoped to the PyYAML/Requests rows.
- Audit JsonView step targets the `incident.reported` row, not the first
  row (first incident-search row has empty details).
- Mock: `analysis-details.json` is a dict keyed by id, not a list; page
  envelope includes `limit: 50`.
- List-load races fixed by waiting for "N records shown" before counting
  (contracts, incidents, audit) — the heading renders before the table
  loads, and in a full run the fetch lands after the immediate count.
- Per-leg error-list clearing in `main()`: in a full run the incidents
  leg's expected 409/404 console errors otherwise leak into the audit
  leg's error check. Each leg's check now sees only its own leg.
- The save handler checks the backup count before the measured/JSON
  validations, so the refusal sequence fills a backup first and unchecks
  it only for the no-backup refusal.

## Screenshots (read back before writing this note)

- `verify/wired/click-overview.png` — Recent assessments + Jobs requiring
  attention with the failed Collection job and Retry.
- `verify/wired/click-contracts.png` — 8 rows, "Page 1 · 8 records shown ·
  End of results".
- `verify/wired/click-contract-detail-c1.png` — "Ready to assess" with
  reference rows Present.
- `verify/wired/click-contract-detail-new.png` — created contract detail,
  "Ready to assess", toast "Recovery contract saved."
- `verify/wired/click-incidents.png` — final 3 rows (Requests open /
  1.0@archive / 3 attached; PyYAML investigating / 2.0@backup / 2
  attached; Click-test investigating), notice "Recovery decision recorded
  on the incident."
- `verify/wired/click-audit.png` — label-cased actions, "Details" JsonView
  summaries, "No evidence was supplied." on empty rows.

## Files

- Note: `~/workspace/v4-work/p11-live-click-rest-3/p11-live-click-rest-3-note.md`
- Probe: `~/workspace/v4-work/p11-live-click-rest-3/probe_fixtures3.py`
  (do not casually re-run), `probe_c2_inventory.py`,
  `probe_audit_page2.py` (GET-only, safe to re-run)
- Fixtures: `~/workspace/v4-work/p11-live-click-rest-3/fixtures/` (43
  entries incl. `probe-manifest.json`, `e12-disposable.db`)
- Mock: `~/workspace/v4-work/p11-live-click-rest-3/verify/wired/mock_backend_8024.py`
- Check: `~/workspace/v4-work/p11-live-click-rest-3/verify/wired/check_click3.py`
- Mac-current copies: `~/workspace/v4-work/p11-live-click-rest-3/mac-current/`

## Not landed

VM only. MacBook verifies before anything counts as landed. Mac was
offline throughout; no fresh Mac read, no Mac touch. Port 8020 (another
task's mock) was not touched. Servers stopped after the full run; ports
8024 and 5197 confirmed down.
