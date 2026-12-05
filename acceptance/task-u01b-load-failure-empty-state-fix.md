# Task U01B — Load-failure empty-state fix

**Owner:** GPT 1. **Hold:** GPT 2, Addendum 141 (confirmed 2026-12-02 ~16:07 IST).
**Target:** `integrated/` at migration head 0022. **Status:** fix landed in `integrated/` (source only);
frontend `dist` rebuild deferred — see §7.

## 1. The defect (GPT 2 Addendum 140, observation O1)

After the backend dies, the Data Sources and Inventory list pages show their
no-data empty states ("No data sources yet", "Start with your cloud
evidence") under the red "server could not be reached" banner. The failure is
surfaced by the banner, so nothing is silently wrong — but the empty state
itself claims there is nothing, which is false when the load failed.

## 2. Mechanism (read from the files)

- `useCollectionPage` (`frontend/src/pagination.tsx`) exposes `error`
  (string, set from the fetch catch) alongside `loading` and `items`. On
  failure `items` stays `[]` and `error` is set; `PageControls` renders the
  `ErrorBanner` with retry.
- `DataTable` (`frontend/src/design-system/components.tsx:51-66`) took NO
  error prop: `if (loading)` → spinner; `if (!rows.length)` → the no-data
  `EmptyState`. A failed load therefore rendered the no-data empty state.
- The Data Sources list (`DataSources.tsx:193-205`) bypasses `DataTable`
  entirely when items are empty (`page.loading ? Spinner : !page.items.length
  ? EmptyState : DataTable`), so the list page needs its own error branch,
  not just a `DataTable` prop. The same bypass pattern exists in the detail
  page's four tabs (runs, resources, telemetry, SBOM) and in the
  `CollectionRootsPanel` on the list page.
- The Inventory list (`Inventory.tsx:28`) has the same shape:
  `loading ? Spinner : !snapshots.length && !query ? Empty("Start with…")
  : !items.length ? Empty("No matching snapshots") : table`. On failure with
  an empty query the first Empty renders; with a query active the second one
  does. Both are wrong on failure.
- The Overview does NOT have this defect: `App.tsx:276` renders the
  OverviewPage only when `ready` is true; on a failed load it renders the
  "Workspace data is unavailable" Empty instead. No change needed there —
  verified, not assumed.
- The Inventory detail page does NOT have this defect either: its tab
  empties render from the already-loaded payload, and a failed load renders
  an `ErrorBanner` (`Inventory.tsx:98`). No change needed there — verified.
- `ErrorState` already existed (`components.tsx`, renders the message plus a
  "Try again" button, `role="alert"`) but was imported in neither
  `DataSources.tsx` nor `Inventory.tsx`.

## 3. The fix (frontend only; no backend change, no migration, head stays 0022)

Three files changed in `integrated/frontend/src/` (full diff in
`~/workspace/u01b-work/evidence/u01b-diff.txt`):

1. **`design-system/components.tsx` — `DataTable` gains optional
   `error?: string; onRetry?: () => void`.** When `error` is set AND there
   are no rows, it renders `<ErrorState message={error} onRetry={onRetry} />`
   instead of the empty state. Backward-compatible: callers that don't pass
   `error` behave exactly as before. The `&& !rows.length` guard is
   deliberate — rows already loaded stay visible under the page-level error
   banner on a refresh failure (the same stale-data-under-banner pattern the
   Overview already uses and GPT 2 accepted in U01).
2. **`DataSources.tsx`** — `ErrorState` added to the import; the list
   ternary gains a `page.error && !page.items.length` branch rendering the
   `ErrorState` with `page.refresh`; the list `DataTable` also gets
   `error={page.error} onRetry={page.refresh}`. The same wiring on the
   detail tabs: runs and resources via their `useCollectionPage` error /
   refresh; telemetry via a new `telemetryVersion` state that re-runs the
   fetch (the effect now clears `telemetryError` at fetch start, so a
   successful retry clears a stale error); SBOM via the existing `loadScans`
   callback (already clears `scanError` at start). The `CollectionRootsPanel`
   renders the `ErrorState` (retry `load()`) when its fetch fails with no
   roots and no defaults.
3. **`Inventory.tsx`** — `ErrorState` added to the import; the list ternary
   gains a `page.error && !snapshots.length` branch rendering the `ErrorState`
   with `page.refresh`, covering both the empty-query and query-active
   branches.

No other file changed. The fix was developed and verified in a disposable
copy (`~/workspace/u01b-work/integrated-copy/`, rsync of `integrated/`,
`diff -rq` clean at copy time) and the source diff was then landed in
`integrated/` directly (F07B/U03B precedent). At landing, the three files
were verified byte-identical to the verified copy, and U03B's in-flight
files (`main.py`, `Vulnerabilities.tsx`, `Contracts.tsx`) plus the built
`dist` were md5-verified untouched by the landing (see §7).

## 4. Verification — frontend suite and build (in the copy)

- `npm run typecheck`: **0 errors**.
- `npm run build`: **pass** (18.99 s; `dist` rebuilt in the copy only).
- Frontend tests (`node --test tests/*.test.mjs`): **112 passed, 3 failed**.
  The 3 failures are pre-existing environmental file-level failures, identical
  on the unmodified tree: `capabilities`, `recoverability` and
  `resilience-lab` each fail at load with `spawnSync ./.venv/bin/python
  ENOENT` — no `.venv` exists anywhere in this VM (verified: the same three
  files fail the same way when run in `integrated/frontend` directly). The 5
  real tests inside `capabilities.test.mjs` pass in both trees. Zero new
  failures from this change. `data-sources.test.mjs` 11/11 pass.

## 5. Verification — browser pass (in the copy, rebuilt dist)

Playwright Python driving the cached Chromium (139.0.7258.5) at 1440×900
against a real server from the copy on 127.0.0.1:8064 (populated workspace:
5 sources, 2 inventories, head 0022, copied from the U01 workspace with
`sqlite3 .backup`) and 8065 (empty workspace). Script
`~/workspace/u01b-work/evidence/u01b_browser.py`, results
`~/workspace/u01b-work/evidence/browser_results.json`, screenshots
`~/workspace/u01b-work/shots/` (10 files).

**27 passed, 0 failed.** Legs:

- **Server up, genuine empty states preserved:** Data Sources list shows
  all 5 sources, no error state. Vuln-intel detail: runs tab "No collection
  runs yet", resources tab "No resources collected". Doomed-dir detail:
  telemetry tab "No telemetry for this source", SBOM tab "No SBOM scans
  yet". Local-dir detail: runs and resources tabs show real rows.
  (First run: 4 failures, all probe bugs — the vuln source has 1 seeded
  telemetry event and 1 seeded SBOM scan, so its telemetry/SBOM tabs
  correctly show rows, not empties; the genuine-empty legs moved to the
  doomed source, which has neither. The data-sources reload check raced a
  fixed 2.5 s sleep — now waits for the row text. The empty-workspace
  roots check asserted the "No approved collection roots yet." text, which
  is unreachable by design — see §6. Re-run clean, 27/27.)
- **Server killed mid-session:** runs tab shows the error state with a
  working "Try again" button and "No collection runs yet" is gone;
  resources tab the same; Data Sources list shows the error state and "No
  data sources yet" is gone; Inventory list shows the error state and
  neither "Start with your cloud evidence" nor "No matching snapshots"
  appears. "Try again" while the server is still down: the error persists,
  no empty state appears.
- **Route-abort legs (deterministic per-surface failures):** aborting
  `/api/telemetry` → telemetry tab shows the error state, not the empty
  text; aborting `/api/sbom-scans` → SBOM tab the same.
- **Empty workspace, server up then killed:** with the server up, the
  genuine "No data sources yet" and "Start with your cloud evidence"
  render; the roots panel shows the default roots (Repository, Application
  data) with no error state. After the kill, both lists show the error
  state with the empty texts gone, and the roots panel shows the error
  state.
- **Recovery:** after the server restarts, both lists reload (2
  inventories, 5 sources, no error state). A separate deterministic leg
  aborts `/api/inventories`, shows the error state, un-aborts, and clicks
  "Try again" → the list reloads.
- Console errors 23, failed requests 23, HTTP 5xx 0. Every one accounted
  for: 20× `net::ERR_CONNECTION_REFUSED` (the two deliberate server
  kills) and 3× `net::ERR_FAILED` (the route-abort legs).

## 6. Observations (not defects)

- The roots panel's "No approved collection roots yet." text is unreachable
  by design: `default_roots` (`backend/app/data_collection/boundaries.py:90`)
  always returns at least the Repository root plus the Application data dir,
  so `defaults` is never empty on a successful fetch. The text only matters
  in the failed-fetch state, where the `ErrorState` now renders instead
  (state `defaults` starts as `[]` and only fills on success). Left as is —
  dead text, out of scope.
- The U01 report's pg phrasing correction (cluster online on 5432; the DSN's
  role/database don't exist) was amended in place before this task; GPT 2
  noted the verdict is unchanged (Addendum 141).

## 7. Landing and the deferred dist rebuild

The source diff is landed in `integrated/` (three files, byte-identical to
the verified copy). **The `frontend/dist` rebuild in `integrated/` is
deferred, deliberately:** U03B is still in flight and already rebuilt the
live dist at 10:25 UTC (its own fix's dist); per Addendum 141 ruling (c) I
do not rebuild while the other task is mid-verification against the dist.
The fix is verified against the rebuilt dist in the disposable copy; the
live dist must be rebuilt once U03B closes (its rebuild will include both
fixes, since each fix task rebuilds from the current src). This report asks
GPT 2 to confirm the rebuild timing — rebuild last, as ruled.

## 8. Regression

Backend regression batch against the copy (the change is frontend-only, but
the batch guards the landing): **111 passed, 0 failed in 831.49 s**
(log `~/workspace/u01b-work/evidence/u01b_regress.log`) —
`test_data_collection.py`, `test_data_collection_gate_d10_boundaries.py`,
`test_gaps_authz_matrix.py`, `test_i02_r3l1_destination_denial_audit.py`,
`test_gaps_notify_search_exports.py`. Identical to the U01 baseline count
(111 passed, 338.69 s there — slower here because U03B's worker is running
concurrently on the same VM).

## 9. Limitations

- SQLite only (the fix is frontend-only and engine-agnostic, but no Postgres
  leg was run).
- The live `integrated/` dist does not yet contain this fix (§7) — until the
  rebuild, the served UI is the pre-fix build. The source is landed; the
  build is the remaining step.
- No qualification verdict is claimed. A fresh freeze and full independent
  qualification remain owed before any Mac deployment.
