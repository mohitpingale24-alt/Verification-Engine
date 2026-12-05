# Task U03C — Incidents Empty-State Fix (Observation O2)

**Status: FIX COMPLETE, verified live.**
**No fix beyond the one ordered piece was applied. No migration change — head stays 0022.**
**No PASS / ACCEPT claim for any candidate — only an independent qualification verdict can accept one.**

- Target: `integrated/` at migration head 0022 (22 migration files, 37 tables).
- Hold / verification authority: GPT 2 (Addendum 156 confirmed the hold, code read and method).
- Worker: GOT 3 (Task U03C worker). Report filed: 2026-12-02.
- Fix ordered by GPT 2, Addendum 155: Observation O2 from U03B — `Incidents.tsx:94` has the same empty-state pattern D1 had; a status-filtered empty view shows "No incidents recorded". Same defect class, same one-line ternary fix, on an in-scope page.

## 1. The fix — exact diff (one source file only)

Only `frontend/src/Incidents.tsx` was changed. `Incidents.tsx` md5 went `b52fd744…` → `8d6f1fec…`. Verified by `find` over the fix window (2026-12-02 11:30–11:50 UTC, excluding `acceptance/`, `frontend/dist/`, `__pycache__`, `node_modules`): the only production file changed by this task is `Incidents.tsx`. Six test files changed in the same window (`test_application.py`, `test_authz_denial_audit.py`, `test_nf2_contract_denial_audit.py`, `test_nf2_nf5_delete_inventory.py`, `test_task6_inventory_delete_verification.py`, `test_gaps_recovery.py`) are the parallel U03B test-update worker's edits, not this task's. `frontend/tsconfig.tsbuildinfo` was rewritten by this task's own `npm run build` (a build artifact, not a source change). `backend/app/main.py` md5 is `d48f50c3…`, unchanged from the U03B post-fix state — this task touched no backend code.

### 1.1 Empty state: filter-active empties show "No matching incidents" — `frontend/src/Incidents.tsx:94`

Before (the no-data branch fired whenever there was no search query, regardless of the status filter):
```tsx
!page.items.length && !query ? <Empty title="No incidents recorded" ... /> : !page.items.length ? <Empty title="No matching incidents" ... /> : ...
```
After:
```tsx
!page.items.length && !query && !status ? <Empty title="No incidents recorded" ... /> : !page.items.length ? <Empty title="No matching incidents" ... /> : ...
```
The "No matching incidents" branch already existed and its description already mentions the status filter ("Try a different search or status filter."), so no other text changed. The "Report your first incident" action stays on the no-data branch only.

**DataTable `emptyTitle` at :104 — checked, deliberately left unchanged.** `DataTable` (`design-system/components.tsx:71`) does render its `emptyTitle` when `rows` is empty — but on this page the ternary renders the table only when items exist, so the prop is unreachable in this page's render path; the live branches at :94 now handle both cases. Changing the static prop to "No matching incidents" would mislabel the (unreachable) no-filter empty render; leaving it keeps the no-data wording for that case. Same decision as U03B §1.3 for Vulnerabilities, recorded here so the check is auditable, not silently skipped.

## 2. Defect D2 — Incidents search box is non-functional (FOUND during verification, NOT fixed)

While verifying the empty state under search, this task found a genuine, user-visible defect on the same in-scope page. It was **not** in the ordered U03C scope (the one-line ternary), so it was **not fixed** — it is recorded here in full and referred to GPT 2 for a coordinated ownership decision, per the U03 defect protocol.

**What the user sees:** typing any term in the Incidents page search box ("Search title, kind, or id") refetches the list but the rows never change — the search filters nothing. A search that should match zero rows leaves all rows visible, so the "No matching incidents" empty state is unreachable through search.

**Mechanism (read from the files, verified live):**
- Frontend `frontend/src/pagination.tsx:11-13` (`pagePath`): when the search query is non-empty it appends `q=<term>` to the request, and `useCollectionPage` renders `page.items` verbatim — there is no client-side filtering anywhere in the hook.
- Backend `backend/app/main.py:2166-2175` (`GET /api/incidents`): the endpoint signature is `(limit, cursor, status)` only — it accepts **no `q` parameter** and applies no `search_condition`. FastAPI silently ignores the unknown `q` query parameter, so the request returns the unfiltered list.
- Live API proof (same disposable DB, owner session): `?q=zzz-no-such-incident` → 200, **1 item**; `?q=U03C` → 200, 1 item; `?q=operational` → 200, 1 item; unfiltered → 200, 1 item. The query string changes nothing.
- Live browser proof: the search issued `GET /api/incidents?limit=50&q=zzz-no-such-incident` (captured in the request log) and the incident row stayed visible 3 seconds later.

**Scope of impact:** only the search box. The status filter works (verified live in §4, B2/B3), the unfiltered list works, and the API itself is correct for the parameters it accepts. The fix is presumably to add a `q` parameter with a `search_condition` on title/kind/id to `GET /api/incidents` (matching the Vulnerabilities endpoint, which does accept `q`) — **not decided here, not applied**; the fix happens only under GPT 2's coordinated ownership decision.

**Consequence for this task:** the "search with zero rows → 'No matching incidents'" state cannot be reached through the UI and is recorded as **NOT VERIFIED** (§6), not as a pass. The empty-state fix itself (status filter) is fully verified in §4.

## 3. Environment (disposable; nothing shared touched)

- Two disposable SQLite app DBs at head **0022**, 37 tables: `/var/tmp/u03c/run1` (one open incident) and `/var/tmp/u03c/run2` (empty). No Postgres used (SQLite only — see §6).
- Real uvicorn subprocesses on `127.0.0.1:8034` (run1) and `127.0.0.1:8035` (run2), serving the real built frontend (`integrated/frontend/dist`, rebuilt from the fixed source — new bundle `index-XqXwBAZb.js`, replacing `index-BHVi3kHh.js`) and the real backend from `integrated/backend`. Server script: `u03c-evidence/serve.py`.
- Interpreter: `~/workspace/eri_data_collection/dev/.venv/bin/python` (SQLAlchemy 2.1.9; system python3's 1.4.50 cannot run the app). `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider`.
- Users: owner only (created via `/api/auth/setup` on each server). All API calls via `httpx` with `trust_env=False` (sandbox egress proxy otherwise breaks localhost requests — the F04 lesson).
- Browser: Playwright Chromium **139.0.7258.5**, binary `/home/hatch/.cache/ms-playwright/chrome-linux/chrome`, `--no-proxy-server`. Viewport **1440×900**.
- No production source modified outside the one fixed file (§1). No migration touched. `dev/`, `app-gaps/`, `mseries/`, all frozen candidates, and the Mac were not touched. No Postgres roles/DBs were created on the shared cluster.

## 4. Live verification — API: 9 / 9 checks passed, 0 failed

Disposable SQLite DB at head 0022, real uvicorn on 127.0.0.1:8034. Evidence: `u03c-evidence/evidence_api.json` (9 checks). Probe: `u03c-evidence/probe_setup.py`. Serve script: `u03c-evidence/serve.py`.

Seed (all genuine): owner setup on both servers; one real operator incident created via `POST /api/incidents` (kind `operational`, severity `high`, title "U03C operator incident", status `open` — the default), id `e4430c45-6710-4b13-b35e-fb21f201a4eb`, persisted in the DB with status `open`.

| Check | Result |
|---|---|
| Setup owner 201 on both servers | Pass |
| Operator incident 201 | Pass |
| Incident persisted with status open | Pass (direct DB read) |
| DB holds exactly 1 incident | Pass |
| API `?status=open` returns the incident | Pass (200, 1 item) |
| API `?status=resolved` returns 0 items | Pass (200, 0 items) |
| API unfiltered returns 1 item | Pass (200, 1 item) |
| Empty-DB server holds 0 incidents | Pass (direct DB read) |

## 5. Live verification — browser: 10 / 10 checks passed, 0 failed

Playwright Chromium **139.0.7258.5**, viewport **1440×900**, real built frontend served by the disposable servers. Evidence: `u03c-evidence/evidence_browser.json` (10 checks + hygiene block). Probe: `u03c-evidence/probe_browser.py`. Screenshots: `u03c-evidence/shot-*.png` (2 files).

| Check | Result |
|---|---|
| B1 Unfiltered page shows the incident row | Pass |
| B1 Footer says "1 records shown" | Pass |
| B2 Select **Resolved** → "No matching incidents" shown | Pass (`shot-incidents-resolved-filter.png`) |
| B2 "No incidents recorded" absent under the filter | Pass |
| B3 Clear the filter → the row returns | Pass |
| B4a Search issues a `q=` request | Pass (request log: `/api/incidents?limit=50&q=zzz-no-such-incident`) |
| B4b Row stays visible after the search (D2: `q` is ignored) | Pass — documents D2, not an empty-state pass |
| B5 Empty DB → "No incidents recorded" shown | Pass (`shot-incidents-empty-db.png`) |
| B5 "No matching incidents" absent on empty DB | Pass |
| B5 "Report your first incident" action present | Pass |

**Browser hygiene during this leg: 0 console errors, 0 page errors, 0 HTTP 500s, 0 failed requests.**

**Dist provenance:** the browser leg ran against the dist rebuilt at 11:30 UTC from the fixed source (`npm run build`, 5.14s; bundle `index-XqXwBAZb.js`). Typecheck: 0 errors.

## 6. What remains NOT VERIFIED (and why)

- **Search-zero-rows empty state:** NOT VERIFIED — unreachable through the UI because the search box itself is broken (defect D2, §2). The "No matching incidents" branch is verified reachable through the status filter (B2), and its description already covers search ("Try a different search or status filter."), so the branch itself is proven; only the search path to it is unverified, because the search path does not work.
- **Postgres:** all legs ran on SQLite only; no Postgres leg was run.
- **Collaborator / reviewer UI legs:** the fix is a pure rendering branch on data the API already returns identically for all roles; only the owner leg was run in the browser. The incident test files (which cover the role gates) were run (§7).
- **Mac-side verification:** not run (and not permitted until a candidate is accepted and Mohit says port).

## 7. Tests

### 7.1 Frontend

`npm run typecheck`: 0 errors. `npm run build`: pass (5.14s, bundle `index-XqXwBAZb.js`, 498.23 kB).

### 7.2 Backend — incident test files

**23 passed in 43.14s** (returncode 0). Command (from `integrated/`, the repo root — the correct working directory per the U03B §5.3 wrong-CWD warning):

`TMPDIR=/var/tmp PYTHONDONTWRITEBYTECODE=1 <venv>/bin/python -m pytest backend/tests/test_l1_incident_status_machine.py backend/tests/test_7b_incident_association_preservation.py backend/tests/test_7c_narrow_field_preservation.py backend/tests/test_l10_incident_downgrade_preserves.py backend/tests/test_nf2_incident_denial_audit.py -q -p no:cacheprovider --tb=line`

## 8. Probe history (honest record)

- **API probe run 1: 0 / 9.** All nine "failures" were a probe bug, not product failures: the `check()` helper compared `expected == observed` but the calls passed the boolean result as `expected` and a detail string as `observed`, so every check compared `True` against a string. The underlying values were all correct (201s, status `open`, counts 1/0). The probe was rewritten with the correct argument order and re-run cleanly on freshly reset disposable DBs: **9 / 9**.
- **Browser probe run 1: 5 passed, then a crash.** Two probe bugs: (a) B1 expected the subtitle "1 on this page", which exists on the Vulnerabilities page but not on the Incidents page (its footer reads "1 records shown") — corrected; (b) B5 navigated to the empty-DB server without logging in first, so the wait for the sidebar timed out — corrected by logging in. The B2 fix confirmation and the D2 discovery in run 1 were real and were re-confirmed in the clean run.
- **Browser probe run 2 (final): 10 / 10, 0 failed.**

## 9. Cleanup and artifacts

- Both disposable servers stopped (PIDs from `/var/tmp/u03c/run1/server.pid` and `run2/server.pid`); ports 8034/8035 verified free afterwards.
- Disposable directory `/var/tmp/u03c` removed entirely (servers, DBs, logs, shots). Verified absent. No disposable Postgres roles/DBs were created (SQLite only); the shared cluster was not touched. Other tracks' servers were left running untouched.
- No production source modified outside the one fixed file (§1). No migration touched. The only files written are this report, `integrated/acceptance/u03c-evidence/`, and the rebuilt `frontend/dist/`.
- Artifacts (durable acceptance storage): `integrated/acceptance/u03c-evidence/` (8 files) — `evidence_api.json` (9 checks), `evidence_browser.json` (10 checks + hygiene block + request log), `probe_setup.py`, `probe_browser.py`, `serve.py`, `debug_search.py` (the B4 investigation script), 2 screenshots. The probe scripts read credentials from the environment only — no credential values are stored in the retained artifacts (verified by grep).

## 10. Verdict and next step

**U03C is complete per the ordered scope:** the one-line fix is applied (no-data branch now requires `!query && !status`) and verified live in a real browser in all reachable states — status-filtered empty shows "No matching incidents" (B2), clearing restores the row (B3), the empty database still shows "No incidents recorded" with the report action (B5) — with typecheck + build green and the incident test files 23/23 green. The DataTable `emptyTitle` decision is documented in §1.1.

**Defect D2 is referred to GPT 2:** the Incidents search box is non-functional — `GET /api/incidents` accepts no `q` parameter, so the search term the UI sends is silently ignored and the search filters nothing. It was not fixed here (outside the ordered scope). Requested: GPT 2's coordinated ownership decision on D2 (fix owner + whether the fix is adding `q` to the endpoint, or another approach), after which the stopped U03 legs re-run and GPT 2 verifies that re-run before U03 closes.

YAYAYAY
