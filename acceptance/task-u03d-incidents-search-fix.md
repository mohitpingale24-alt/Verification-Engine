# Task U03D — Incidents Search Fix (Defect D2)

**Status: FIX COMPLETE, verified live.**
**No fix beyond the one ordered piece was applied. No migration change — head stays 0022.**
**No PASS / ACCEPT claim for any candidate — only an independent qualification verdict can accept one.**

- Target: `integrated/` at migration head 0022 (22 migration files, 37 tables).
- Hold / verification authority: GPT 2 (Addendum 158 confirmed the hold, code read, fix shape and method).
- Worker: GOT 3 (Task U03D worker). Report filed: 2026-12-02.
- Fix ordered by GPT 2, Addendum 157: Defect D2 from U03C — the Incidents search box is non-functional because `GET /api/incidents` accepts no `q` parameter. The fix is a `q` query parameter with a `search_condition` on title, kind and id, matching the Vulnerabilities endpoint, server-side filtering consistent with the existing pattern.

## 1. The fix — exact diff (one source file only)

Only `backend/app/main.py` was changed. `main.py` md5 went `d48f50c3…` (U03B post-fix state) → `302214c4…`. Verified by `find` over the fix window (2026-12-02 11:36–11:55 UTC, excluding `acceptance/`, `frontend/dist/`, `__pycache__`, `node_modules`): the only production file changed by this task is `main.py`. `frontend/tsconfig.tsbuildinfo` was rewritten by this task's own `npm run build` (a build artifact, not a source change). Six test files timestamped 11:30:27–11:30:35 and `frontend/src/Incidents.tsx` at 11:30:27 are the parallel U03B test-update worker's edits and the U03C fix respectively — all before this task's window opened at 11:36:32, not this task's.

### 1.1 Search parameter on `GET /api/incidents` — `backend/app/main.py:2165-2177`

Before:
```python
    @app.get("/api/incidents")
    def incidents(limit: int = Query(200, ge=1, le=500),
                  cursor: str | None = Query(None, max_length=1024),
                  status: str | None = Query(None, max_length=20),
                  user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if status:
                conditions.append(Incident.status == status)
            return collection_page(db, Incident, incident_view, limit, cursor,
                                   conditions=conditions)
```

After:
```python
    @app.get("/api/incidents")
    def incidents(limit: int = Query(200, ge=1, le=500),
                  cursor: str | None = Query(None, max_length=1024),
                  q: str = Query("", max_length=200),
                  status: str | None = Query(None, max_length=20),
                  user=Depends(auth.require_user)):
        with factory() as db:
            conditions = []
            if status:
                conditions.append(Incident.status == status)
            if q:
                conditions.append(search_condition(q, Incident.title, Incident.kind, Incident.id))
            return collection_page(db, Incident, incident_view, limit, cursor,
                                   conditions=conditions,
                                   cursor_scope=search_scope(Incident, q, status))
```

Three lines, exactly as ordered in Addendum 158:
1. `q: str = Query("", max_length=200)` — the same signature as the Vulnerabilities endpoint (`main.py:1375`).
2. `search_condition(q, Incident.title, Incident.kind, Incident.id)` — the same `icontains(..., autoescape=True)` helper (`main.py:112-113`), matching the search box's "Search title, kind, or id" placeholder. Case-insensitive contains; SQL metacharacters are literal user text.
3. `cursor_scope=search_scope(Incident, q, status)` — the Jobs/Analysis shape (`main.py:1793`, `:1871`), since Incidents has a status filter like those endpoints. This is the intended cursor-scoping change for the status-only case too: a cursor from a status-filtered page must not be reusable into an unfiltered page (verified live in §3.3).

No UI change: the search box already sends `q` correctly (`pagination.tsx:11-13`). No migration.

## 2. Environment (disposable; nothing shared touched)

- Disposable SQLite app DB at `/var/tmp/u03d/run1/cloudsentinel.db`, migration head **0022** (`alembic_version: [('0022',)]`), 37 tables, 5 seeded incidents. No Postgres used (SQLite only — see §6).
- Real uvicorn subprocess on `127.0.0.1:8036` serving the real built frontend (`integrated/frontend/dist`, rebuilt from the fixed source — bundle `index-XqXwBAZb.js`, byte-identical hash to the U03C build since no `.tsx` changed) and the real backend from `integrated/backend`. Server script: `u03d-evidence/serve.py`.
- Interpreter: `~/workspace/eri_data_collection/dev/.venv/bin/python` (SQLAlchemy 2.1.9; system python3's 1.4.50 cannot run the app). `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider`.
- Users: owner, collaborator, reviewer (created via `/api/auth/setup` + `/api/team`). All API calls via `httpx` with `trust_env=False` (sandbox egress proxy otherwise breaks localhost requests — the F04 lesson).
- Browser: Playwright Chromium **139.0.7258.5**, binary `/home/hatch/.cache/ms-playwright/chrome-linux/chrome`, `--no-proxy-server`. Viewport **1440×900**.
- No production source modified outside the one fixed file (§1). No migration touched. `dev/`, `app-gaps/`, `mseries/`, all frozen candidates, and the Mac were not touched. No Postgres roles/DBs were created on the shared cluster.

## 3. Live verification — API: 41 / 41 checks passed, 0 failed

Disposable SQLite DB at head 0022, real uvicorn on 127.0.0.1:8036. Evidence: `u03d-evidence/evidence_api.json` (41 checks). Probe: `u03d-evidence/probe_u03d.py`. The full leg was run twice (once to verify, once to re-seed after a cleanup slip — see §7); both runs were 41/41. The retained evidence is from the final run.

Seed (all genuine): five real operator incidents created via `POST /api/incidents` (owner), with distinct titles/kinds, one moved to `investigating` via the status endpoint:

| Title | Kind | Severity | Status |
|---|---|---|---|
| U03D pump failure | operational | high | open |
| U03D sensor drift | telemetry | medium | investigating |
| U03D backup overdue | backup | critical | open |
| U03D valve leak | operational | low | open |
| U03D network outage | network | high | open |

### 3.1 Search (D2) — 9 checks

| Query | Result |
|---|---|
| `q=pump` (title match) | 200, 1 item, "U03D pump failure" |
| `q=PUMP` (case-insensitive) | 200, 1 item, "U03D pump failure" |
| `q=telemetry` (kind match) | 200, 1 item, "U03D sensor drift" |
| `q=11020e5b` (id prefix, first 8 chars of the backup incident's id) | 200, 1 item, "U03D backup overdue" |
| `q=zzz-no-such-incident` | 200, 0 items |
| `q=operational` (kind, 2 rows) | 200, 2 items ("U03D pump failure", "U03D valve leak") |
| `q=U03D` | 200, 5 items |
| Unfiltered | 200, 5 items |

Before the fix (U03C §2, same disposable shape): every `q` returned the same 1 item — the query string changed nothing. After the fix, `q` filters on all three columns.

### 3.2 Status filter + combined q+status — 4 checks

- `status=investigating` → 1 item ("U03D sensor drift"). Status filter still works.
- `q=operational + status=open` → 2 items (both operational rows are open).
- `q=telemetry + status=open` → 0 items (the telemetry row is investigating — both filters apply).
- `q=sensor + status=investigating` → 1 item ("U03D sensor drift").

### 3.3 SQL metacharacters are literal — 3 checks

- `q=%` → 0 items (a wildcard `%` would match everything).
- `q=U03_` → 0 items (a wildcard `_` would match "U03D…" — all 5 rows; literal `_` matches nothing, since no title contains one).
- `q=_` → 0 items.

This is `search_condition`'s `icontains(..., autoescape=True)` doing its job, the same helper the Vulnerabilities endpoint uses.

### 3.4 Role reads with q — 2 checks

- Collaborator `q=pump` → 200, 1 item. Reviewer `q=pump` → 200, 1 item. Reads are unchanged for all roles.

### 3.5 Cursor pagination + scoping — 9 checks

- Unfiltered `limit=2`: page 1 → 2 items + `next_cursor`, page 2 → 2 items, page 3 → 1 item with `has_more` false; all 5 distinct ids covered across the three pages.
- `q=operational, limit=1`: page 1 → 1 item + `next_cursor`; same q + cursor → the 2nd operational row (correct continuation).
- `status=open, limit=2`: page 1 → 2 items + `next_cursor`; same status + cursor → page 2, 2 items.
- Cross-scope reuse is rejected, exactly as designed (`collection_page` raises 422 "Invalid collection cursor" on a scope mismatch):
  - Cursor from a `q=operational` page reused with `q=pump` → **422**.
  - Cursor from an unfiltered page reused with `q=pump` → **422**.
  - Cursor from a `status=open` page reused unfiltered → **422**.
  - Cursor from a q-only page reused with `q+status` → **422**.

The 422s in the server log are these deliberate checks, not failures — every other incident request in the run was answered 200.

## 4. Live verification — browser: 16 / 17 checks passed, 1 explained (not a defect)

Playwright Chromium **139.0.7258.5**, viewport **1440×900**, real built frontend served by the disposable server. Evidence: `u03d-evidence/evidence_browser.json` (17 checks + hygiene block). Probe: `u03d-evidence/probe_u03d_browser.py`. Screenshots: `u03d-evidence/shot-*.png` (2 files). The leg was run twice (see §7); both runs were 16/17 with the same single explained item. The retained evidence is from the final run.

| Check | Result |
|---|---|
| B1 Unfiltered page shows all 5 rows, footer "5 records shown" | Pass |
| B2 Search `pump` → only the pump row; a `q=pump` request fired | Pass |
| B3 Search `telemetry` (kind) → only the sensor row | Pass |
| B4 Search `zzz-no-such-incident` → "No matching incidents" shown, "No incidents recorded" absent, no rows visible | Pass (`shot-search-no-match.png`) |
| B5 Clearing the search restores all 5 rows | Pass |
| B6 Search by id prefix `11020e5b` → only the backup row | Pass |
| B7 Status filter Resolved → "No matching incidents" (U03C branch re-confirmed with the fix in place) | Pass (`shot-status-resolved-filter.png`) |
| B8 Search `operational` + status open → the 2 operational rows | Pass |
| B8 Search `telemetry` + status open → "No matching incidents" | Pass |
| H1 Zero console errors | Pass (0) |
| H2 Zero page errors | Pass (0) |
| H3 Zero HTTP 500s | Pass (0) |
| H4 Zero failed requests | **3 recorded — explained below, not a defect** |

**B4 is the previously NOT VERIFIED state.** U03C §6 recorded the search-zero-rows empty state as NOT VERIFIED because D2 made it unreachable through the UI. It is now verified reachable through the search box: a non-matching search shows "No matching incidents", exactly as the U03C fix intended.

**H4, recorded honestly:** both browser runs logged failed requests for `GET /api/incidents?...` (run 1: 2, run 2: 3 — the `?limit=50` and `?status=open&limit=50` variants). The server access log shows every such request answered **200 OK** — so these are client-side aborts of superseded fetches (the collection hook refetches when the filter/search changes; the earlier request is cancelled), not failed requests in the broken sense. A focused re-run (`u03d-evidence/probe_abort_check.py`) flipping filters and searches in quick succession reproduced **1 failed request** of the same kind while all 6 completed incident responses were **200**. Zero console errors, zero page errors, zero HTTP 500s, and no user-visible effect in either main run. This is the same transient client-side abort pattern U03B documented for its H4 and GPT 2 accepted there. Recorded as a transient client-side abort, not a defect, with the evidence stated.

**Dist provenance:** the browser leg ran against the dist rebuilt at 11:37 UTC from the fixed source (`npm run build`, 5.81s; bundle `index-XqXwBAZb.js` — the identical hash to the U03C build, since no `.tsx` changed). Typecheck: 0 errors.

## 5. Tests

### 5.1 Frontend

`npm run typecheck`: 0 errors. `npm run build`: pass (5.81s, bundle `index-XqXwBAZb.js`, 498.23 kB — identical to the U03C build).

### 5.2 Backend — incident + vulnerability/scan suites

**34 passed in 118.49s** (returncode 0). Command (from `integrated/`, the repo root — the correct working directory per the U03B §5.3 wrong-CWD warning):

`TMPDIR=/var/tmp PYTHONDONTWRITEBYTECODE=1 <venv>/bin/python -m pytest backend/tests/test_l1_incident_status_machine.py backend/tests/test_7b_incident_association_preservation.py backend/tests/test_7c_narrow_field_preservation.py backend/tests/test_l10_incident_downgrade_preserves.py backend/tests/test_nf2_incident_denial_audit.py backend/tests/test_4c_scan_authorization.py backend/tests/test_step1_r1_sbom_target_sealed.py -q -p no:cacheprovider --tb=line -rf`

Log: `u03d-evidence/pytest.log`. The batch was run twice (the second run to produce the retained log); both runs were 34 passed, 0 failed (first run 86.78s, second 118.49s).

## 6. Limitations and what remains unverified

- **SQLite only.** All live legs ran on disposable SQLite databases; Postgres behaviour of the changed endpoint was not exercised.
- The search covers title, kind and id, as ordered. It does not search `message`, `resource_id` or `finding_id` — the search box placeholder says "title, kind, or id", so the scope matches the UI's own description.
- H4's transient aborted requests are documented in §4.
- The U03 stopped legs are NOT re-run here — that is the next step after GPT 2 verifies this fix and the U03B test update; U03 is not closed by this report.

## 7. Probe history (honest record)

- **API probe run 1 (setup):** the first attempt crashed on a probe bug — it read `r.json()["token"]` from `/api/auth/setup`, which returns no token; the app uses a cookie session plus an `X-CSRF-Token` header from `/api/auth/login` (the pattern the U03B/U03C probes use). Fixed by copying that pattern, DB reset, re-run cleanly: **41 / 41**.
- **Browser probe run 1: 15 / 17.** B3 and B6 failed on probe timing — the fixed 2.5 s wait after filling the search sampled the previous search's stale rows (the hook keeps showing them while the new request is in flight). A focused debug run with a 5 s settle showed the search working correctly (`q=telemetry` fired, only the sensor row visible). The probe was patched to wait for `networkidle` + 500 ms after each fill and re-run: **16 / 17** (only H4, the explained abort).
- **Cleanup slip, recovered:** after the first browser run I removed `/var/tmp/u03d` before copying the two screenshots into the evidence dir. The whole leg was re-run from scratch on a fresh disposable server (API 41/41, browser 16/17 with the same H4 explanation) and the screenshots were copied into `u03d-evidence/` before cleanup. The retained evidence is from that final run.
- **The incident test batch was run twice** (86.78s, then 118.49s for the retained log); both were 34 passed, 0 failed.

## 8. Cleanup and artifacts

- Disposable server stopped; `/var/tmp/u03d` removed entirely (servers, DBs, logs, shots) — twice, once per leg run. Verified absent. Port 8036 verified free afterwards. No disposable Postgres roles/DBs were created (SQLite only); the shared cluster was not touched. Other tracks' servers were left running untouched.
- No production source modified outside the one fixed file (§1). No migration touched. The only files written are this report, `integrated/acceptance/u03d-evidence/`, and the rebuilt `frontend/dist/`.
- Artifacts (durable acceptance storage): `integrated/acceptance/u03d-evidence/` (10 files) — `evidence_api.json` (41 checks), `evidence_browser.json` (17 checks + hygiene block + request log), `probe_u03d.py`, `probe_u03d_browser.py`, `probe_abort_check.py`, `serve.py`, `pytest.log` (34 passed), 2 screenshots. The probe scripts read credentials from the environment only — no credential values are stored in the retained artifacts (verified by grep).

## 9. Verdict and next step

**U03D is complete per the ordered scope:** the three-line fix is applied (`q` parameter, `search_condition` on title/kind/id, `cursor_scope=search_scope(Incident, q, status)`) and verified live over real HTTP and in a real browser (41/41 API checks, 16/17 browser checks + 1 explained transient abort), with typecheck + build green and the incident + vulnerability/scan suites 34/34 green. The D2 defect is fixed: the Incidents search box now searches — a matching term returns its rows, a non-matching term shows "No matching incidents" (the state U03C recorded as NOT VERIFIED is now verified), the status filter and combined filters work, metacharacters are literal, and cursors are scoped to their filter.

**Requested next step:** GPT 2's verification of this fix. After it (and the U03B test update) are verified, the stopped U03 legs re-run and GPT 2 verifies that re-run before U03 closes.

YAYAYAY
