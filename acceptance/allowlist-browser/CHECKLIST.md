# Allowlist browser acceptance — flow checklist

**Candidate:** `dev/` (migration 0014 allowlist) + rebuilt frontend.
**Server:** real dev server on `http://127.0.0.1:8047`, fresh scratch DB
`/tmp/allowlist-browser/data` (SQLite, migrated 0013 → 0014 at startup),
built frontend served by the backend (`npm run build` clean, 1608 modules;
frontend suite 120/120, see `frontend-build.log`, `frontend-tests.log`).
**Browser:** real headless Chromium via Playwright 1.65.2
(`~/.cache/ms-playwright/chrome-linux/chrome`) — NOT a simulation.
**Harness:** `allowlist-browser-check.py` (final clean run: **47/47 checks
pass**, `results.json`; run log `/tmp/allowlist-browser/harness-run5.log`).
**Date:** 2026-12-01 ~04:49–04:56 UTC (10:19–10:26 IST).
**No PASS/ACCEPT verdict is declared here** — results only.

## Per-flow results

### Flow 1 — Settings → PostgreSQL destinations
| # | Check | Result | Evidence |
|---|---|---|---|
| 1.1 | Panel renders, empty state honest | PASS | "No PostgreSQL destinations approved / Approve a destination below to authorize…" (`settings-empty-light.png`) |
| 1.2 | Owner sees approve form | PASS | "Approve destination" button present |
| 1.3 | UI approve `127.0.0.1:5432` → row Active | PASS | Row `127.0.0.1:5432 · Local lab · localhost · 127.0.0.1 · Active` (`settings-active-light.png`) |
| 1.4 | API confirms kind/resolved | PASS | `kind=localhost`, `resolved_addresses=["127.0.0.1"]`, `revoked_at=null` |
| 1.5 | Duplicate approve via API → 409 | PASS | `409 {"detail":"PostgreSQL destination 127.0.0.1:5432 is already approved"}` |
| 1.6 | Duplicate approve via UI → error surfaced | PASS | Error banner shows the 409 text (`settings-duplicate-error-light.png`) |
| 1.7 | Reviewer + collaborator accounts created | PASS | `POST /api/team` 201 / 201 |
| 1.8-reviewer / 1.8-collaborator | List 200; approve → 403; revoke → 403; audit → 403 | PASS | `list=200 approve=403 revoke=403 audit=403` for both roles |
| 1.9-reviewer / 1.9-collaborator | Approve form hidden, owner note shown | PASS | "Only the workspace owner can approve or revoke PostgreSQL destinations."; no Approve button (`settings-reviewer-light.png`) |

### Flow 2 — Revoke + audit
| # | Check | Result | Evidence |
|---|---|---|---|
| 2.1 | Revoke confirm dialog appears | PASS | "Revoke this destination?" |
| 2.2 | Row shows Revoked after UI revoke | PASS | `127.0.0.1:5432 … Revoked` (`settings-revoked-light.png`) |
| 2.3 | Audit dialog shows approve + revoke | PASS | API audit actions `["revoke","approve"]`; dialog shown (`settings-audit-dialog-light.png`) |

### Flow 3 — Data Sources vs revoked destination
| # | Check | Result | Evidence |
|---|---|---|---|
| 3.1 | UI create vs revoked dest → 422 surfaced | PASS | Dialog shows "not in the approved destination allowlist" (`datasources-create-revoked-error-light.png`) |
| 3.2 | 0 data-source rows stored | PASS | `GET /api/data-sources` → 0 items |
| 3.3 | Denial audit row recorded | PASS | Audit actions include `deny` |
| 3.4 | Re-approve → new Active row, old stays Revoked | PASS | 2 rows: 1 Active + 1 Revoked |
| 3.5 | Create succeeds after re-approval | PASS | 1 row, `destination_revoked=false`, via UI dialog |
| 3.6 | Second revoke succeeds | PASS | `revoked_at` set |
| 3.7 | Test after revoke refused | PASS | `200 {"status":"failed","detail":"…not in the approved destination allowlist…"}` |
| 3.8 | Sync after revoke refused | PASS | `422 …not in the approved destination allowlist` |
| 3.9 | `destination_revoked=true` after refused test/sync | PASS | `GET /api/data-sources/{id}` flag true |
| 3.10 | Disable ok (200), re-enable refused (422) | PASS | `disable=200 re-enable=422` |
| 3.11 | Detail page shows revoked banner (after full reload) | PASS | "This source's PostgreSQL destination was revoked or was never approved. Test and sync are disabled until the destination is approved again in Settings." |
| 3.12 | Test and Sync buttons disabled in UI | PASS | Both `disabled=true` (`datasources-revoked-light.png`, `datasources-revoked-dark.png`) |
| 3.13 | List page shows revoked state | PASS | "Destination revoked" badge in the list table Status column |

### Flow 4 — Negative cases (API)
| # | Check | Result | Evidence |
|---|---|---|---|
| 4.1 | Unlisted public `8.8.8.8:5432` → 422 | PASS | `422 …not in the approved destination allowlist` |
| 4.2 | Duplicate-host DSN → 422 | PASS | `422 …duplicate 'host'…` for `host=127.0.0.1 host=10.0.0.5 dbname=db` |
| 4.3 | hostaddr override to unlisted `10.1.2.3` → 422 | PASS | `422 …not in the approved destination allowlist` |
| 4.4 | URL `?host=` override → 422 | PASS | `422` for `postgresql://u:p@8.8.8.8:5432/db?host=127.0.0.1&sslmode=require` (with 8.8.8.8 approved first, so the rejection is attributable to the override) |
| 4.5 | No rows stored by any negative create | PASS | Row count unchanged (1) |
| 4.6 | Fake DSN password in no API response | PASS | `FakePass123` absent from allowlist / source / audit JSON |

### Flow 5 — Visual (light + dark)
| # | Check | Result | Evidence |
|---|---|---|---|
| 5.1-dark / 5.2-dark | No document horizontal overflow at 1440 (Settings, detail) | PASS | `scrollWidth == innerWidth == 1440` |
| 5.3-dark / 5.8-light / 5.9-light | No placeholder text | PASS | No Lorem/TODO/"coming soon"/"placeholder"/"dummy data" in rendered text |
| 5.4-dark / 5.7-light | Contrast spot-check body/muted ≥ 4.5:1 | PASS | Dark body 14.04 / muted 7.13; light body 13.31 / muted 5.06 |
| 5.5-mobile / 5.6-mobile | No doc overflow at 390px | PASS | `scrollWidth == innerWidth == 390` |
| 5.5-tablet / 5.6-tablet | No doc overflow at 820px | PASS | `scrollWidth == innerWidth == 820` |
| Screenshots | Viewed by the worker | — | `settings-revoked-light.png` (Revoked badge visible), `datasources-revoked-dark.png` (red banner + greyed Test/Sync), `settings-revoked-dark.png`, `live-discovery-detail-light.png` — all clean, no overflow, no placeholder text |

Browser errors in the final run: **30 console.error entries, 0 pageerrors**.
All 30 are expected HTTP-error responses the app itself surfaces, not page
defects: 15× 401 (session checks during the reviewer/collaborator user
switch), 7× 422 (the intentional negative creates), 6× 403 (the intentional
non-owner denials), 2× 409 (the intentional duplicate approves).

## Flow 6 — LIVE local Postgres discovery: DONE (not blocked)

Postgres **became available during the run**: the runtime OS-intent replay
installed it (`postgresql-16 16.15-0ubuntu0.24.04.1`, `psql 16.15`).
Cluster `16/main` on :5432 was down; started with
`sudo -n pg_ctlcluster 16 main start` (online ~04:51 UTC; no `apt` run was
needed or attempted while the replay held the dpkg lock — replay pid 13520
was still installing `python3-psycopg2` at the time).

**Deselected test:** `test_allowlist_localhost_discovery_end_to_end`
**FAILS as written** — but NOT on the allowlist. The passwordless DSN
`postgresql://postgres@localhost:5432/postgres` gets
`fe_sendauth: no password supplied`: stock Ubuntu `pg_hba.conf` requires
`scram-sha-256` for TCP (`127.0.0.1/32`, `::1/128`), while the test
docstring assumes "trust/peer auth as configured on the lab machine".
The allowlist authorized correctly (no allowlist denial; the connection
attempt reached the real cluster). This is a lab-auth precondition gap in
the test, not an allowlist defect.

**D9 psql-fallback tests: 4/4 PASS** (plus the O1 one):
`test_d9_psql_fallback_rejects_before_spawning`,
`test_d9_psql_fallback_works_when_policy_passes`,
`test_d9_psql_fallback_passes_credentials_via_environment_not_argv`,
`test_d9_psql_fallback_forwards_keyword_hostaddr` (+
`test_o1_psql_fallback_forwards_keyword_load_balance_hosts`).

**Live end-to-end via the real :8047 server (see `live-discovery.json`,
8/9 steps pass; the one "fail" is a harness strictness artifact — see note):**
re-approve `127.0.0.1:5432` via UI → create source "Live Lab PG" with a
working DSN via UI → **test 200 `{"status":"ok","detail":"PostgreSQL
database postgres with 0 tables","discovered":1}`** → **sync 202 →
job `succeeded`, 100%** → **resources listed: 1** (`postgres_database`,
`127.0.0.1/postgres`, `postgres`) → run recorded `succeeded`,
`discovered=1, new=1`, inventory created → **2 `use` audit rows**.
Detail screenshot: `live-discovery-detail-light.png` (Coverage 1, Last
success 4:55 AM, run Succeeded, Discovered 1).
Note: the `create-source` step reads "fail" only because a first live run
created a same-named source before failing on auth, so the count was 2
instead of the asserted 1; the source created in the second run
(`d0ea3232…`) is the one that tested/synced successfully. The `approve`
step in run 2 reused the active "Live lab" row created via the UI in
run 1 (duplicate approve correctly 409s).

**Lab-cluster auth observation (environmental, not the app):** the
`postgres` role password stopped authenticating once mid-run
(~04:53–04:54 UTC) and worked again immediately after being re-set, with
no cluster restart (single postmaster pid 13673, started 04:51:25, data
dir untouched). Cause undetermined from the evidence available. The
password used is a fabricated lab-only value on this scratch VM cluster
(not recorded in any evidence file). For Mac-side live qualification,
prefer trust/peer auth or a stable password setup, and re-verify auth
immediately before the discovery run.

## Observations (not failures)
1. **Stale detail render:** the data-source detail component keeps its
   snapshot across hash-only navigation — after revoke/test/sync via the
   API, navigating back to the already-mounted detail URL still showed
   the pre-revocation state (Test/Sync enabled, no banner) until a full
   reload. A fresh load is always correct. In normal UI use the detail
   remounts when opened from the list, so this only bites if the flag
   changes while the detail is already open (e.g. revoke in another tab).
   Probed and confirmed with `probe-detail-reload.py` +
   `probe-detail-after-reload-light.png`.
2. **Badge placement is list-only by design:** the "Destination revoked"
   badge renders in the Data Sources *list* Status column
   (`DataSources.tsx:199`); the *detail* page conveys the same state via
   the red banner + disabled Test/Sync (no badge there). Check 3.11 was
   corrected to assert the banner, not the badge.
3. **Settings allowlist table at 1440px:** the rightmost columns
   (Approved date, Audit/Revoke actions) sit inside the table's own
   horizontal scroll container — reachable, but not visible without
   scrolling the table. Document overflow is zero; this is the table
   container scrolling, as on other pages.
4. **Owner role label (pre-existing, out of scope):** Settings "Your
   account" shows `Role: collaborator` for the workspace owner (the DB
   `users.role` is `collaborator`; owner-ness comes from
   `workspace.admin_id`). Not allowlist-related; noted only because it
   appears in the screenshots.

## Unverified / not attempted
- Real VoiceOver / real mobile-device touch / axe-core sweep (not
  available in this VM; same standing limitation as Step 5).
- Docker-dependent paths (Docker absent in this VM).
- The `.cjs` browser qualification profiles (separate track).
- Mac-side acceptance (nothing was written to the Mac).

## Reproduce
```bash
cd ~/workspace/eri_data_collection/dev
# fresh scratch server (stop any previous :8047 first):
CSX_DATA_DIR=/tmp/allowlist-browser/data \
CSX_ALLOWED_ORIGINS=http://127.0.0.1:8047,http://localhost:8047 CSX_PORT=8047 \
TMPDIR=/var/tmp/allowlist-browser .venv/bin/python -m uvicorn backend.app.main:app \
  --host 127.0.0.1 --port 8047 --no-server-header
TMPDIR=/var/tmp/allowlist-browser python3 acceptance/allowlist-browser/allowlist-browser-check.py
```
The scratch server was **stopped** at the end of this run; the scratch DB
remains at `/tmp/allowlist-browser/data` (ephemeral) and the PG16 lab
cluster was left **online** on :5432.

## Files in this directory
- `allowlist-browser-check.py` — the Playwright harness (47 checks)
- `results.json` — full per-check evidence + browser errors (final run)
- `CHECKLIST.md` — this file
- `frontend-build.log`, `frontend-tests.log` — build (clean) + suite (120/120)
- `live-discovery.json` — live Postgres end-to-end steps (password redacted)
- `probe-detail-reload.py`, `probe-detail-after-reload-light.png` — stale-render probe
- `settings-empty-light.png`, `settings-active-light.png`,
  `settings-duplicate-error-light.png`, `settings-reviewer-light.png`,
  `settings-revoked-light.png`, `settings-revoked-dark.png`,
  `settings-audit-dialog-light.png`,
  `datasources-create-revoked-error-light.png`,
  `datasources-revoked-light.png`, `datasources-revoked-dark.png`,
  `live-discovery-detail-light.png`
- `server.log` — scratch :8047 server log
