# Task U01 — Overview, Data Sources, Inventory: UI/UX Verification

**Verdict: WORKS FOR REAL — no defect found.** One observation (O1, not a defect)
is referred to GPT 2. This is a verification report, not a PASS/ACCEPT claim
for any candidate; a fresh freeze and full independent qualification are still
owed before any Mac deployment.

**Hold:** GPT 2 Addendum 135 (code read + method verified exactly from the
files before any run). **Target:** `integrated/` at migration head 0022,
including the F01 (Addendum 123) and F07B fixes. **No production source was
modified; no test file was changed.** The only file written in any project
tree is this report.

## 1. Method and environment

Disposable copy `~/workspace/u01-work/integrated-copy/` (rsync of
`integrated/`, `diff -rq` clean). Frontend `dist/` was current (dist/index.html
newer than every `src/` file) — no rebuild needed. Disposable SQLite only;
no Postgres leg (see §7).

Servers (all from the copy, `timeout 7200`):

- Populated workspace: uvicorn on **127.0.0.1:8061**, data dir
  `/var/tmp/u01/data` (cloudsentinel.db head 0022, 37 tables).
- Empty workspace: uvicorn on **127.0.0.1:8062**, data dir `/var/tmp/u01/empty`.
- Backend-absent: `python3 -m http.server 8063` serving the copy's
  `frontend/dist` (no backend at all).

Env: `CSX_DATA_DIR`, `CSX_CLOUD_ACCESS_ENABLED=true`,
`CSX_LAB_QUALIFICATION_CONTROLS=1`,
`CSX_APPROVED_ADVISORY_DIR=/home/hatch/workspace/o01-work/legA/fixture-advisories`
(read-only reuse of O01's qualification-control fixture),
`CSX_ALLOWED_ORIGINS="http://127.0.0.1:8061,http://localhost:8061,http://127.0.0.1:8062,http://localhost:8062"`.
The allowed-origins value is load-bearing: without the ports, browser logins
fail 403 "This origin is not allowed" (the defaults cover only ports
8020/5173); httpx API calls are unaffected because they send no Origin header.

Browser: local Playwright Chromium at
`/home/hatch/.cache/ms-playwright/chrome-linux/chrome`,
**Chromium 139.0.7258.5**, `--no-sandbox`, viewports **1440×900** and
**820×900**. The cloud browser / Mac Chrome cannot reach the VM's
127.0.0.1:8061, so the local Chromium is the only route. Console errors,
failed requests and HTTP ≥500 tracked across all pages.

Seed (`/tmp/u01_seed.py`, **23/23 PASS**; ids in `/var/tmp/u01/seed.json`):
genuine workspace built through real paths — owner setup
(admin@example.test), collaborator + reviewer via POST /api/team, collection
root `/var/tmp/u01` approved, five data sources via API (local_directory
"u01 local files" with 2 real files, sqlite_db "u01 sqlite db" with a real
sqlite file holding customers/orders tables + rows, vuln_intel "u01 vuln
intel", postgres_db "u01 postgres secret" with DSN
`postgresql://ops:u01secretpw@127.0.0.1:5432/x` — SECRET marker
`u01secretpw` — destination 127.0.0.1:5432 approved first, local_directory
"u01 doomed dir" pointing at a never-created path so its sync genuinely
fails). Real syncs: local sync succeeded (3 collected resources incl.
alpha.txt/beta.txt); concurrent double-sync on the sqlite source from two
threads → one 202 + one 200 with the SAME job id (**F07B dedup verified
live**); doomed sync → job genuinely failed. Inventory "u01 imported" via
API (4 resources — 2 ec2_instance, 1 ebs_volume, 1 recovery_point —
2 principals, 1 relationship, 1 gap). Contract "u01 contract" via API.
Manifest approved (sha c46cec27…) + a drained local-lab job (sqlite /
data_deletion) succeeded. Labelled DB seeding (the API has no creation path;
the suite's own pattern): one Analysis (coverage Provider pass / Authority
partial, finding_count 3), one sbom_scan + 2 vulnerability_findings, telemetry
events, one live_environments row, queued + running collection jobs. The
embedded worker genuinely failed the seeded queued job; the seeded running
job (lease_until +3600 s) stayed running. `live_environments.health` MUST be
a JSON object string (`'{"status": "ok"}'`) — the bare string `'ok'` makes
the app fail startup with a JSONDecodeError (fixed during seeding; both seed
scripts corrected). The LiveEnvironmentCard ticks on its own: transaction /
order / payment / auth counts grow over time, so every UI metric was compared
against LIVE DB reads, never stale expectations.

## 2. API probe — 81 passed, 0 failed

Script `/tmp/u01_verify.py`, log `/tmp/u01_run.log`, results
`/var/tmp/u01/u01_results.json`. Run against a freshly re-seeded workspace.

- **Overview vs direct DB reads (15 checks):** every count recomputed from
  the DB and equal — inventories 3, resources 10, contracts 1, analyses 1,
  active_jobs 1, findings 3, data_sources 5, telemetry_events 3,
  sbom_findings 2, live_transactions 5; latest_snapshots / latest_runs /
  latest_jobs ordering == DB `ORDER BY created_at DESC`; coverage_summary ==
  newest analysis coverage JSON. Overview 200 for owner, collaborator and
  reviewer; 401 unauthenticated; no secret in the response.
- **Lists and detail (17 checks):** data-sources list 5 rows with allowlisted
  fields only (no `dsn`/`password` fields, no secret); detail for both the
  local and the postgres source — no dsn field, no secret; runs list contains
  the real sync run (linked via `jobs.result_id == collection_runs.id`);
  resources list contains the real files (alpha.txt/beta.txt) and the real
  sqlite tables (customers/orders); inventories list 3 rows; q search exact
  name → 1, "u01" → 3, miss → 0 + `has_more` false; cursor pagination walks
  2/1 with no duplicates covering all ids; detail 4 resources + 1 gap;
  404s for unknown inventory / data-source ids.
- **Mutations per role (16 checks):** owner create 201; collaborator/reviewer
  create 403; unauthenticated create 401; collaborator/reviewer PUT 403;
  collaborator test/sync/delete-source/delete-inventory 403; reviewer
  delete-inventory 403; collaborator import with a VALID body 403 (an
  invalid body returns 422 first — FastAPI validates before the handler's
  owner gate, so the 403 check must use a valid body).
- **Owner flows and validation (33 checks):** test local_directory 200 ok;
  sync 202 → job succeeded; delete source 204 → 404 after; delete missing
  source 404; delete unreferenced inventory 204 → 404 after; create
  local_directory without path 422; unknown kind 422; path outside approved
  roots (/etc/passwd) 422; PUT schedule 30 → 422, 59 → 422, 60 → 200,
  0 → 200; pause → sync 409 → re-enable 200; revoke pg destination →
  sync 422; re-approve 201; duplicate approve 409; pg source test fails
  cleanly (the cluster is online on 5432; the DSN's role/database don't
  exist) with no secret in the response; test/sync on missing source 404.
- **Stored-secret check:** `data_sources` has NO `dsn` column — `config`
  JSON holds plaintext components (scheme, host, port, database, username)
  with NO password, and the password lives only in `config_sealed` (a
  Fernet blob starting `gAAAAA…`); the secret string `u01secretpw` appears
  in neither column.

Three first-run probe failures were all my own bugs, corrected and re-run
green: (1) the runs check looked for a `job_id` field on run items — the
link is `jobs.result_id`; (2) collaborator import first sent an INVALID
body → 422, resent with a valid body → 403; (3) the stored-DSN check
queried a nonexistent `dsn` column.

## 3. Browser pass — 53 passed, 0 failed

Script `/tmp/u01_browser.py`, log `/tmp/u01_browser.log`, results
`/var/tmp/u01/browser_results.json`. Screenshots 01–21 in
`~/workspace/u01-work/shots/` (01 overview owner, 02 inventory detail from
overview, 03 data-sources list, 04 add-invalid, 05 source detail created,
06 source after sync, 07 data-sources after delete, 08 inventories search,
09 inventory detail, 10 inventories after delete, 11 data-sources
collaborator, 12 overview reviewer, 13 overview empty, 14 data-sources
empty, 15 inventories empty, 16 error state, 17–18 narrow viewport,
19 server-killed data-sources, 20 server-killed inventories, 21
server-killed overview; plus dbg-login / dbg-after-login from the origin
diagnosis).

**Owner leg (27 checks):** overview renders 4 big metrics; metric values ==
live DB counts; all 4 compact metrics == live DB (telemetry 132 and live
transactions 48 at that moment — live ticking); coverage component shown;
jobs panel lists the failed + running jobs; recent-inventory click lands on
the detail page; data-sources list shows all 5 seeded sources, no secret,
owner does NOT see the collaborator note; empty path blocked by the Path
input's native `required` validation (dialog stays open,
`validity.valueMissing` true); browser-created source opens its detail;
Test renders the "Latest connection test" panel with latency; Sync queues a
job and the Latest sync job panel appears; reschedule to 120 shows
"Every 120 s"; pause shows Enabled = No on the detail page; browser-created
source deleted from the list (toast "Data source removed." + row gone);
inventory search "u01 imported" → 1 row; inventory detail opens with
resource tabs; resource kind filter `ec2_instance` → 2 rows (client-side
filter, verified working); inventory delete asks for confirmation ("Delete
this snapshot?"); browser-sync collection inventory deleted via UI (list no
longer shows it).

**Collaborator leg (13 checks):** the owner-only note is shown; the Add
button is ENABLED by design (see §4); Test click surfaces the owner-only
refusal as a toast and queued no job; Sync click surfaces the refusal and
queued no job; the Remove button renders (design) and the attempt surfaces
the refusal and deleted nothing; import Validate succeeds (validate is
read-only) but Import submit surfaces the refusal and created no inventory;
collaborator sees no reviewer banner. Zero state change verified against
the DB after every refused attempt.

**Reviewer leg (4 checks):** read-only banner shows; overview metrics match
live DB counts; Add data source button is disabled; no Remove button renders.

**Empty-workspace leg, 8062 (5 checks):** metrics all 0; "No cloud evidence
yet"; "Coverage awaits an assessment"; "No data sources yet"; "Start with
your cloud evidence".

**Narrow viewport, 820×900 (2 checks):** no horizontal overflow on overview
or data-sources.

**Backend-stopped legs (2 checks):** static dist with no backend (8063)
renders the startup error screen ("CloudSentinel-X" + red banner "Request
failed (404). Try again", the /api/auth/session fetch failing first,
App.tsx:241) with a retry button. Live kill mid-session (pkill the 8061
server, then navigate): the Data Sources page shows the red banner "The
server could not be reached. Check that CloudSentinel is running, then try
again." with "Try again" — it does not silently present stale rows as fresh.
See O1 (§5) for what the list area shows under that banner.

**Browser hygiene:** console errors 16, failed requests 15, HTTP 5xx 0.
Every one is accounted for: 4× 403 — the collaborator's Test / Sync / DELETE
/ Import refusals, each verified to surface in the UI; 1× 404 —
`/api/auth/session` on the backend-less static server; 10×
ERR_CONNECTION_REFUSED — the five parallel fetches and others retrying after
the deliberate server kill. The console lists a second 404 entry with no URL
in its text; the failed-requests tracker records only the one
`/api/auth/session` 404. No unexplained console error, no failed request
outside those three causes, no 5xx anywhere.

Earlier browser runs crashed or failed on my own probe bugs, all corrected
and re-run green — the origin 403 (missing CSX_ALLOWED_ORIGINS ports), the
case-sensitive coverage check, the native-`required` validation expectation,
the delete-check navigation race, the wrong inventory-delete target (a
collection inventory already deleted in a prior run — the script now uses a
unique per-run source name), and the two-`tbody` strict-mode violation (the
Data Sources page has two tables; the sources table is the first).

## 4. Design finding — collaborator buttons are enabled by design (not a defect)

The frontend gates write controls by `readOnly={user?.role === 'reviewer'}`
(App.tsx:291): ONLY reviewers are read-only in the UI. Collaborators see
ENABLED Add / Test / Sync / Remove / Configure buttons; the server refuses
each with 403 and the UI surfaces the refusal via toast. The server is the
enforcement point (verified per role in §2 and §3, with zero state change
after every refused attempt), so the enabled buttons are a UX choice, not a
security gap. Recorded for GPT 2 to judge whether the UI should also disable
them.

## 5. Observation O1 (not a defect) — list pages show their no-data empty state when the load fails

After the backend dies, the Data Sources page shows the red "server could
not be reached" banner AND the "No data sources yet" empty state ("Add a data
source to start collecting inventory, telemetry, and SBOM evidence.") — while
5 sources exist in the DB (screenshot 19). The Inventory page does the same:
banner AND "Start with your cloud evidence" with "0 on this page snapshots"
while 2 inventories exist (screenshot 20). The Overview keeps its
last-loaded metrics under the same banner (screenshot 21) — stale data, but
no false empty claim. The failure is always surfaced by the banner, so
nothing is silently wrong and no data is lost; but the empty states assert
there is no data when there is. This is the same family as the U03
empty-state note (a filtered/failed-empty view must not use the no-data
text). The fix would be: on load error, show an error state instead of the
no-data empty state. Referred to GPT 2; no fix attempted here.

## 6. U03-D1-class check for U01 surfaces

No server-side case-sensitive select filter of the D1 class exists in U01
scope: the Inventory resource-kind filter is client-side (verified working:
`ec2_instance` → 2 rows); the inventory search is a server-side `q`
substring match (verified); the Data Sources list has no filter select. No
D1-class defect in U01 scope. (U03's D1 itself — Vulnerabilities severity
filter — is a separate task, U03B, owned by GOT 3.)

## 7. Limitations

- SQLite only. No Postgres leg: the queries are engine-agnostic SQLAlchemy,
  but nothing in U01 ran against Postgres; the pg source's test fails
  cleanly because the DSN's role/database don't exist on the cluster that
  is online on 5432 (correction per GPT 2 Addendum 140 — the report's
  earlier phrasing, "no Postgres listens on 5432", was wrong).
- The "Workspace data is unavailable" Empty state (App.tsx:276) is NOT
  reachable with a fully-down backend — the session fetch fails first and
  the startup error screen renders instead (App.tsx:241). It is reachable
  only when the session loads but the data fetches fail; that path was not
  exercised.
- Live-environment metrics tick continuously, so every metric comparison
  used a live DB read at check time; exact values are time-varying by design.
- The F01 retry button lives in Assessments.tsx, outside U01 scope; the
  retry race was re-verified 9/9 live by F07B, not re-tested here.
- Frontend verified at the shipped `dist/` bundle (current vs `src/`); no
  rebuild was performed.
- The lab leg reused O01's qualification-control advisory fixture (read-only).

## 8. Regression

Against the copy, `TMPDIR=/var/tmp`, log `/tmp/u01_regress.log` (copied to
`~/workspace/u01-work/evidence/u01_regress.log`):
`tests/test_data_collection.py`,
`tests/test_data_collection_gate_d10_boundaries.py`,
`tests/test_gaps_authz_matrix.py`,
`tests/test_i02_r3l1_destination_denial_audit.py`,
`tests/test_gaps_notify_search_exports.py` —
**111 passed in 338.69s, 0 failed.**

## 9. Evidence

- Scripts + logs + results: `~/workspace/u01-work/evidence/`
  (`u01_seed.py`, `u01_seed2.py`, `u01_verify.py`, `u01_browser.py`,
  `u01_kill2.py`, `u01_seed.log`, `u01_run.log`, `u01_browser.log`,
  `u01_regress.log`, `u01_results.json`, `browser_results.json`, `seed.json`).
- Screenshots: `~/workspace/u01-work/shots/` (23 files, 01–21 + 2 debug).
- DB snapshots (taken by sqlite `.backup` AFTER the browser run, so they
  carry the UI deletes — sources 5, inventories 2):
  `~/workspace/u01-work/evidence/workspace.db` sha256
  `43a228d18dfb804f34d3236f8721033320fd6309d287aea7a223074bc4c94a0d`,
  head 0022, 37 tables;
  `~/workspace/u01-work/evidence/empty-workspace.db` sha256
  `f4937ed82a983243844de477526677b320f981366ce553b048522b44fb256f50`,
  head 0022, 37 tables, 0 inventories, 0 sources.
- Live workspace DBs (tmpfs, wiped by a VM restart — the evidence dir above
  is the durable copy): `/var/tmp/u01/data/cloudsentinel.db`,
  `/var/tmp/u01/empty/cloudsentinel.db`.
- Servers left running for re-verification: 8061 (populated), 8062 (empty),
  8063 (static dist). The 8061 server was restarted after the kill legs with
  the same env; it answers HTTP 200.

## 10. Counts

Seed 23/23. API probe 81/81. Browser 53/53. Regression 111 passed.
Console errors 16 (all explained), failed requests 15 (all explained),
HTTP 5xx 0. No defect found. Observation O1 referred to GPT 2 (§5).
