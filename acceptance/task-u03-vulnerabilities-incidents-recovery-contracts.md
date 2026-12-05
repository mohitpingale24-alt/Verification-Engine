# Task U03 — Vulnerabilities, Incidents, Recovery Contracts

**Status: STOPPED — genuine defect found (D1). U03 is NOT complete.**
**No fix was applied. No production source was modified.**
**No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.**

- Target: `integrated/` at migration head 0022 (22 migration files, 37 tables), including the F01 and F07B fixes.
- Hold/verification authority: GPT 2 (Addendum 133 confirmed the hold, code read and method).
- Worker: GOT 3 (Task U03 worker). Report filed: 2026-12-02.
- Rule applied: the U03 defect protocol — *"if a genuine defect is found, report it in full and STOP — do NOT fix it."* Verification stopped the moment defect D1 was confirmed in the browser. All remaining legs are listed under §9 as NOT VERIFIED, with the reason.

## 1. Defect D1 — Vulnerabilities severity filter is non-functional in the UI (genuine, user-visible)

**Severity: functional defect in an assigned-scope control. The severity filter on the Vulnerabilities page can never return a row.**

### What the user sees

On the Vulnerabilities page, choosing any value in the **Severity** dropdown (Critical, High, Medium, Low, Negligible, Unknown) empties the table to **"0 on this page"** and shows the empty state **"No vulnerability findings recorded — Run an SBOM scan with advisory lookup to record findings."** That text tells the user no findings exist at all, when findings of that severity do exist. Clearing the filter restores all rows. Confirmed live in headless Chromium (see §6).

### Mechanism (read from the files, verified live)

- Frontend `frontend/src/Vulnerabilities.tsx:26` builds the request path with the raw select value:
  `path = /vulnerabilities${severity ? \`?severity=${encodeURIComponent(severity)}\` : ''}...`
  The select options are capitalised (`['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown']`, line ~81), and the value is **not** lowercased anywhere before the request.
- Backend `backend/app/main.py:1372` (`GET /api/vulnerabilities`) filters with exact, case-sensitive SQL equality:
  `conditions.append(VulnerabilityFinding.severity == severity)` — no `lower()` / `ilike()`.
- Stored severities are lowercase: the OSV correlator writes `critical`, `unknown`, etc. (`database.py:424` `VulnerabilityFinding.severity`).
- Live API proof (same disposable DB, owner session):
  - `?severity=Critical` → 200, **0 items**; `?severity=critical` → 200, **4 items** (all `GHSA-8q59-q68h-6hv4`).
  - `?severity=Unknown` → 200, **0 items**; `?severity=unknown` → 200, **4 items** (all `PYSEC-2021-142`).
- The other two filters on the same page are NOT affected: the Review filter sends lowercase `reviewed=true/false` (parsed as bool by the API) and the search box is client-side; both were verified working at the API level (§4).

### Reproduction (disposable environment)

1. Serve `integrated/` (head 0022) with a real OSV scan that produces findings (here: `pyyaml==5.3.1` → GHSA-8q59-q68h-6hv4 critical + PYSEC-2021-142 unknown).
2. Open the Vulnerabilities page as owner — rows are listed (8 rows in this run: 4 scans × 2 findings).
3. Select **Critical** in the Severity dropdown. Observed: 0 rows + "No vulnerability findings recorded". Expected: the 4 critical rows.
4. Select **Unknown**. Observed: 0 rows. Expected: the 4 unknown-severity rows.

### Scope of impact

- Only the severity filter is broken; the unfiltered list, search, and review filter work, and the API itself is correct for lowercase values. The fix is a one-sided normalisation (lowercase the query value in the API, or lowercase the select value in the UI — **not decided here, not applied**; the fix happens only under GPT 2's coordinated ownership decision, with independent verification before closing).
- Note for the fix owner: the same exact-match pattern exists for other query filters elsewhere in the API; whoever fixes D1 should check whether any other UI select sends a differently-cased value to an exact-match filter (not verified in this task — out of scope after the stop).

## 2. Observation O1 — contract PUT treats If-Match as opt-in (NOT claimed as a defect)

The U03 brief described the contract edit as "400 if missing/invalid" If-Match. The code does not do that:

- `backend/app/main.py:1619` (PUT `/api/contracts/{record_id}`): `expected = request.headers.get("if-match"); if expected is not None:` — a **missing** header skips the version check entirely and the edit applies (version bumps; the `StaleDataError` backstop is the only guard). A **non-digit** header → 400 "If-Match must contain the contract version". A **stale numeric** header → 409 "This contract changed. Reload it before saving your edits."
- Verified live: PUT with no `If-Match` → 200, contract went v2 → v3, `rpo_minutes` 30 persisted. PUT with `If-Match: abc` → 400. PUT with `If-Match: 1` after v2 → 409. The UI always sends `If-Match: String(initial.version)` on edit (`Contracts.tsx:103`), so the UI path is correctly guarded; only a direct API caller can bypass the check by omitting the header.
- Recorded as an observation for GPT 2 to rule on (brief-vs-code divergence), **not** as a defect: the code is internally consistent and the UI is safe; whether "missing must be 400" was the intended spec is a coordination decision.

## 3. Environment (disposable; nothing shared touched)

- Disposable SQLite app DB at `/var/tmp/u03/run1/workspace.db`, migration head **0022**, 37 tables. No Postgres used (SQLite only — see §10).
- Real uvicorn subprocess on `127.0.0.1:8031` serving the real built frontend (`integrated/frontend/dist`) and the real backend from `integrated/backend`. Server script: `u03-evidence/serve.py`.
- Interpreter: `~/workspace/eri_data_collection/dev/.venv/bin/python` (SQLAlchemy 2.1.9; system python3's 1.4.50 cannot run the app). `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider` (for the test runs that did not happen — §9).
- Users: owner, collaborator, reviewer (created via `/api/auth/setup` + `/api/team`). All API calls via `httpx` with `trust_env=False` (sandbox egress proxy otherwise breaks localhost requests — the F04 lesson).
- Browser: Playwright Chromium **139.0.7258.5**, binary `/home/hatch/.cache/ms-playwright/chrome-linux/chrome` (the default headless-shell binary is absent in this VM; the system `/opt/meta-chromium/chrome` requires the Hatch WebGL domain policy and was not used). Viewport **1440×900**. Launched with `--no-proxy-server`.
- No production source modified: `find integrated/ -newermt "2026-12-02 09:00"` outside `acceptance/` returns nothing (only `__pycache__`, excluded). `dev/`, `app-gaps/`, `mseries/`, all frozen candidates, and the Mac were not touched. No Postgres roles/DBs were created on the shared cluster.

## 4. Seed data (all genuine, no fabricated operational data)

- Collection root approved (owner) for `/var/tmp/u03/scan-target`; data source created from it.
- **Real SBOM scan against live OSV** (`https://api.osv.dev/v1/querybatch`, target = single-component `requirements.txt` with `pyyaml==5.3.1`): exactly **2 advisories** — `GHSA-8q59-q68h-6hv4` (severity `critical`, fixed version present) and `PYSEC-2021-142` (severity `unknown` — that is the genuine OSV severity for this advisory, not a placeholder). Scan completed; findings verified field-by-field against direct DB reads (advisory_id, component `pyyaml` 5.3.1, severity, fixed_version): **0 mismatches**.
- Two owner rescans + one API-created scan: findings are per-scan, so the DB held **8 finding rows** (4 scans × 2) at browser time. Rescans deduped within a scan (2 findings each, no duplicates).
- Inventory import of the `1.0` fixture via API (201); snapshot id `1eb2e905-0057-47a8-8bde-028bb930d9d6`.
- Recovery contract "Volume recovery" created via API (201, version 1) against that snapshot; edited via API to version 2 (`rpo_minutes` 30), then to version 3 by the no-`If-Match` edit in §2.
- Incidents: operator report (owner, 201), finding-linked incident (201, `finding_id` `dbfcd985-…` persisted), scan-failure incident (failing scan against a nonexistent path under the approved root → scan `failed` + incident auto-created).

## 5. API legs — 63 live checks, 63 passed, 0 failed

Evidence: `integrated/acceptance/u03-evidence/evidence.json` (63 live checks; 8 superseded probe errors, each annotated in the file with the reason — all were probe-side: wrong column name, wrong body shape, or stale expectation — and each was re-run correctly). Summary by area:

### 5.1 Vulnerabilities + scans (16 checks)

- List vs direct DB reads: count 2/2 at seed, fields 0 mismatches (advisory, component, version, severity, fixed_version).
- Filters: `severity=critical` → only GHSA; `severity=unknown` → only PYSEC; unknown severity value → 200 empty; `q=pyyaml` → both; `q=GHSA-8q59` → 1; `reviewed=false` → only the unreviewed finding; `reviewed=true` → only the reviewed finding; `scan_id=` → that scan's findings.
- Review: reviewer → 403 ("Reviewer access is read-only", matrix 8.1); collaborator → 200; persisted in `vulnerability_finding_reviews` (`reviewed_by` = collaborator id, note stored); `vulnerability.reviewed` audit row written (count 2 → 4 across the two review rounds); owner re-review replaces the note (200); missing finding → 404.
- Scan controls (all owner-only per matrix §7): collaborator create scan → 403 (7.1); owner create → 201; scan outside approved roots → 422; collaborator rescan → 403 (7.2), owner rescan → 201 and completed with findings deduped; collaborator rederive → 403 (7.3), owner rederive → 200 (`components: 1, edges: 3, skipped_advisories: []`); collaborator flag-stale → 403 (7.4), owner flag-stale → 200 (`invalidated_edges: 2`, `canonical_id: pkg:pypi/pyyaml@5.3.1`) and the edges are recorded in DB with `invalidation_reason='component_flagged_stale'` (4 total across runs); collaborator requalify → 403, owner requalify → 202, job `succeeded`.
- **Stale labelling (G2 requalification, working as designed):** the owner requalify run reset the three then-completed OSV scans (`706b8e34…`, `1a888cfb…`, `895927b2…`) to status `unknown`, `advisory_stale = true`, `advisory_fetched_at = null`, with the full "G2 correction (2026-11-29)…" notice stored on the row and exposed verbatim by the API (`sbom_scan_view` returns `status`, `advisory_stale`, `correction_notice` directly). Findings and `finding_count` preserved as history. A scan created after the requalify (`63f077b1…`) stayed `completed` with a real `advisory_fetched_at`. Audit: `sbom_scan.requalified_g2` ×3. This is the designed behaviour, not a defect.

### 5.2 Incidents (12 checks, API spot-checks building on F09)

- Status machine (operator incident): collaborator status change → 403; owner `open→investigating` → 200; illegal `investigating→open` → 409 with the exact message ("Incident cannot move from investigating to open; allowed next states: ['contained', 'resolved']"); `investigating→resolved` → 200 with `resolved_at` set; `resolved→open` → 200 with `resolved_at` cleared (DB-verified both).
- Evidence attach: correct body (`{"kind": "note", "note": …}`) owner → 200, `evidence_links` persisted in incident `details` with `attached_by`/`attached_at`; collaborator → 403; bad kind → 422.
- Recovery decision: correct body (`alternative_id`/`source`/`rationale`) — owner with an unknown alternative → 404 "No recorded recovery selection for that alternative" (selection binding enforced); collaborator → 403 (gate runs before the lookup). The owner-200 path (real selection) was verified by F09 and was **not** re-run here (see §9).
- Reviewer create incident → 403 (matrix 12.1).

### 5.3 Recovery contracts (11 checks)

- Validation: unknown snapshot → 404 "The selected inventory no longer exists"; bad workload → 422 "Select an EC2 instance or EBS volume from this inventory"; missing name → 422.
- Authz: collaborator create → 403 (10.1); collaborator edit → 403 (10.2); collaborator delete → 403 (10.3); owner edit with `If-Match: 1` after v2 → 409; owner edit with non-digit `If-Match` → 400; owner edit with no `If-Match` → 200 (see O1, §2); owner delete → 204, then GET → 404; edited `rpo_minutes` (30, then 45 in the final edit check) persisted in the contract JSON `body` (verified by direct DB read — `rpo_minutes` is a body field, not a column); contract detail read returns version + flattened body fields (`contract_view`).

### 5.4 Setup / seeding checks (24 checks)

Setup (owner 201), team creation (collaborator + reviewer 201), collection-root approval (201), data-source creation (201), live OSV scan completion with exactly the 2 expected advisories, inventory import (201), contract create (201, v1), operator + finding-linked incidents (201, `finding_id` persisted), failing scan → `failed` + scan-failure incident. One early probe failure was a probe error (scan attempted before the collection root was approved → 422, fixed by ordering; the DB was reset and the run repeated cleanly).

## 6. Browser leg — defect confirmation only (7 checks, all passed)

Owner login via the real sign-in form; Vulnerabilities page via the sidebar nav.

- Unfiltered list shows **8 rows** = DB count of 8 finding rows (4 scans × 2 findings). Screenshot: `u03-evidence/defect-vuln-unfiltered.png`.
- Select **Critical**: **0 rows**, subtitle "0 on this page", empty state "No vulnerability findings recorded". DB holds 4 critical rows at that moment. Screenshot: `u03-evidence/defect-vuln-severity-critical-empty.png`.
- Clearing the filter restores all 8 rows.
- **Browser hygiene during this leg: 0 console errors, 0 page errors, 0 HTTP 500s.** (No failed requests at all in the leg; the only HTTP responses were the expected 200s plus the filter's 200-with-empty-items.)

Per the defect protocol, no further browser legs were run after this confirmation.

## 7. Stale / unavailable labelling — findings

- **Working:** G2 requalification labelling (§5.1) — status `unknown` + `advisory_stale` + correction notice, API-exposed verbatim. Scan-failure incidents are recorded (not hidden). The `unknown` severity on PYSEC-2021-142 is genuine OSV data, displayed as-is.
- **Broken (D1):** the severity filter's empty result is presented with the "No vulnerability findings recorded" empty state, which mislabels a filtered-empty view as a no-data state. Even after the filter itself is fixed, the page should show the "No matching findings" variant when a filter is active (it already has that branch for search queries — `!page.items.length && !query` vs `!page.items.length` with a query — but the severity/review filters do not set `query`, so they fall into the no-data branch).
- Not assessed: stale/unavailable labelling in the Incidents and Contracts UI, and the review-filter/search empty states in the browser — NOT VERIFIED (§9).

## 8. Authorisation summary (API-verified; UI authz NOT verified)

| Area | Owner | Collaborator | Reviewer |
|---|---|---|---|
| Create / rescan / rederive / flag-stale / requalify scan (§7.1–7.4) | 200/201/202 | 403 | not exercised at API level |
| Review finding (8.1) | 200 | 200 | 403 |
| Read vulnerabilities / scans | 200 | 200 | 200 (list reads; reviewer UI leg not run) |
| Create incident (12.1) | 200 | 200 | 403 |
| Incident status / evidence / recovery decision (12.2–12.5) | 200 | 403 | not exercised |
| Create / edit / delete contract (10.1–10.3) | 200/201/204 | 403 | not exercised |
| Read contracts | 200 | 200 | not exercised |

Expected authz/validation errors are recorded separately from defects (§5, evidence.json); none of them is a defect. UI-level authz (disabled buttons for reviewer, error banners for collaborator) was NOT verified (§9).

## 9. What remains NOT VERIFIED (stopped per defect protocol)

- **Vulnerabilities UI:** review modal click-through (Mark reviewed / Re-review), Link-to-incident modal, Rescan button click, search box, review-state filter, loading/empty/populated/error states beyond the defect leg, reviewer read-only buttons. (API equivalents verified in §5.1.)
- **Incidents UI:** every control — status dropdown clicks, evidence attach modal, recovery-decision modal, Report incident modal, search/status filters, empty state, illegal-transition error surfacing. (API equivalents verified in §5.2 and in depth by F09.)
- **Recovery contracts UI:** list/detail display vs DB, create/edit/delete via the UI, validation errors surfaced, `If-Match` concurrency in the UI, stale/unavailable labelling (superseded versions, missing snapshot), ContractReadiness panel. (API equivalents verified in §5.3.)
- **Collaborator + reviewer UI legs** (all three areas).
- **Existing tests:** the relevant vulnerability/scan/contract/incident test files were NOT run.
- **Postgres:** all legs ran on SQLite only; no Postgres leg was run.
- **Mac-side verification:** not run (and not permitted until a candidate is accepted and Mohit says port).
- **F07B sync-path behaviour** in the browser (not exercised; the fix's report was read, the sync control was not clicked).

## 10. Limitations and coverage notes

- The API legs ran against a DB that accumulated state across probe re-runs (rescans, re-reviews, requalify). Every check that depended on state was written against the state as observed at that point (e.g. `reviewed=false` expecting 1 row after the earlier run had reviewed PYSEC; the flag-stale leg used a fresh scan/component after the first was already flagged). Those dependencies are annotated in the probe scripts.
- The contract used by the API legs ended at version 3 (`rpo_minutes` 30); the final probe edit set 45 in its request body but its response was not asserted for persistence beyond the 400/409 checks — the persisted `rpo_minutes` at cleanup was 30 (verified by direct DB read in leg 4).
- `VulnerabilityExplorer.tsx` is a ResilienceLab component (release-advisory explorer), not the Vulnerabilities page; it is outside U03's scope and was not verified. The three in-scope pages reach the API through the shared `send()` in `api.ts` — confirmed by source read for `Vulnerabilities.tsx` (1 `send(` site + page hook), `Incidents.tsx` (4 sites), `Contracts.tsx` (1 site + editor save).
- The defect was found on the first browser leg; the task stopped there by design. Nothing in §5 was re-run after the stop.

## 11. Cleanup (verified)

- Uvicorn server stopped (PID 8762 + wrapper 8760 killed; port 8031 free afterwards).
- Disposable directory `/var/tmp/u03` removed entirely (server, DB, scan target, seed, logs, shots). Verified absent.
- No disposable Postgres roles/DBs were created in this task (SQLite only); the shared cluster was not touched. Other tracks' servers (ports 8020, 8051, 8061, 8062, 8481) were left running untouched.
- No production source modified (§3). The only files written are this report and `integrated/acceptance/u03-evidence/`.

## 12. Artifacts (durable acceptance storage)

- Report: `integrated/acceptance/task-u03-vulnerabilities-incidents-recovery-contracts.md` (this file).
- `integrated/acceptance/u03-evidence/evidence.json` — all 71 check records (63 live: 63 passed, 0 failed; 8 superseded probe errors with reasons) + browser hygiene block.
- `integrated/acceptance/u03-evidence/defect-vuln-unfiltered.png` — Vulnerabilities page, 8 rows, no filter.
- `integrated/acceptance/u03-evidence/defect-vuln-severity-critical-empty.png` — same page after selecting Critical: 0 rows + "No vulnerability findings recorded".
- `integrated/acceptance/u03-evidence/probe_api.py`, `probe_api2.py`, `probe_api3.py`, `probe_api4.py`, `probe_browser_defect.py`, `serve.py` — the exact scripts that produced the evidence (re-runnable against a fresh disposable DB; `seed.json` was deliberately NOT retained — it held the disposable test passwords).

## 13. Verdict and next step

**U03 is NOT complete.** One genuine defect (D1, severity filter) was found and confirmed in the real UI against the real backend; per the defect protocol the task stopped there and no fix was applied. The API surface of all three areas verified cleanly (63/63 live checks), and the G2 stale-labelling behaviour verified as designed, but the UI verification of incidents and contracts, the remaining vulnerability controls, the collaborator/reviewer UI legs, and the existing-test runs are all still owed.

**Requested next step:** GPT 2's coordinated ownership decision on D1 (fix owner + whether the fix is a UI lowercasing, an API case-insensitive match, or both), then a re-run of the stopped U03 legs after the fix lands, with independent verification before closing. Observation O1 (opt-in If-Match) is referred to GPT 2 for a ruling at the same time.
