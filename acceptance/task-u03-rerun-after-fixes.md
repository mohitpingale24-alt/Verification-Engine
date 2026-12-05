# Task U03 re-run after U03B + U03C + U03D — Vulnerabilities, Incidents, Recovery Contracts

- **Task:** U03 re-run (GOT 3, Addendum 131; re-run ordered by GPT 2, Addendum 159)
- **Target:** latest `integrated/` at migration head 0022, including U03B (severity-filter fix), U03C (Incidents empty-state fix) and U03D (Incidents search fix), all verified by GPT 2
- **Worker:** U03 re-run subagent (session `b4664c08`)
- **Date:** 2026-12-02
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.
- **Original U03 report (NOT modified):** `integrated/acceptance/task-u03-vulnerabilities-incidents-recovery-contracts.md`

## 0. Verdict summary

**Re-run complete. No defect found.** Every stopped U03 leg was re-run in the real UI against the real backend: Vulnerabilities UI (review / link / rescan / search / filters), Incidents UI (every control), Recovery Contracts UI (list / detail / create / edit / delete / concurrency / stale labelling / readiness), collaborator and reviewer legs across all three areas, and the focused existing-test files. The three fixes hold live:

- **D1 (U03B) fixed and re-confirmed:** severity filter Critical returns its GHSA row in the UI; all six capitalised severities return rows via the API.
- **O2 (U03C) fixed and re-confirmed:** status-filtered empty Incidents view shows "No matching incidents", not "No incidents recorded".
- **D2 (U03D) fixed and re-confirmed:** Incidents search works end to end — matching term returns its row, non-matching term shows "No matching incidents" (the state U03C recorded as NOT VERIFIED, now verified twice over).

**Counts.** Phase 0 (empty/loading) 8/8. Seed 21/21. Owner browser run 1: 32 checks, 31 passed, 1 failed (see §7 — the failure was a stale probe expectation, corrected in run 2). Owner browser run 2: 57 checks, 53 passed, 4 failed — the 4 failures are ONLY the console.error log lines for the four deliberate negative probes (2× 404, 2× 409); every product check passes. Roles browser run: 32 product checks pass (R1–R29 + H2); the 7 "failed" entries are the console.error log lines for the seven deliberate 403 denial probes. Focused existing tests: **48 passed, 0 failed, in 149.10s**. Browser hygiene: 0 HTTP 500s in every leg; 0 page errors; the only console.error lines are the 11 deliberate negative-probe responses (4 in run 2, 7 in the roles run), each mapped to its probe in §6.

**U03 is closable subject to GPT 2's verification of this report.** Two items remain NOT VERIFIED and are carried as limitations, not failures (§9): the Postgres leg (SQLite only, same as the original U03) and the readiness panel's "unavailable" state (unreachable through the API — snapshots cannot be deleted while referenced).

## 1. Environment

- **Tree:** `~/workspace/eri_data_collection/integrated/`, migration head 0022 (22 version files, `alembic_version = [('0022',)]` in the disposable DB).
- **Source fingerprints at run time:** `backend/app/main.py` md5 `302214c4…` (U03D state), `frontend/src/Vulnerabilities.tsx` `d29fbd74…`, `frontend/src/Incidents.tsx` `8d6f1fec…`, dist bundle `index-XqXwBAZb.js` (matches the U03D build).
- **Runtime:** disposable SQLite DB at head 0022 (37 tables), real uvicorn subprocess on 127.0.0.1:8037, real built frontend served, owner + collaborator + reviewer users. No production source modified; no other tree touched.
- **Browser:** headless Chromium 139.0.7258.5 (Playwright binary `~/.cache/ms-playwright/chrome-linux/chrome`), viewport 1440×900.
- **Tooling:** `dev/.venv/bin/python` (httpx 0.29.0, SQLAlchemy 2.1.9); `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider`; pytest run from the repo root `integrated/` (the U03B §5.3 wrong-CWD trap avoided).
- **Probe discipline:** every httpx client built with `trust_env=False` (the sandbox egress proxy is exported in env vars and would otherwise hijack localhost requests).

## 2. Seed (genuine data, no fixtures invented)

Seed script `probe_seed3.py`, **21/21 passed** (evidence: `evidence_api.json`).

- Owner setup 201 (second call 409 "Workspace already configured", tolerated); collaborator + reviewer created; collection root approved; data source created.
- **Real OSV scan** of a local target (`pyyaml==5.3.1`) completed with exactly 2 findings: GHSA-8q59-q68h-6hv4 (critical) + PYSEC-2021-142 (unknown).
- Inventory imported from the in-tree 1.0 fixture; contract "Volume recovery" created v1 via the API; operator incident; finding-linked incident (finding_id persisted); failing scan → scan-failure incident auto-created.
- **Real assessment** via POST /api/jobs/analyze (bounds attack_depth 1, recovery_depth 1, max_states 100, timeout_seconds 60) → 202, worker drained it, analysis row status `violation`.
- Selection created via the API (source analysis, alternative_id = the real plan backup id, the full recovery-point ARN `recovery-point::arn:aws:ec2:us-east-1::123456789012:snapshot/snap-001`, status selected) → 201.
- Readiness-probe contract "U03 rerun readiness probe" created via the API (fixture body + required_operations=[{principal_arn: `arn:aws:iam::123456789012:role/NotInSnapshot`, action: `ec2:DescribeVolumes`, resource_arn: vol-001}]) → 201. This is the genuine API-reachable way to get a "Missing" readiness reference: `validate_contract_references` (main.py:196-215) 422s on any missing/wrong-type workload, backup, key, or main principal, but does NOT validate required_operations / validation-action principals, so an operation naming a principal outside the snapshot is API-creatable and the readiness panel must label it Missing.

Seeded ids (disposable DB, now deleted): owner `e93805f4-78cb-461b-9f53-f2a15e5c69bf`; collaborator `6577fd18-f70d-4296-a952-4dbbd8549987`; reviewer `593656e4-ac6a-4546-9ebf-da0b64c09b51`; data source `a03f2ef4-066b-48f7-9b45-0c6211b7cab4`; scan `ecc9f729-ce23-4ddc-9351-8c31becd734d` (completed); failing scan `f24f5657-eb26-45ea-9639-1297e1aeea2b` (failed); GHSA finding `36dd2502-a9d7-4c70-861f-07df5fe4a6c0`; snapshot `126aaf17-e746-452a-ae22-423df72dc699`; real contract "Volume recovery" `c2ae8a21-01a7-451c-9251-c0891adc30c2` v1; seed analysis `3bff01de-8f92-453c-b9c0-87767b310665` (status `violation`); selection `1af311a9-6255-4f91-be10-ed16bc65765d`; operator incident "U03 rerun pump failure" `2c2d64ea-e2e2-4cbe-8ea7-e2a652276381` (operational, high, open); finding-linked incident `818af2ad-be61-49dc-aded-6f2582ce04e4` (vulnerability, critical, open); scan-failure incident (title "SBOM scan failed for /var/tmp/u03rerun/scan-target/does-not-exist", open).

### 2.1 Seed-artifact observation (NOT a defect)

The first seed script used the project's test helper `_seed_analysis`, whose contract had body `{}` — a state the create API can never produce (ContractBody.backup_ids is `Field(min_length=1,...)` required). That contract white-screened the Contracts list page (`c.backup_ids.length` on undefined, Contracts.tsx:14; `contract_view` at main.py:125-127 returns `{**record.body,...}`, so a `{}` body yields a view with no `backup_ids` key). This was a **seed artifact, not a product defect**: no genuine workflow reaches that state — the create API rejects an empty backup list, and every contract the API can create carries `backup_ids`. The seed was rewritten (seed3) to create the contract through the API, and the crash disappeared. Recorded here so the observation is not mistaken for a finding later. The first seed's S8b also failed because the selection endpoint 404s ("No recovery plan with that backup id in this analysis") when the alternative_id is not a real plan id — the old "backup-a" was the fabricated helper's plan id, while the real assessment's plan carries the full RP ARN.

## 3. Phase 0 — loading / empty states (before seeding): 8/8

Evidence: `evidence_empty.json` (8/8, 0 failed); screenshots `shot-vuln-empty.png`, `shot-incidents-empty.png`, `shot-contracts-empty.png`.

- Loading spinner shows while findings load (route-delayed /api/vulnerabilities).
- Empty DB shows "No vulnerability findings recorded" (and NOT "No matching findings").
- "No incidents recorded" + "Report your first incident" action.
- Contracts with no snapshots shows "Collect or import an inventory first" and the Create contract button disabled.

## 4. Vulnerabilities UI (owner, run 1: V1–V10)

Owner browser run 1 (`probe_browser_owner.py`): **32 checks, 31 passed, 1 failed** — the 1 failure was V9c, a stale probe expectation (see §7). The run then crashed at I4a on a probe bug (`get_by_label("Note")` matching 2 elements — the evidence-kind select's accessible name contains the "note" option text); run 1's evidence file was never written (crash before the write), so run-1 checks are recorded here from the contemporaneous run log, corroborated by the final DB state (§8). Run 2 resumed at I4.

- **D1 re-confirmed fixed:** severity filter Critical returns its GHSA row in the UI; clearing the filter restores all rows.
- **Review:** Mark reviewed persists the note + reviewer + time, writes a `vulnerability.reviewed` audit row, shows the reviewed badge; the review-state filter reflects it; Re-review replaces the note.
- **Link to incident:** creates the incident with finding_id persisted (finding-linked incident `818af2ad…`, plus a second PYSEC-linked incident from the UI); each linked incident carries exactly 1 `incident.reported` audit row.
- **Rescan:** the Rescan button queues a real scan that completes; findings went 2 → 4 (a second GHSA + second PYSEC from the rescan target).
- Search box, review-state filter and severity filter all exercised against the DB (see also the API leg in the original U03 report, 63/63, which stands).

## 5. Incidents UI (owner)

### 5.1 Status walk + illegal transition (run 1, I1–I3)

- Full legal walk open → investigating → contained → resolved → open via the status dropdown clicks, with `resolved_at` set on resolve and cleared on re-open, and 4 `status_changed` audit rows.
- Illegal transition open → resolved surfaced as a 409 in the error banner; status stayed open.

### 5.2 Evidence, recovery decision, report, search, filters (run 2, I4–I8)

Owner browser run 2 (`probe_browser_owner2.py`, resume for I4–I8 + C1–C10): **57 checks, 53 passed, 4 failed** — the 4 failures are ONLY the console.error log lines for the four deliberate negative probes (2× 404, 2× 409); every product check passes. Evidence: `evidence_owner2.json`. Screenshots: `incidents-detail.png`, `incidents-search.png`.

- **I4 evidence attach:** valid data_source reference renders the count; the link is persisted in `incidents.details.evidence_links` (there is NO `evidence_items` table); the audit action is `incident.evidence_attached`, not `incident.evidence_added`. Bogus reference → 404 detail "No data_source record with that id" in the banner, no link written. Note-kind text-only attaches.
- **I5 recovery decision:** bogus alternative → 404 detail "No recorded recovery selection for that alternative". A real decision with the full RP ARN renders as `analysis · selected` in the row, is persisted in `details.recovery_decision`, and writes audit `incident.recovery_decision`.
- **I6 Report incident modal:** creates the incident (kind operational, status open). (Repeated runs created 8 duplicate "U03 rerun UI-reported incident" rows — a probe artifact; checks are baseline-relative.)
- **I7 search (U03D re-confirmation):** "pump" returns its row; a non-matching term returns 0 rows and shows "No matching incidents" with "No incidents recorded" absent; clearing restores the rows. This is the state U03C recorded as NOT VERIFIED — now verified in the UI.
- **I8 status filter (U03C re-confirmation):** Resolved → 0 rows and "No matching incidents"; Open shows the open rows.
- **V9c corrected expectation:** each of the operator / finding-linked / PYSEC-linked incidents has exactly 1 `incident.reported` row; the scan-failure incident has 0 (by design — audited as `sbom_scan.failed`, count == 1). This is the same correction GPT 2 recorded for F09 (Addendum 125).

## 6. Recovery contracts UI (owner, run 2, C1–C10)

Evidence: `evidence_owner2.json`. Screenshots: `contract-detail.png`, `assessments-stale.png`, `contract-created.png`.

- **C1 list/detail vs DB:** RPO 60 v1, both contracts listed, workload id shown, readiness panel "Assessment input readiness" with Present references.
- **C2 Run assessment via UI:** produces a real analysis row (status `holds_within_bounds`, count +1).
- **C3 UI create:** with fixture values, persists the contract v1 and shows it in the list.
- **C4 UI edit:** RPO 60 → 30 bumps version v1 → v2; the list shows "RPO 30 min".
- **C5 stale labelling:** the real contract's analyses are flagged `reassessment_needed` after the edit; the Assessments page shows the "need reassessment" notice + "Stale — needs reassessment".
- **C6 `If-Match` concurrency in the UI:** editor open at v2, API bump v2 → v3 with the CSRF token, UI save → 409 detail "This contract changed. Reload it before saving your edits." (the API's 409 detail at main.py:1625/:1646, shown via api.ts `send()` which surfaces `body.detail` verbatim); version stays 3. After a page reload the editor loads v3 and the save succeeds v3 → v4. The editor must be reloaded (not just re-opened) to get the current version — the banner's "Reload it" instruction is the designed recovery (Contracts.tsx:103 sends `If-Match: initial.version`, where `initial` is the detail page's loaded contract).
- **C7 measured validation:** a validation with no duration/artifact does not save (browser required-field validation blocks it); version stays 4.
- **C8 delete of the analysis-referenced real contract:** → 409 detail "Contract is referenced by an analysis or active job"; the contract still exists. (The confirm modal closes itself on error — `remove()` sets `setConfirm(false)` — so there is no "Keep contract" to click; the contract's survival is verified in the DB and the list.)
- **C9 delete of the unreferenced UI-created contract:** removes it; it leaves the list.
- **C10 readiness panel:** the readiness-probe contract's panel labels exactly 1 reference Missing (the required-operation principal) and status "1 selected reference needs attention".

## 7. Collaborator + reviewer UI legs (run 3, R1–R29)

Evidence: `evidence_roles.json` — **32 product checks pass, 0 product failures** (the 7 "failed" entries are the console.error log lines for the seven deliberate 403s; see §9). Screenshots: `roles-collaborator.png`, `roles-reviewer.png`.

### 7.1 Collaborator (R1–R15) — all pass

- **R1** sees the vulnerability list. **R2** review persists in the DB (PYSEC finding `7ecc0377…`, note "Collaborator checked the advisory; upgrade planned."). **R3** writes a `vulnerability.reviewed` audit row with the collaborator as actor.
- **R4** rescan → owner-only 403 banner "Only the workspace owner can perform this action"; **R5** no new scan queued (sbom_scans stays 3).
- **R6** link-to-incident creates the incident with the finding_id (`3172fe7e…`, finding `7ecc0377…`). **R7** report-incident creates the incident.
- **R8** status change → owner-only 403 banner; **R9** the operator incident's status stays open in the DB.
- **R10** evidence attach → owner-only 403 banner. **R11** recovery decision → owner-only 403 banner.
- **R12** contract edit save → owner-only 403 banner; **R13** contract version unchanged (stays 4). **R14** contract create save (full form) → owner-only 403 banner; **R15** no contract created.

### 7.2 Reviewer (R16–R29) — all pass

- **R16** "Read-only reviewer access" banner visible (App.tsx:276). **R17** Vulnerabilities list renders rows.
- **R18** Rescan button disabled. **R19** review button disabled (Mark reviewed / Re-review, whichever the row shows). **R20** Link to incident button disabled.
- **R21** read-only banner visible on Incidents. **R22** Report incident button disabled. **R23** status select disabled. **R24** Attach evidence button disabled. **R25** Recovery decision button disabled.
- **R26** read-only banner visible on Contracts. **R27** Contracts list renders rows.
- **R28a/b (observation, not a defect):** the reviewer's Create contract and Edit contract buttons are ENABLED — App.tsx:279 passes no `readOnly` to the contract pages, so the Contracts page does not gate those buttons in the UI. The API is the enforcement: **R28c** the reviewer edit save → 403 banner "Reviewer access is read-only"; **R29** contract version unchanged (stays 4). This matches the U01 collaborator ruling (server enforces, zero state change — design, not a defect). No fix ordered, none applied.
- **Reviewer denial mechanism (verified in source):** `require_user` (auth.py:103-110) rejects ALL reviewer mutations (any POST/PUT/PATCH/DELETE except logout/password) with 403 "Reviewer access is read-only", audited via `_audit_denial` — BEFORE the owner check runs. The collaborator gets the owner-only detail instead (auth.py:122,145). The two denial messages are distinct by design.

## 8. Existing tests (focused files): 48 passed, 0 failed

Command (from the repo root `integrated/`, `TMPDIR=/var/tmp PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider -q`):

```
backend/tests/test_l1_incident_status_machine.py
backend/tests/test_7b_incident_association_preservation.py
backend/tests/test_7c_narrow_field_preservation.py
backend/tests/test_l10_incident_downgrade_preserves.py
backend/tests/test_nf2_incident_denial_audit.py
backend/tests/test_4c_scan_authorization.py
backend/tests/test_step1_r1_sbom_target_sealed.py
backend/tests/test_composition_contract.py
backend/tests/test_nf2_contract_denial_audit.py
```

Result: **48 passed in 149.10s (0:02:29), EXIT=0**. Log: `u03-rerun-evidence/pytest_focused.log`. The full 18-file regression was NOT re-run, per the brief — it stands at 282 passed / 1 failed from U03B §10.2, the 1 failure being the known pre-existing environmental getpwnam failure (no `postgres` OS user in this VM), which GPT 2 accepted as not blocking U03B's closure.

## 9. Browser hygiene

- **HTTP 500s:** 0 in every leg (H1 in run 2, H2 in the roles run — both pass; `failed_requests` empty in run 2).
- **Page errors:** 0 in every leg.
- **Console errors:** 11 total, every one a deliberate negative-probe response, each mapped to its probe:
  - Run 2 (4): 2× 404 from I4d (bogus evidence reference) and I5a (bogus alternative); 2× 409 from C6b (stale save) and C8a (blocked delete).
  - Roles run (7): 1× 403 each from R4 (collaborator rescan), R8 (status), R10 (evidence), R11 (decision), R12 (contract edit), R14 (contract create), R28c (reviewer contract edit).
  - No unexplained console error, no unexplained failed request.
- **Browser:** Chromium 139.0.7258.5, viewport 1440×900 (all legs).

## 10. State coverage

| State | Covered |
|---|---|
| Loading | Phase 0 spinner while findings load (route-delayed API) |
| Empty | Vuln / Incidents / Contracts empty states (Phase 0, 8/8); empty DB still shows "No vulnerability findings recorded" / "No incidents recorded" after the fixes |
| Populated | All three pages with real rows, displayed values compared with DB records in every leg |
| Error | 404/409/403 banners surfaced verbatim from `body.detail` (I4d, I5a, C6b, C8a, R4/R8/R10/R11/R12/R14/R28c); illegal status transition 409 |
| Stale | Contract edit → analyses flagged `reassessment_needed`, Assessments "need reassessment" notice + "Stale — needs reassessment"; stale If-Match save → 409 with reload recovery |
| Unsupported | Not exercised — no unsupported path exists in this scope on SQLite (the Docker/Postgres unsupported paths belong to other tasks) |
| Unavailable (readiness) | **NOT VERIFIED** — the readiness panel's "unavailable" state needs a missing/malformed snapshot payload, which the API cannot produce (snapshots cannot be deleted while referenced — DELETE is blocked 409). The "Missing" reference state IS verified (C10). |

## 11. Probe-bug history (honestly recorded; all fixed, none a product defect)

- Audit table is `audit_events` (not `audit_logs`) with `target_id` (not `record_id`).
- Evidence lives in `incidents.details.evidence_links` / `details.recovery_decision` (no `evidence_items` / `recovery_decisions` tables).
- `rpo_minutes` is in the contract body JSON, not a column; contract title likewise.
- The Contracts list white-screen on a `{}`-body contract was the seed artifact in §2.1.
- The Chromium path is `~/.cache/ms-playwright/chrome-linux/chrome` (not `chromium-1181/...`).
- The "Recovery principal" label collision (`get_by_label` is substring-based; scoped to `label.field:has(> span:text-is('Recovery principal'))`).
- The C3 "Choose a workload" invisible-option wait (an `<option>` is never visible text — wait for the select itself).
- The I5b wait resolving against the closing modal's input value (Playwright text matching covers form values) — fixed by polling the row-scoped locator and using the wait's own return value.
- **Run 1 V9c:** the probe expected >= 4 `incident.reported` rows; corrected to >= 3 (the scan-failure incident has none by design) and re-verified in run 2.
- **Run 1 crash at I4a:** `get_by_label("Note")` matched 2 elements; run 1's evidence file was never written. Run 2 resumed at I4.
- **Roles R6:** the link handler shows a notice and refreshes the list — it does not navigate to the incident — so waiting for the incident title on the Vulnerabilities page timed out. Fixed to wait for the "created from PYSEC-2021-142" notice and verify the row in the DB (run 1's V9 did the same DB-first check).
- **Roles R2 (twice):** first, the `.first` PYSEC row was already reviewed from an earlier run, so its button read "Re-review"; fixed to take the first still-unreviewed row's "Mark reviewed" button. Second, the wait for the note text was a race — the list never renders the note (only a reviewed badge + date; the note lives in the DB). It had passed twice while the review modal was still closing, because Playwright text matching covers textarea values. Fixed to wait for the "Re-review" button.
- **Roles reviewer login:** a new page in the collaborator's context stays logged in as the collaborator (shared session cookie), so /login had no Email field. Fixed with a separate browser context for the reviewer.
- **Roles R28c:** the probe expected the owner-only 403 detail for the reviewer; the reviewer is denied earlier in `require_user` with "Reviewer access is read-only" (auth.py:109). Probe expectation corrected; behaviour is by design.
- **Cleanup slip avoided:** screenshots were copied into the evidence dir BEFORE the scratch dir was removed (the U03D cleanup-slip lesson).

## 12. Final disposable-DB state (verified before cleanup)

users 3; data_sources 1; sbom_scans 3; vulnerability_findings 4 (2× GHSA critical, 2× PYSEC unknown); vulnerability_finding_reviews 3; incidents 15 (all open — 4 seed + 8 duplicate UI-reported probe rows + collab-linked + collab-reported + PYSEC-linked); recovery_contracts 2 (v4 / RPO 40 = "Volume recovery", v1 / RPO 60 = readiness-probe); analyses 2 (seed `violation` + C2 `holds_within_bounds`); recovery_selections 1; audit_events 234; alembic_version `0022`. The operator incident's evidence_links count grows by 2 per run-2 execution and the recovery-decision dict is overwritten idempotently — checks in this report are baseline-relative where the DB accumulates probe rows.

## 13. Limitations and what remains unverified

- **Postgres leg: NOT VERIFIED.** All live legs ran against SQLite only, same as the original U03. The U03B/U03C/U03D fixes were likewise verified SQLite-only.
- **Readiness "unavailable" state: NOT VERIFIED** (see §10 — unreachable through the API).
- **Mac-side verification: NOT VERIFIED** (out of scope for this VM re-run; no Mac deployment until an independent qualification verdict accepts a candidate and Mohit says so).
- **Run 1 evidence file:** never written (crash before the write); run-1 checks are recorded here from the contemporaneous run log and corroborated by the final DB state (§12) and by run 2's re-confirmation where legs overlap.
- **Duplicate probe rows:** the 8 duplicate "U03 rerun UI-reported incident" rows and the accumulated evidence_links are probe artifacts in a disposable DB, deleted with it; they do not affect any check (baseline-relative).
- The 18-file regression was not re-run (stands at 282/1 with the environmental getpwnam failure, per the brief).
- No defect was found, so no fix was applied and no source was modified.

## 14. Artifacts

`integrated/acceptance/u03-rerun-evidence/` — 17 files:

- `evidence_empty.json` (Phase 0, 8/8), `evidence_api.json` (seed, 21/21), `evidence_owner2.json` (run 2, 53/57 — 4 failures are the deliberate-negative-probe console lines), `evidence_roles.json` (roles, 32/39 — 7 failures are the deliberate-403 console lines), `pytest_focused.log` (48 passed in 149.10s).
- 12 screenshots: `shot-vuln-empty.png`, `shot-incidents-empty.png`, `shot-contracts-empty.png`, `shot-vuln-list.png`, `shot-vuln-after-rescan.png`, `incidents-detail.png`, `incidents-search.png`, `contract-detail.png`, `assessments-stale.png`, `contract-created.png`, `roles-collaborator.png`, `roles-reviewer.png`.

## 15. Cleanup

- Server on 127.0.0.1:8037 stopped (PID 15477); no 803x listeners remain.
- `/var/tmp/u03rerun/` removed entirely (probe scripts, creds, disposable DB, scan target). No u03rerun DBs remain under /var/tmp.
- Other chats' servers (U08 on 8020/8021, U09B on 8073/8074) were observed running and left untouched.
- No production source modified; no file written outside this report and the evidence dir above.

## 16. Conclusion

The stopped U03 legs have been re-run end to end in the real UI against the real backend at head 0022 with U03B + U03C + U03D landed. **No defect was found.** The three fixes hold live (D1 severity filter, O2 Incidents empty state, D2 Incidents search, including the search-zero-rows state U03C recorded as NOT VERIFIED). All actionable controls in scope were exercised by clicking them; every displayed value was compared with the backend record; owner, collaborator and reviewer authorisation was checked per role with the denials audited and surfaced; loading, empty, populated, error and stale states were covered; browser hygiene is clean apart from the 11 deliberate negative-probe console lines, each mapped to its probe. **U03 is closable subject to GPT 2's verification of this report.**
