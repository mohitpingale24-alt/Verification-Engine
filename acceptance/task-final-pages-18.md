# Task — Final Acceptance Closure, Wave 1, Item 6: verify every visible actionable control across all 18 pages

**Worker:** Prestige (GOT 3) — **Distribution:** GPT 2 go-ahead, Addendum 239 (tree: dev/), amended by Addendum 241 + main-chat call and confirmed by Addendum 242 (tree: integrated/) — **Report:** `dev/acceptance/task-final-pages-18.md`

**Headline: all 18 pages verified live against the running application and backend. 685 controls exercised, 214 displayed-value-to-DB comparisons, 85 permission checks. 11 genuine defects found and precisely recorded (referred, not fixed). 6 legs honestly BLOCKED. 0 unexplained console errors. 1 HTTP 500 (one of the defects).** No defect was fixed in place; no production source was modified.

## 1. Scope and the tree switch

Item 6 as briefed: verify every visible actionable control across all 18 pages using the actual application and backend. The U-series did this on integrated/ before the F1–F4 fixes; this pass runs on the working source with the merged F1–F4 and drift fixes.

The pass STARTED on dev/ (head 0018) under Addendum 239: stage copy `stage/`, server 8131 started, migrations to 0018, frontend served. Minutes in, GPT 2's Addendum 241 ruled (MUSE 707 verified live: dev/ is head 0018 with no gaps modules and a frontend differing from integrated/ on 17 files) that a dev/-only pass would leave every control depending on 0019–0022 / gaps features out of scope — and item 6 is "every visible actionable control", so the pass has to run on the merged tree. The main chat's call extended the ruling to all of wave 1; Addendum 242 confirmed the extension with no correction. The pass SWITCHED to integrated/:

- The dev/ stage server was stopped cleanly (SIGTERM, shutdown complete). `stage/` + `runtime/` (dev DB, head 0018, migrations only, no seed writes) are KEPT under `~/workspace/final-acceptance-work/pages-18/` as the record of the aborted pass. Nothing was verified on dev/.
- A FRESH ISOLATED copy of `~/workspace/eri_data_collection/integrated/` was taken into `stage-integrated/` (backend diff clean at copy time; `integrated/` itself untouched). Own runtime dir `runtime-integrated/`, own disposable DB, same port 8131.
- Defects are STILL referred, not fixed in place. Any fix that follows lands in dev/ — the "fixes in dev/ only" rule stands; only the verification tree changed. `qual-final4/` untouched; never the Mac.

The 18 pages, enumerated from the nav keys in `App.tsx:28-53` and confirmed against the route branches at :195-212: overview, inventories, twin, assessments, lab, data-sources, releases, dependencies, vulnerabilities, contracts, recovery, containment, hardening, monitoring, evidence, incidents, activity, settings. Detail views ride inside inventories / contracts / assessments (route.id); the count is 18 top-level pages. Routing is hash-based (`#/overview`, `#/inventories/<id>`, `#/assessments/<id>?tab=…`).

## 2. Tree state at run time

### Verification tree — integrated/ copy (`stage-integrated/`), verified at staging and re-verified at close (hashes unchanged)
- Migration head: **0022** (`0022_gaps_search_indexes.py`; chain 0001–0022)
- `backend/app/main.py`: `acb42c6f15b561848b345646ee81068a`
- `backend/app/data_collection/redact.py`: `e7dbfe3e6b49a4f7fba539fdf6557a22` (F1 guard, `_BARE40_RE` at :42 — same hash as dev/'s landed F1 fix)
- `frontend/src/App.tsx`: `093d3f2d12f20f7abca6bbfe63948f88`
- `frontend/src/styles.css`: `6da95f684196d34d8e925263a54b4d26`
- `backend/tests/test_drift_reassessment.py`: `6f5c2a967f019f57dcef218ee5bbbefc`
- Gaps modules present: `gaps_exports`, `gaps_notify`, `gaps_recovery`, `gaps_retry`, `gaps_search`
- Frontend dist bundle: `index-D6TGHS7U.js`
- Backend interpreter: `dev/.venv/bin/python` (Python 3.12.3)
- Browser: Playwright Chromium 139.0.7258.5 at `~/.cache/ms-playwright/chrome-linux/chrome`, 1440×900 (`--no-sandbox --headless=new --remote-debugging-port=922x --user-data-dir=/var/tmp/pages18/<batch>/chrome --disable-gpu --no-first-run --window-size=1440,900`)

### Aborted dev/ pass — for the record
- Migration head: 0018 (`0018_reassessment_legacy_backfill.py`)
- `backend/app/main.py`: `0da305262965393c911e28cba2d73f7c`; `redact.py`: `e7dbfe3e…` (same); `App.tsx`: `09454aa14e30ce8005e528d2f0ef38a2`; `styles.css`: `63bbdfcfe03e786d25e918dd0ba0dc2e`; drift test `6f5c2a96…`; dist bundle `index-pKf5hc1J.js`

### Wave-1 landings in dev/ during the run
dev/ changed mid-run: `dev/backend/app/main.py` at close (`ed65f863…`) differs from the staging snapshot (`0da30526…`). The diff shows dev/ gaining the gaps imports (`gaps_recovery`, `RecoverySelectionApprove`), the gaps_recovery router, the R3-L1 destination-denial rows, and the Item 3 cancel-race guard — wave-1 fixes landing in dev/ while the pass ran, exactly as the brief anticipated. **This did not change the verification tree**: integrated/'s hashes match staging exactly, so no page re-verification was triggered and no landing was chased. The dev/ change is recorded here so the fix tasks' owners can see it; the verification verdicts below are against integrated/ head 0022 as it stood at run time.

## 3. Seed (all through the app's own routes; no fabricated data)

Stage server on 8131 (integrated/ copy), disposable SQLite DB. Seed script `seed.py` (16/17 checks passed; the 1 failure was a probe bug — it polled `GET /api/lab-runs`, which 404s on a wrong route — not an app defect: the lab run `a7e68954` IS verified in the DB and the job succeeded; `seed.json` was corrected with the DB-read id).

- Owner `admin@example.test` (E01 working owner), collaborator `collab@item6.test`, reviewer `reviewer@item6.test`
- Collection root + `local_directory` source "Item6 scan target" (requirements.txt: pyyaml 5.3.1, requests 2.32.3, click 8.1.7); sync succeeded → inventory with 2 resources
- Live OSV SBOM scan → 6 findings (GHSA-8q59-q68h-6hv4, PYSEC-2021-142, GHSA-9hjg-9r4m-mvj7, GHSA-gc5v-m9x4-r6x2, PYSEC-2026-1872, PYSEC-2026-2275); 1 finding reviewed
- Inventory import (`test_engine.configuration()`) + contract "Volume recovery" + recoverability job (succeeded) → analysis `d6eddac0`
- Local-lab job (sqlite data_deletion) → lab run `a7e68954`, verified
- 2 incidents (operator + finding-linked); live environment started, 2 orders / 2 payments at seed time
- Seed DB state: 2 inventories, 2 data sources (app-seeded reference payments env + Item6 scan target), 1 SBOM scan, 6 findings, 1 contract, 1 analysis, 1 lab run, 2 incidents, 1 finding review, 1 live env, 19 domain relationships

## 4. Method

Three batches ran in parallel, each with its own Chrome instance (CDP 9222/9223/9224) and evidence directory, against the one stage server:
- **A (CDP 9222):** overview, inventories (+detail), twin, data-sources, activity, settings
- **B (CDP 9223):** assessments (+detail, jobs + reviews tabs), contracts (+detail), recovery, containment, hardening, monitoring
- **C (CDP 9224):** lab (+run detail), releases, dependencies, vulnerabilities, incidents, evidence

Driver: `pages18_driver.js` (Node CDP, written for this task in the U08 style) — real mouse clicks via `Input.dispatchMouseEvent`, real text input, screenshots, and a captured event log (console.error, page exceptions, Log errors, failed requests, HTTP ≥ 500). Every httpx client used `trust_env=False`. Displayed values were compared with direct read-only DB reads. Owner / collaborator / reviewer legs ran on every page's gated controls, with at least one gated API call per role per page where a gate exists. Destructive controls were exercised on disposable rows created first (batch-prefixed `A6-`/`B6-`/`C6-`) or verified up to the confirm dialog; no seeded row was deleted. False positives found during the runs were caught and removed by the workers (documented in the batch summaries, not presented as defects).

## 5. Per-page results

| Page | Batch | Controls | DB comparisons | Defects | Blocked |
|---|---|---|---|---|---|
| overview | A | 43 | 15 | 0 | 0 |
| inventories (+detail) | A | 35 | 13 | 1 (A4) | 0 |
| twin | A | 16 | 10 | 0 | 0 |
| data-sources | A | 29 | 22 | 3 (A1, A2, A3) | 2 |
| activity | A | 15 | 6 | 0 | 0 |
| settings | A | 30 | 18 | 1 (A5) | 0 |
| assessments (+detail) | B | 217 | 9 | 2 (B1, B2) | 1 |
| contracts (+detail) | B | 65 | 4 | 0 | 0 |
| recovery | B | 90 | 5 | 0 | 1 |
| containment | B | 15 | 2 | 0 | 0 |
| hardening | B | 15 | 2 | 1 (B3) | 0 |
| monitoring | B | 40 | 5 | 0 | 1 |
| lab (+run detail) | C | 5 | 11 | 0 | 0 |
| releases | C | 6 | 14 | 0 | 0 |
| dependencies | C | 10 | 17 | 1 (C1) | 0 |
| vulnerabilities | C | 14 | 30 | 1 (C2) | 0 |
| incidents | C | 21 | 25 | 0 | 0 |
| evidence | C | 15 | 6 | 1 (C3) | 1 |
| **Total** | | **685** | **214** | **11** | **6** |

Permission checks: A 36, B 25, C 24 page-level (+4 section checks) = 85. Screenshots: A 51, B 48, C (in evidence-C). Console errors unexplained: **0** across all batches. HTTP 500s: **1** (defect A1).

Page notes (no defect): overview, twin, activity, contracts, recovery, containment, monitoring, lab, releases, incidents all exercised clean. Recovery: 3 selections recorded and approved; 2.0 and lab restores blocked by design gates (no eligible archive fallback; 3.0@backup not eligible), 0 rows lost; both evaluating executions cancelled successfully; the 1.0 approved execution was deliberately not restored. Observation (not a defect, Batch B): the 1.0 pair evaluated successfully in this tree — the Addendum 246 pre-execution refusal is not in this stage tree, as expected. Releases: rebuilds 1.0/3.0 → `unsupported` with "Docker is not available" (Docker absent, fail-closed by design). Incidents: status machine walked investigating → contained → resolved → open, each DB-verified. Lab: fresh local-lab job queued and verified in ~5s; manifest approved; export 200 with schema `local-lab-bundle-v1`.

## 6. Defects (11 — referred, not fixed)

### A1 — data-sources — Remove a source with reviewed findings → HTTP 500
- **Control:** Remove (data source with reviewed findings), `DELETE /api/data-sources/4e9d2d0c…`
- **Expected:** DELETE deletes the source and its dependents (as the confirm modal promises) or returns a clean 4xx.
- **Actual:** HTTP 500: `sqlite3.IntegrityError: FOREIGN KEY constraint failed` on `DELETE FROM vulnerability_findings WHERE scan_id IN (…)` — `vulnerability_finding_reviews` rows are not deleted first (`service.py remove_data_source`). The seed source is intact (transaction failed).
- **Evidence:** server log line 539 + traceback; `evidence-A/D-remove-source-confirm.png`. Note: deleting a source *without* reviewed findings succeeds (204, verified on a disposable source), so this is specific to reviewed findings.

### A2 — data-sources — collection-root Remove has no confirm
- **Control:** Remove (collection root)
- **Expected:** a confirm step before a destructive delete (as data-source Remove has).
- **Actual:** clicking Remove deletes the root immediately (`removeRoot`, no modal). A harness double-click deleted the seeded scan-target root as well; restored via UI Add root (same path, new id `947faf87…`).
- **Evidence:** `evidence-A/` data-sources leg.

### A3 — data-sources — collaborator mutations render ENABLED but all 403
- **Control:** Add / Test / Sync / Configure / Remove / Stop (collaborator)
- **Expected:** gated controls refuse or hide for the wrong role (the page says only the owner may do them).
- **Actual:** all render enabled for collaborators; clicking Test issued `POST …/test → 403`. API enforces everywhere (team/pg-destinations/roots/data-source create+delete+test/live-stop all 403; create is owner-only per Task 4B, `main.py:666`). UI-only presentation gap, not an API gap.

### A4 — inventories — Import/Delete/Define render ENABLED for collaborator AND reviewer, all 403 server-side
- **Control:** Import / Delete / Define (contract create) on the Inventories page
- **Expected:** gated controls refuse or hide for the wrong role.
- **Actual:** all render enabled for both non-owner roles; all 403 server-side (Import owner-only, `main.py:536`; delete owner-only, `:557–566`; contract create owner-only, `:1581`). Reviewer data-sources controls are correctly disabled, so this is an Inventories-page gating gap, not a systemic one. No UI-only gate (hidden-but-API-allows) found anywhere.

### A5 — settings — Your account shows the owner as "collaborator"
- **Control:** Your-account panel (settings)
- **Expected:** the panel shows the signed-in user's real role.
- **Actual:** team list / API say `role: owner`; the Your-account panel shows the raw `users.role` value, i.e. "collaborator". Minor inconsistency.

### B1 — assessments — detail `?tab=jobs`: no jobs tab rendered
- **Control:** analysis detail with `?tab=jobs` (2.0 analysis)
- **Expected:** a jobs tab/view on the analysis detail.
- **Actual:** no jobs tab rendered; `?tab` is silently ignored. Root cause verified in source: `Assessments.tsx:396` returns `<RecoverabilityDetail>` for 2.0 before any tab renders.
- **Evidence:** `evidence-B/B-owner-assessment-detail.png`.

### B2 — assessments — detail `?tab=reviews`: no reviews tab rendered
- **Control:** analysis detail with `?tab=reviews` (2.0 analysis)
- **Expected:** a reviews tab/view on the analysis detail.
- **Actual:** no reviews tab rendered; same cause as B1.
- **Evidence:** `evidence-B/B-owner-assessment-detail.png`.

### B3 — hardening — Hardening column shows "Not Evaluated" for every row
- **Control:** Hardening column (all rows)
- **Expected:** the `7bdd78dd` row shows `verified_candidate` (stored `result.hardening.status`; the detail tab shows it too).
- **Actual:** "Not Evaluated" for every row. Root cause verified: `analysis_view()` (`main.py:142-148`) includes `result` only when `detail=True`, so the list payload never carries it and `hardeningStatus()` (`App.tsx:326-330`) always sees undefined. The same pattern makes Containment's certificate column always "—" (value happens to be correct here since no analysis has a strategy certificate).
- **Evidence:** `evidence-B/B-owner-hardening-initial.png`.

### C1 — dependencies — component rows listed per SBOM scan, no scan column
- **Control:** Dependencies table
- **Expected:** each distinct component listed once, or rows distinguishable by scan.
- **Actual:** 6 rows at final-run time — requests, pyyaml and click each appear twice (once per SBOM scan), with no scan column; now 9 rows across 3 scans. Listing issue, not a count mismatch: UI matches the API (`/components` returns 6 rows).
- **Evidence:** `evidence-C/dependencies-initial.png`.

### C2 — vulnerabilities — duplicate advisory rows after rescan
- **Control:** Vulnerabilities list (after rescan)
- **Expected:** each advisory listed once, or rows distinguishable by scan.
- **Actual:** GHSA-8q59-q68h-6hv4 appears 3× in the visible list with no scan column; the old-scan row is Reviewed while the new-scan row is Unreviewed. Same underlying cause as C1 (per-scan listing, no scan column).
- **Evidence:** `evidence-C/vulnerabilities-duplicate-rows.png` (taken when 2 scans existed; a third scan adds a third copy).

### C3 — evidence — "Save evidence review" stays ENABLED for the read-only reviewer
- **Control:** Save evidence review (evidence page, reviewer role)
- **Expected:** gated control disables for the reviewer, as on the other 5 pages in this batch.
- **Actual:** enabled in the DOM (direct presence check); clicking it fails at the API with 403. The reverse of a UI-only gate: UI-enabled but API-enforced.
- **Evidence:** `evidence-C/perm-reviewer-evidence-save.png`.

## 7. Blocked legs (6 — honestly recorded, not passed)

1. **data-sources — Sync on the seeded Item6 source** (Batch A, deliberate non-execution): queues a live collection run that would create a new inventory snapshot on the shared seed source. Sync exercised in full on disposable A6- sources (D2 job `0103017b` succeeded).
2. **data-sources — Live-environment Stop** (Batch A, deliberate non-execution): no confirm dialog — clicking Stop immediately stops the shared live environment used by the other batches. Control present and enabled (`DataSources.tsx:100`).
3. **monitoring — Create monitor + saved-monitor controls** (Batch B): POST returns 409 by design for every analysis — `validate_monitor_binding` requires a complete strategy certificate and none exists.
4. **assessments — Certificate verify/recheck + evidence-review success** (Batch B): same root cause as (3) — no analysis in this DB has a complete strategy certificate.
5. **recovery — Validate execution + Export execution** (Batch B): no execution reaches `succeeded` (2.0 and lab restores both blocked by design gates); the 1.0 approved execution was deliberately not restored.
6. **evidence — Save evidence review, successful path** (Batch C): the server refuses with 409 — reproduced via API as owner: "Run an assessment with a complete strategy certificate before reviewing its evidence". Cause verified in code (`main.py` `review_evidence` requires `result.strategy.timed_model.strategy_certificate.status == "available"`) and in the DB: 0 of the analyses in the DB carry a certificate (6 at the time, 8 by close), including the seeded 2.0 analysis. The empty-save validation path and the filled-save 409 refusal path (surfaced in the UI ErrorBanner) were both exercised; the successful-save path is untestable on this seed. Not an app defect in the save path; a seed precondition gap. `evidence_reviews` remains 0.

## 8. Permission legs

- **Collaborator (all batches):** no reviewer banner. Gated UI largely refuses correctly (settings team/PG forms hidden; New contract and Record selection buttons hidden on Batch B pages). Gaps are defects A3 (data-sources mutations render enabled) and A4 (inventories Import/Delete/Define render enabled). API enforces everywhere probed: 403 on team create, pg approve, root create, data-source delete/create/test, live stop, inventory import/delete, contract create, evidence-monitors, containment-policies, recovery-selections, DELETE disposable contract (row survived, GET 200). Nothing was created by the collaborator. Recoverability / harden jobs and evidence-source creation work for the collaborator where the design allows (recoverability job `627c9a9a` succeeded, analysis `cd811fd2`; evidence-source `B6-Collab-Source` created 201).
- **Reviewer (all batches):** "Read-only reviewer access" banner present on all pages checked. Data-sources controls correctly disabled; settings forms hidden. All mutation API probes 403; nothing created. Gap is defect A4 (inventories Import/Delete render enabled) and defect C3 (evidence Save enabled). Reviewer opened Run assessment, submitted, and got a visible refusal error — UI refusal verified live. Buttons for gated actions remain visible/enabled for the reviewer on Batch B pages but every attempt is refused with a visible error — no UI-only gate defect there (API enforces everywhere).
- **No UI-only gate found** (a control hidden/disabled in the UI but allowed by the API) anywhere. The reverse pattern (UI-enabled, API-enforced) is defects A3, A4, C3.

## 9. Console errors and HTTP 500s

- **Unexplained console.error: 0** across all three batches.
- **HTTP 500: 1** — defect A1 (`DELETE /api/data-sources/4e9d2d0c…` → 500, FK constraint). The only 500 in the run.
- Explained console.error entries are all deliberate probe artifacts, each labeled as such in the batch evidence: 403/409/422/404 responses from permission probes, negative probes (wrong password, owner-revoke protection, guessed-UUID 404s, deleted-row verification GETs), and by-design 409 refusals. Batch C's follow-up attributed 21 further entries to session-expiry noise (the app refreshes the workspace on a 5-second interval while visible; the owner session had expired at the follow-up's start, so each poll tick logged 401s until the fresh login landed) — corroborated by the server access log for the window (only 3 failed responses attributable to the Batch C tab) and by the tab being quiet at idle (0 events in 30 s).
- Reconciliation note: Batch B's handoff text says 17 probe-induced console.error entries while its summary JSON records 21; the JSON is the counted record and is used here. All are probe-induced; 0 unexplained either way.

## 10. Environmental notes (flagged, not hidden)

- **Platform restarts mid-run (twice).** The VM restarted during Batch A (~07:23 UTC) and again during Batch B (~12:53 IST), killing the 8131 server and the Chrome instances. Each batch relaunched the server with the project's own `run_server_integrated.sh` (same stage copy / DB / port; single listener verified) and relaunched its Chrome; the DB was verified intact afterward. The restarts truncated the server log, so Batch A's D2 sync is evidenced by DB rows, not the log. The "do not restart" instruction in the batch briefs presumed a running server; leaving it dead would have blocked the remaining batches.
- **Chrome wedged twice on native `window.confirm` dialogs** (Batch A; TeamAccess Revoke uses one; headless CDP cannot answer it). Worked around with a `window.confirm` override that records the message and returns a controlled answer; confirm text verified verbatim both ways.
- **Harness errors, repaired and recorded (Batch A):** (a) index-based row picks hit the seed source after the restart changed row order — caused a seed sync and the seed-root double-delete (see defect A2; root restored); (b) member-button mappers picked wrong rows — the seed reviewer was briefly revoked (07:37:18) and restored via Reset password with the seed password (login 200 verified); the A6 test member was un-revoked by the error and re-revoked.
- **Seed drift vs `seed.json`** (all via the app's own routes; final DB counts in §11): SBOM scans 1→3, findings 6→18 — a duplicate scan (`db3175df`, same 6 advisories) from Batch A's D3 seed sync (removal is seed-data deletion, left for a coordinator decision) and a rescan (`6c930a88`) by Batch C; collection runs 1→2, collection jobs 1→3; analyses 1→8 (Batch B created 7: `3d83f9ad`, `6f798ce3`, `67ff1560`, `7bdd78dd`, `3edb78c2`, `cd811fd2`, `f889119b` — the 2.0 dialog, 1.0 run, hardening-dialog, timed-assessment and collaborator recoverability jobs); incidents 2→4 (Batch C created `82aa0f09…` vuln-linked and `e5788e9f…` C6-test); recovery selections 0→3, executions 0→5; finding reviews 1→2; users 4 (owner/collab/reviewer active; A6 test member present, REVOKED); PG destinations 1 row (A6-test, REVOKED by design — stays listed); collection root 1 (same path, new id after the A2 restore); owner notifications unread 8→0 (4 read by other shared-owner activity before Batch A's step, 4 by Batch A's mark-all-read).
- **Live environment at close:** still `running` in the DB with 293 orders / 293 payments / 293 transactions; `live.db` checkpointed, 293/293 rows, md5-matched to the runtime copy. The server stop did not mark it stopped; the counts are the handoff state.

## 11. Final DB state, evidence inventory, cleanup

Final DB (`runtime-integrated/cloudsentinel.db`, head 0022), verified by immutable read and md5-matched to the evidence copy (`4c4d742c6307a45f40fee6659935deb0`): inventories 2, data sources 2, SBOM scans 3, vulnerability findings 18, recovery contracts 1, analyses 8, lab runs 2, incidents 4, recovery selections 3, recovery executions 5, domain relationships 60, live environments 1, vulnerability finding reviews 2. `live.db` evidence copy md5 `1504c0c5193499662c9f9f779915e959`, 293 orders / 293 payments.

Evidence (`~/workspace/final-acceptance-work/pages-18/`):
- This report: `dev/acceptance/task-final-pages-18.md`
- `TREE-STATE.md` (tree switch + both trees' hashes), `seed.py`, `seed.json`, `seed-checks.json`, `pages18_driver.js`, `run_server.sh` (dev/ aborted pass), `run_server_integrated.sh`, `server-8131.log` (dev/ aborted pass), `server-8131-integrated.log`, `stage/` (dev/ copy, aborted pass record), `stage-integrated/` (verification tree), `runtime/` (dev/ DB), `runtime-integrated/` (final DB + live-env), `scan-target/`
- `evidence/` — final DB copy (`cloudsentinel.db`) + `live.db`
- `evidence-A/` — `batch-A-summary.json`, per-page JSONs (overview, inventories, twin, data-sources, activity, settings), 51 screenshots
- `evidence-B/` — `batch-B-summary.json`, per-page JSONs (assessments, contracts, recovery, containment, hardening, monitoring), 48 screenshots, `owner-state.json` (working accumulator with the full corrections trail)
- `evidence-C/` — `batch-C-summary.json`, per-page JSONs (lab, releases, dependencies, vulnerabilities, incidents, evidence), `followup.json`, screenshots

Cleanup: the 8131 server was stopped cleanly (SIGTERM, shutdown complete) after the checkpoint; `PRAGMA wal_checkpoint(TRUNCATE)` returned `(0,0,0)` on the main DB and on `live.db`; no sidecars remain. The three Chrome instances (CDP 9222/9223/9224) were stopped. Nothing was written outside the report, `~/workspace/final-acceptance-work/`, and the stage copies' runtime dirs. No production source was modified; no file was written to `integrated/`, `qual-final4/`, or the Mac. Mac-side verification remains NOT VERIFIED (limitation, not a failure); the Mac candidate fingerprint (`8f84e4ac…`) is still UNVERIFIED on our side.

## 12. What is referred (for GPT 2 / the fix queue)

All 11 defects above are referred, not fixed. Suggested grouping for the fix tasks (GPT 2's call, not this report's): role-gating presentation (A3, A4, C3 — same class, three pages); data-source deletion (A1 FK cascade; A2 missing confirm); settings role label (A5); assessments detail tabs (B1, B2 — same root cause); hardening list payload (B3 — `analysis_view` detail-only `result`); per-scan listing without a scan column (C1, C2 — same underlying cause). The 6 blocked legs are seed-precondition gaps (no strategy certificate in the DB; no succeeded execution), not app defects, except where they overlap a defect (none do).

YAYAYAY
