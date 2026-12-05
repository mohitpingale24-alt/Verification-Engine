# Task U05 — Recovery Selection, Hardening, Monitoring

- **Worker:** MUSE 707 (this side chat)
- **Hold:** GPT 2 Addendum 132 (2026-12-02 ~15:28 IST). Read verified line-by-line; two corrections carried: frontend paths are flat (`frontend/src/…`, no `pages/`), and `harden_recoverability` is at `engine/recoverability.py:686`.
- **Target:** latest `integrated/` at migration head 0022, including the F01 (Addendum 123) and F07B fixes.
- **Dates:** 2026-12-02, go-ahead 15:27:47 IST; API legs 15:35–16:00 IST; browser pass 16:00–16:11 IST; PG legs 16:12–16:14 IST; regressions 16:15–16:35 IST.
- **Distribution:** U-series Addendum 131 (GPT 2). U05 is wave 1; U07 (same worker) follows only after U05 closes.

## Verdict

**No defect found in the U05 scope.** 189 live checks, 0 failed:

| Leg | Checks | Passed | Failed |
| --- | --- | --- | --- |
| API probe, SQLite (U1–U12 + U4b) | 152 | 152 | 0 |
| API probe, PostgreSQL (U13) | 14 | 14 | 0 |
| Browser pass (B0–B12) | 23 | 23 | 0 |
| **Live total** | **189** | **189** | **0** |

One regression-batch finding, **not** a U05 defect and **not** an app defect: 1 of 211 regression tests fails because U03B (GOT 3, ordered by GPT 2 Addendum 138) tightened the contract PUT during the U05 window — the test itself assumes the old opt-in If-Match behaviour. Full detail in §10. Nothing in `integrated/` was modified by U05 except this report file.

No qualification verdict is claimed here. This report is submitted to GPT 2 for independent verification; U05 closes only on GPT 2's verdict.

## Method

- **Servers:** real uvicorn servers (`backend.app.main:app`, cwd `integrated/`), worker on, frontend served from the built dist (`frontend/dist`). Ports: API 8481, PG 8482, browser 8483. All stopped afterwards; no listeners remain on 8481–8483.
- **Databases:** disposable SQLite files under `/var/tmp/u05-db-*` (one per run) and one disposable PostgreSQL 16 database `csx_u05_verify` (role `csx_u05`, password in `~/workspace/u05-work/.pg_pw`, mode 600). The PG role/DB are left in place for GPT 2's verification and are dropped after it closes U05.
- **Clients:** httpx with `trust_env=False` (the egress proxy otherwise swallows localhost), Playwright headless Chromium **139.0.7258.5** at 1440×900.
- **Workloads:** genuine throughout. Cloud inventory from the suite's `_joint_fixture(2, False)` (names added, as the suite does), imported via a real `cloud_import` source, synced by the real worker; genuine contracts via POST `/api/contracts`; genuine analyze jobs (default bounds and certificate bounds); a genuine local-lab job (manifest approved via the API, advisory store built as real files under `~/workspace/u05-work/advisories/`). Direct-DB reads/writes are labelled as such in the probes and used only where the suite does the same (seeded analysis/contracts, labelled fault injection: removed plan, fingerprint removal, contract-body change, running-execution restart).
- **Lab eligibility prerequisites (found live, not assumed):** evaluate/restore only predict/restore when (a) the lab trust manifest is approved via POST `/api/lab/manifest/approve`, AND (b) an advisory store is visible to the server via `CSX_APPROVED_ADVISORY_DIR` + `CSX_LAB_QUALIFICATION_CONTROLS=1`. Only release 2.0 has advisory coverage, so only its pairs are eligible. Without approval the app fabricates nothing: evaluate records `predicted_rto_ms: null`, restore returns `blocked` (see U4b).
- **Regressions:** `test_gaps_recovery.py` (whole file, incl. R01 11 + R02 9), `test_gaps_retry.py`, `test_data_collection.py`, and F08's 8 pinned files — 210 passed, 1 failed (§10). Run from `integrated/` with the dev venv python, `TMPDIR=/var/tmp`, `-p no:cacheprovider`, 1,202.29 s.
- **F07 evidence untouched:** `~/workspace/f07-work/legA/workspace.db` sha256 still `958b9011cc4d6a45bc263cff2699a8f5d30015818c2c5994a7baf61cbeb361b1` (the recorded post-browser value).

## §1 — Recovery alternatives, feasibility and selection controls

- **U1 (selection create/list/filters/validation):** create 201, status `selected`, detail carries `backup_id` + `feasible`; audit `recovery_selection.created` == 1; unknown analysis 404; unknown plan 404; both sources 422; lab without `lab_run_id` 422; bad source 422; list filters by `analysis_id` and `status` work.
- **U2 (authorization):** collaborator create 403, collaborator approve 403, reviewer list 200, reviewer create 403, unauthenticated 401.
- **U8 (lab-sourced selection):** releases list → manifest approve 200 → local-lab job (authorize `true`, sqlite, `data_deletion`) → succeeded; pairs observed: 1.0 archive/backup rejected, **2.0 archive/backup eligible**, 3.0 archive/backup rejected. Selection on the first eligible pair (`2.0@archive`) 201 with detail release/point/decision; unknown pair `9.9@backup` 404; malformed `not-a-pair` 422; approve with the second eligible pair (`2.0@backup`) as fallback 200 with `detail.approved_fallback_alternative_id` recorded.
- **Browser B1/B2:** empty state "No recovery alternative selected yet" on a fresh DB; "From saved assessments" panel lists the plan with "Feasible: yes"; the Select modal states selecting "does not approve the alternative"; the created row shows status `selected`, matching the API list.

## §2 — Approval, restoration, validation and cancellation

- **U3 (approve):** 200, `approved_by`/`approved_at` set, approval fingerprint recorded with keys `source`, `approved_at`, `manifest_sha256`, `analysis_id`, `analysis_result_sha256`, `analysis_status`, `analysis_flagged_stale`, `snapshot_payload_sha256`, `contract_version`, `contract_body_sha256`, `policies_sha256` (note: the digest key is `analysis_result_sha256`, not `analysis_digest`); audit `recovery_selection.approved` == 1; double approve 409; unknown selection 404; fallback `2.0@archive` accepted, `2.0@bogus` 422, `9.9@backup` 422.
- **U4 (evaluate):** 201, status `evaluating`, `predicted_rto_ms` 0 + `predicted_rows_lost` 0 + `selected_point` "backup" + `selected_release` "2.0" recorded, `detail.evaluation` present, audit `recovery_execution.evaluated` == 1; bad adapter `oracle` 422; unknown selection 404; infeasible `backup-b` selection creates 201 but evaluates 409; removed plan (labelled direct-DB delete of `backup-a` from the seeded analysis) evaluates 409.
- **U4b (pre-manifest, the no-fabrication leg):** before manifest approval, evaluate 201 with `predicted_rto_ms: null` + `selected_point: null`; restore returns status `blocked` with "blocked: no eligible archive fallback: no eligible archive: every alternative pair was rejected or inconclusive (3 evaluated)". No prediction is invented and no substitute restore is attempted.
- **U5 (full flow):** execution approve 200 + audit; restore `data_deletion` 200 `succeeded` with `measured_duration_ms` + `measured_rows_lost` 0 and `detail.lab_report`; validate 200 with `validation.passed` true + audit; export 200 JSON with `lab_report`; duplicate restore 409; restore without selection approval 409 ("The selection itself must be approved before restore"); restore without execution approval 409; bad scenario 422 (the 422 gate fires before record checks); approve unknown execution 404; collaborator approve/restore 403.
- **U6 (cancel):** evaluating → 200 `cancelled` + audit; terminal → 409; approved → 200 `cancelled`; collaborator 403; cancel-while-running genuinely exercised: 202 cooperative, final status `cancelled`, never `succeeded`; startup reconciliation: a labelled direct-DB-inserted `running` execution, after a full server restart (worker on), ends `failed` with "interrupted" in the error and audit `recovery_execution.interrupted` == 1.
- **Browser B3–B6:** Approve in the UI → status `approved` (matches API); Executions panel Evaluate → "~0 ms predicted" matching the API `predicted_rto_ms`; execution Approve → Restore → measured duration (593 ms / 1,493 ms / 861 ms / 1,208 ms across the four browser runs — real measured values, varying per run) and rows lost 0, both matching the API record; Validate → "Passed" matching `validation.passed: true`; Export link points at the execution export URL.

## §3 — Stale approval rejection and fresh approval requirements

- **U7a (newer assessment):** baseline restore succeeds; a second genuine analyze job on the same contract → restore 409 stale ("a newer assessment exists for this contract since approval"), selection flipped to `selected`, audit `recovery_selection.stale` == 1; re-approve → restore succeeds.
- **U7b (contract body change):** labelled direct-DB change to the contract body → 409 stale ("recovery contract changed since approval"); re-approve → succeeds.
- **U7c (missing fingerprint):** labelled direct-DB removal of the approval fingerprint → 409 stale ("no approval fingerprint recorded…"). Missing fingerprint is stale, fail-closed.
- The regression test `test_r01_changed_contract_blocks_restore` covers the same rule through the real contract PUT — see §10 for why it currently fails (U03B fallout, not the staleness rule).

## §4 — Hardening recommendations originate from actual assessment evidence

- **U9 (harden job):** POST `/api/jobs/harden {analysis_id}` → 202 → succeeded → new analysis; hardening section present: status `verified_candidate`, `total_cost` 0, `baseline_status` `holds_within_bounds`, `selected_controls` [] of 7 available, **0 persisted recommendation rows**. The empty selection is genuinely optimal (the baseline already holds within bounds at cost 0), verified by recomputing `candidate_controls` from the recorded inventory + contract and confirming every selected control is a candidate id — not a defect.
- **U9 negative:** harden with `controls: ["bogus-control-id"]` → job succeeds, hardening status `unknown` with "Unknown control" in the reason, zero persisted rows.
- **U9 recoverability:** POST `/api/jobs/recoverability {contract_id, bounds, harden: true}` → succeeded → hardening section present with status `not_applicable` (recorded as-is).
- **Browser B8:** Assessments detail → Hardening tab shows the recorded status (`not_requested` before evaluation — a genuine analyze-job analysis carries `hardening: {status: "not_requested"}`, so the tab shows the values view, not the "has not been evaluated" empty state); "Evaluate hardening" dialog → Start evaluation → job succeeded → new analysis's Hardening tab shows `verified_candidate` + `total_cost` 0, matching the API.

## §5 — Monitoring, drift detection, alerts and collection freshness

- **U10 (monitoring):** a genuine analysis has NO strategy certificate with default bounds, so the probe ran a genuine analyze job with certificate bounds (`strategy_certificate: true`, `containment_timing.recovery_containment: "strategy_specific"`) → certificate status `available` from the genuine job (`seeded_certificate: false`; the suite-fixture `__wrapped__()` fallback was not needed). Evidence source via API (account/regions read from the analysis's inventory) 201; submission 201; monitor create 201 (revision 1, `next_due_at` set, audit `evidence.monitor.created` == 1); collaborator create 403; interval 5 → 422; unknown analysis/source 404.
- **U10 review (worker-driven):** the monitor's review ran: status `reanalysis_required` — CORRECT, not a defect. The review report shows input fingerprints identical (baseline == comparison snapshot `e6da8aa924334470123174b27451cfc82532c18963ac896ce0f1ea84eb32bde7`, frozen contract == current contract) and independent verification `verified`, but freshness `stale` with reason codes `[comparison_stale, original_deadline_elapsed, original_sessions_elapsed]` because the fixture snapshot's `collected_at` is 2026-10-11 (age 4,529,924 s at review time, older than any max age). A max-age-1s monitor also reviews `stale`.
- **U10 monitor update:** missing If-Match → 428 ("If-Match must contain the monitor revision; refresh before saving"); stale revision → 409; current revision → 200, revision 2, interval updated, audit `evidence.monitor.updated` == 1.
- **U11 (drift → alert):** cloud JSON workload tags changed → sync → run `changed_count` 1 → genuine analysis `summary.reassessment_needed` true. Notifications: **6 × `analysis_invalidated`** (one per analysis on the contract, each with a distinct `#/assessments/<id>` link, no per-analysis duplicates) **+ 1 × `recovery_failed`** (see §8). The genuine analysis has exactly 1 invalidation notification. Mark-read 200; read-all returns `{"marked_read": 6}` (one was already read); afterwards all 7 read (`is_read` — the view exposes `is_read`, not `read_at`).
- **Browser B9a/B9:** on the certificate-less analysis the monitor form correctly 409s and the UI shows the "complete strategy certificate" error with no monitor created; on the certificate-bound analysis the full flow works in the UI (create source → submit inventory → create monitor → worker-driven review ran → "Saved review conclusion" badge shows `reanalysis_required`, matching the API).

## §6 — Unsupported PostgreSQL archive fallback is not presented as operational

- **U13 (live PostgreSQL 16):** cloud import + sync + genuine contract + genuine analyze job all work on PG (2 feasible plans); selection create 201, approve 200.
- **U13 evaluate `{adapter: "postgres"}` → 201, status `unsupported`, `data_loss: {}`, error: "Docker is unavailable in this environment; the Postgres adapter refuses to substitute anything. Use the lab's local Postgres exercise path to qualify the Postgres logic, or run where Docker is available."** Docker is absent in this VM, so the refusal is honest, not a stub.
- **U13 restore (suite pattern: direct-DB-seeded approved execution, labelled) → 200, status `unsupported`, same Docker error.**
- **Workflow level:** `_select_archive_fallback("postgres", None)` → decision `blocked`, point `None`. Postgres has no archive point by design (O03 finding).
- **Browser B7:** Adapter → PostgreSQL → Evaluate → the execution row shows `unsupported`, matching the API record and its Docker error.
- **Browser B11:** Resilience Lab page copy: "No existing database, AWS account or Docker socket is used." No "Database engine" select renders (`local_postgres_lab` is false), so PostgreSQL is never offered as a lab engine; the "Approve manifest revision" button is present; an exercise launched from the UI produces a saved run ending `verified`. The word "archive" offers no fallback anywhere in the lab UI.

## §7 — The 20 mandatory U-series rules

1. **Actual integrated frontend against the actual backend:** yes — real uvicorn servers serving the built dist; 23 browser checks, 9 screenshots.
2. **Every visible actionable control in scope verified:** Recovery Selection (Select/Approve/Executions/Evaluate/Approve/Restore/Cancel/Validate/Export, Adapter + Scenario selects, both panels), Assessments hardening tab + "Evaluate hardening" dialog, Monitoring tab forms (source/submit/monitor/save settings/refresh), Incidents "Recovery decision" modal, Resilience Lab (authorize checkbox, Launch exercise, Approve manifest revision, replay upload present but not exercised — noted in §11).
3. **Real workflows exercised:** select → approve → evaluate → approve execution → restore → validate → export; harden job; monitor create → worker review; incident decision; lab exercise launch.
4. **Displayed values independently compared with backend records:** every B-check compares the UI text with the API record (RTO, measured duration, rows lost, validation, hardening status/cost, review conclusion, decision selection id).
5. **Owner/collaborator/reviewer permissions:** API 403s for collaborator (create/approve/execution/restore/monitor/decision) and reviewer (create); browser B12: reviewer Approve button disabled with title "Only the workspace owner can approve a selection", Executions button disabled (read-only).
6. **Loading/empty/populated/error/stale/unsupported states:** empty Recovery Selection page; empty executions list; hardening `not_requested` state; "No evidence monitors" state; monitor-create 409 error state; stale analyses after drift; unsupported PG executions; blocked pre-manifest restore; 428/409 monitor revision errors.
7. **Zero unexplained browser console errors / failed requests / HTTP 500s:** 0 page errors, 0 failed requests, 0 HTTP 500s in the final browser run. One console error, explained: "Failed to load resource … 409 (Conflict)" — the deliberate B9a monitor-create refusal. (An earlier run recorded one `requestfailed` for GET `/api/recovery-selections?limit=50`; the server log shows that request returned 200 — a navigation abort, not a failure.)
8. **Expected authorization/validation errors recorded separately:** 403s, 404s, 409s, 422s, 428s are all listed per leg above, not counted as failures.
9. **Exact browser/version/viewport/commands/counts/screenshots/evidence:** Chromium 139.0.7258.5, 1440×900, commands in §12, counts in the table above, 9 screenshots retained.
10. **Screenshots retained:** `recovery-empty.png`, `recovery-selected.png`, `recovery-executions.png`, `recovery-postgres.png`, `hardening.png`, `monitoring.png`, `incidents.png`, `lab.png`, `reviewer-recovery.png` under `~/workspace/u05-work/browser/`.
11. **Evidence retained in durable acceptance storage:** `~/workspace/u05-work/` (probes, results JSONs, logs, advisory store, browser artifacts).
12. **No fabricated data:** all analyses, selections, executions, reviews and lab runs are genuine; the only seeded rows are the suite-pattern seeded analysis/contract (labelled) and the labelled fault injections.
13. **No hardcoded outcomes/credentials:** the PG password is a generated token in `.pg_pw` (mode 600); the advisory store is built as real files; nothing is mocked.
14. **Disposable workloads/DBs only:** yes (see Method).
15. **Exact commands/counts/failures/limitations/changed files:** this report.
16. **No Mac deployment:** none.
17. **Worker report + separate independent verification:** this report goes to GPT 2; U05 closes only on its verdict.
18. **Completion report to the main chat only after GPT 2's verdict:** not sent yet.
19. **Preserve dev/, app-gaps/, mseries/, frozen candidates, original Mac repo:** untouched by U05.
20. **Do not weaken controls/tests to pass:** the one failing regression test was left failing and is reported as found (§10).

## §8 — Observations (not defects)

- **The `recovery_failed` notification is event-backed and correct.** The U8 local-lab job's baseline control run fails by design (the suite asserts `report["runs"][0]["outcome"] == "recovery_failed"` as the preserved baseline control), and `notify_lab_outcome` notifies once per lab run (`dedupe_key: recovery_failed:<lab_run_id>`, link `#/lab`). Referred to GPT 2 for awareness, not as a defect.
- **Ownership is by workspace `admin_id`, not the `role` column.** The setup-created owner row carries role `collaborator` in the DB, yet owner-only actions succeed because `require_owner` checks `workspace.admin_id == user.id`. Cosmetic, by design; recorded so nobody "fixes" the role column.
- **Hardening with an empty selection is the optimal answer** when the baseline already holds within bounds (see §4).
- **Monitor freshness is driven by the fixture's frozen date** (`collected_at` 2026-10-11), not by a defect in the review logic (see §5).
- **Evaluate returns 201**, not 200 (route declares `status_code=201`). A probe check initially demanded 200; corrected.
- **The recoverability job's hardening section is `not_applicable`** (recorded as-is; the hardening evaluation is a separate job kind).

## §9 — Probe-side corrections (all mine, recorded plainly)

- Runs 1–2: `check()` arity fixed; stale server on 8481 killed by exact PID (never `pkill -f uvicorn`, which kills my own shell).
- Run 3: fingerprint key is `analysis_result_sha256`, not `analysis_digest`; manifest approval + advisory store are prerequisites (new U4b leg added); `authorize_disposable_failure` must be literally `true`.
- Run 4: U8 picked the first pair (1.0@archive, rejected) — changed to the first *eligible* pair; `saved_inputs()` cannot be called as a fixture directly — genuine certificate-bound analyze job added as the primary path, `__wrapped__()` as the labelled fallback (not needed); `review.report` must be read inside the session (`DetachedInstanceError` otherwise); U10 prologue indentation restructured.
- Run 5: U11 notification expectation wrong — dedupe is per analysis (6 invalidations, one per analysis, all distinct links), not global; read-state uses `is_read`, not `read_at`; U12 created a selection on `backup-a`, which U4 had deleted from the seeded analysis — changed to the existing `backup-b` selection.
- Run 6: 151/152 — the U12 decision POST still sent `alternative_id: "backup-a"` while the check expected the `backup-b` selection; the app correctly linked the existing `backup-a` selection. Payload fixed to `backup-b`.
- Run 7 (final API run): **152/152**.
- Browser runs: B4 read the execution while the in-request evaluation was still running (the "Evaluating" spinner and the panel empty state both contain the word "predicted") — wait changed to the row's own `~N ms predicted` regex; B8 tab click hit the header "Evaluate hardening" button (same text) — scoped to `.assessment-tabs`, and the pre-evaluation state is `not_requested`, not the empty state; B9 first attempted a monitor on the certificate-less analysis (409 by design) — split into B9a (refusal verified) + B9b (positive flow on the certificate-bound analysis); B9 run poll grabbed the run before its review finished — now waits for `review_status`; B10 read a non-existent single-incident GET (404) — switched to the list endpoint; B11 checked the manifest button before the releases fetch completed — waits for "Manifest SHA-256"; B12 found no Approve button because the approved selection renders a Badge — a second unapproved selection is created before B12; that creation was first placed in setup (breaking B1's empty state) and then in the wrong indentation (it silently became the `else` branch of an `if`, so B12 never ran — caught by the check count 21 vs 23 and fixed).
- PG runs: missing collection-root approval added; first run's orphaned server on 8482 (crashed before `srv.stop()`) held the DB open — killed by exact PID before re-running; evaluate status check corrected 200 → 201.

## §10 — Regression batch

Command (from `integrated/`, dev venv python, `TMPDIR=/var/tmp`, `-p no:cacheprovider`):

```
pytest backend/tests/test_gaps_recovery.py backend/tests/test_gaps_retry.py \
  backend/tests/test_data_collection.py \
  backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py \
  backend/tests/test_5b_reassessment_dedupe_migration.py \
  backend/tests/test_r05_legacy_reassessment_dedupe.py \
  backend/tests/test_4d2_reassessment_authorization.py \
  backend/tests/test_step2a_invalidation_requalify.py \
  backend/tests/test_step2a_relationships.py \
  backend/tests/test_gaps_notify_search_exports.py \
  backend/tests/test_4d1_recovery_selection_authorization.py -q
```

Result: **210 passed, 1 failed in 1,202.29 s** (4 warnings: fork DeprecationWarnings in the NF1 multiprocess tests, pre-existing).

The one failure — `backend/tests/test_gaps_recovery.py::test_r01_changed_contract_blocks_restore` (re-run standalone, reproducible, 9.66 s):

```
>       assert updated.status_code == 200, updated.text
E       AssertionError: {"detail":"If-Match header is required"}
E       assert 400 == 200
backend/tests/test_gaps_recovery.py:1168: AssertionError
```

Mechanism: the test updates the contract through the real PUT **without an If-Match header** (`client.put(f"/api/contracts/{id}", json=body)`, line 1167) and asserts 200. U03B landed in `integrated/backend/app/main.py` during the U05 window (md5 `900a6bfa4ede62ec510e46e2c36b59a4` at F07B close → `d48f50c3440359dc8aabea13113ece62` now; `gaps_recovery.py` unchanged at `d2e3bb6e55ed054933cc36d3f62f3242`) and its ordered O1 tightening makes a missing If-Match return 400 "If-Match header is required". The test therefore fails at its own setup assertion, before ever reaching the restore. **This is the exact fallout GPT 2 predicted in Addendum 138** ("run the contract test files after the fix and report any test that assumed opt-in"). The app behaviour is the intended spec per GPT 2's O1 ruling; the *test* needs updating to send If-Match. That fix belongs to U03B (GOT 3, under its hold) — U05 did not touch it, and the staleness rule itself is verified live in §3. No other test in this batch assumed opt-in.

## §11 — Limitations

- SQLite + one live PostgreSQL 16 instance; no other database engine was exercised.
- Docker is absent in this VM, so PostgreSQL evaluate/restore are verified only as honest `unsupported` refusals — a genuine PG restore was never run here (that needs Docker or the lab's local Postgres path).
- The lab "Replay exported evidence" upload (1 MB cap) was seen in the UI but not exercised.
- The fixture snapshot's frozen date (2026-10-11) drives the monitor freshness outcome; a fresh snapshot would review differently.
- The browser pass used one viewport (1440×900); narrow/mobile layouts were not re-checked (U01 covered 820×900 for its scope).
- U05 verified the current `integrated/` tree, which changed during the window (U03B landed in `main.py`, U01B landed in the frontend). The U05 live legs ran against the tree as it stood at each run; the regression batch ran against the final tree including both.

## §12 — Evidence

- API probe: `~/workspace/u05-work/probe_u05.py` (sha256 `e037035e1089d8ae72a1825a432d4edc7bdca25dcabc710884bc8774713ad970`)
  - Final SQLite run: `~/workspace/u05-work/u05_results_api.json` (sha256 `f59c0e7ac3f2d5ca35a17b0e5c6ecf6e40054ba47684805062a459312fd06952`) — 152 checks, 152 passed.
  - PG run: `~/workspace/u05-work/u05_results_pg.json` (sha256 `0a14ed977f872818bf32078c4141e4227796fe2a004248886f79d74e3358902b`) — 14 checks, 14 passed.
  - Server logs: `~/workspace/u05-work/server-api-8481.log`, `server-pg-8482.log`.
  - Advisory store: `~/workspace/u05-work/advisories/` (real files; index + `{digest}.grype.json`).
  - PG password: `~/workspace/u05-work/.pg_pw` (mode 600). Disposable role `csx_u05` + database `csx_u05_verify` left for GPT 2's verification.
- Browser pass: `~/workspace/u05-work/browser_u05.py` (sha256 `c8de2cf2e3f4b8bc0d89b09a021d94e1f8080351ef2b62911c90f4724051d017`)
  - Results: `~/workspace/u05-work/browser/browser_results.json` (sha256 `2f7b2e00e7948fdedfe17eef68b638f2c2418dc146a5cbdde94e52d78c4c1878`) — 23 checks, 23 passed; 0 page errors, 0 failed requests, 0 HTTP 500s; 1 console error (the explained B9a 409).
  - Screenshots (9) + `browser_done.json` + `server.log` under `~/workspace/u05-work/browser/`.
- Regression batch: 210 passed, 1 failed (see §10); command in §10.
- This report: `integrated/acceptance/task-u05-recovery-selection-hardening-monitoring.md` (the only file U05 wrote in any project tree).

## §13 — What U05 did not change

No source file in `integrated/` (or dev/, app-gaps/, mseries/, or any frozen candidate) was modified by U05. The `main.py` md5 change during the window is U03B's landed fix (see §10). The F07 evidence DB is byte-identical to its recorded hash. All probe servers are stopped; the disposable PG role/database remain only for GPT 2's verification and are dropped when U05 closes.

*Submitted to GPT 2 for independent verification. No completion report goes to the main chat until GPT 2's verdict.*
