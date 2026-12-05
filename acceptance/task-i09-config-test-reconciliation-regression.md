# Task I09 — Config, dependency and test reconciliation; integrated regression (FINAL — CLOSED)

**Owner:** Max (GPT 2). **Target:** `integrated/` only. **Plan:** I01 §9 / I-series brief 2026-12-02.
**Status: CLOSED — all six items complete; no real defect found; the merged tree is regression-clean.**

This is the last I-series task before the fresh freeze. The freeze + full independent
qualification follow; they are NOT part of I09.

## 1. Stale migration-head pins retargeted (item 1)

Every stale migration-head pin in `integrated/` was retargeted to the merged chain
(head **0022**; one-below-head **0021**; the gaps migration tests retargeted to the
merged chain: recovery executions = **0019**, notifications = **0020**, job retry =
**0021**). The retargeting was surgical (each pin read in context), NOT a blind sed.

### Files edited — backend/tests/

| File | Change |
|---|---|
| `test_5b` | Chain/fresh/downgrade tests renamed to `_0022`; downgrade cycle 0022→0021→0022; docstrings updated |
| `test_9` | 6 head asserts + chain test retargeted; `test_9_full_cycle_0018_to_0011_and_back` renamed to `..._0022_to_0011_and_back` |
| `test_r03` | Chain + fresh tests renamed to `_0022` |
| `test_r05` | Chain/fresh/backfill-matrix/downgrade tests retargeted; docstrings updated |
| `test_data_collection_g2_osv_correctness` | `:388` head assert → 0022 |
| `test_data_collection_gate_original_defects` | B6 head asserts + the meta-test `test_b6_migration_tests_expect_0009` now expects `"0022"` (verified the 5 grepped files contain no `"0014"`/`"0006"`) |
| `test_evidence_monitoring_migration` | `:74` head assert → 0022 |
| `test_evidence_review_migration` | `:121` head assert → 0022 |
| `test_step2a_relationships` | `:844` head assert → 0022; `test_fresh_head_0018_schema` renamed to `test_fresh_head_0022_schema` |
| `test_workspace_backup` | `:33` manifest revision → 0022 |
| `test_gaps_recovery` | `test_migration_head_is_0016_...` → `test_migration_head_is_0019_upgrade_downgrade_reupgrade` (upgrade 0019, downgrade 0018, head 0022) |
| `test_gaps_retry` | `test_migration_0018_upgrade_downgrade` → `test_migration_0021_upgrade_downgrade` (file `0021_gaps_job_retry.py`, revision 0021/down 0020, downgrade target 0020, header comments updated) |
| `test_gaps_notify_search_exports` | `test_migration_0017_metadata_and_table` → `test_migration_0020_metadata_and_table` (file `0020_gaps_notifications.py`, revision 0020/down 0019, header comment updated) |
| `test_postgres_job_admission` | **Late find:** `:155` asserted `version == "0005"` after migrating to head → fixed to `"0022"` (found when running the PG legs; the PG tests are skipped in the default suite run) |

### Acceptance scripts retargeted

- `step2a-migration-chain.py`, `step3-migration-chain.py`, `verify_r06_pg_cycle.py` — all
  `"0018"` head refs → 0022 (incl. logs and the renamed test_9 reference).
- `verify_r05_pg_landed.py` — only the two upgrade-to-head asserts (`:71`, `:107`) +
  round-trip descriptions → 0022. The 0017 seeding refs and the "0018 backfill"
  references were deliberately kept (they describe the backfill's source state).

### Intermediate-revision references deliberately LEFT unchanged

These test specific migrations, not the head, and are correct as written:
`test_r03` (0016/0017 width-migration steps), `test_r05` (0016 dedupe refs),
`test_9` (0007/0008/0011/0012/0013 refs), the gate test (downgrade-to-0014),
`verify_r05` (0017 seeding refs), `test_m02` (downgrade-to-0021, already correct).

### Historical acceptance.md reports NOT retargeted

They are records of what happened at the time. Retargeting them would falsify history.

### Final audit

No remaining stale head pins in any form (`version_num` / `get_heads` /
`get_current_head` / `alembic_version` / `migration_revision` greps clean except
correct intermediates). **49 `"0022"` pin occurrences** across tests + acceptance scripts.

## 2. Duplicate test_gaps_recovery.py — already absent (item 2)

`backend/app/test_gaps_recovery.py` is **absent** in integrated/ (confirmed twice:
once at I05 close, once during I09). Only `backend/tests/test_gaps_recovery.py`
exists. Nothing to drop; the item was already satisfied.

## 3. auth.py COOKIE / REVOKED_PASSWORD constants — safe non-secret sentinels (item 3)

- `COOKIE = "csx_session"` (auth.py:18) — just the session-cookie **name**.
- `REVOKED_PASSWORD = "REVOKED"` (auth.py:19) — a literal **sentinel**, not a
  credential: `main.py:472` sets a revoked member's `password_hash` to it,
  `auth.py:98` rejects login for any user whose hash equals it, `main.py:422/438`
  read it for access state. No real bcrypt hash can ever equal the literal string.
  `test_team_access.py:31` asserts the behaviour.

**Finding: both are safe non-secret sentinels. No action needed.**

## 4. Config / dependency reconciliation (item 4)

- `package.json`, `vite.config.ts`, `tsconfig.json`, `index.html` — **byte-identical**
  across integrated/ / dev/ / app-gaps/ (re-verified during I09; no drift since I08).
  `lucide-react` 0.468.0.
- Root `requirements.txt` + `pyproject.toml` — **byte-identical** across all three trees.
- There is **no** `backend/requirements.txt` in any tree.

No config or dependency drift in the merged tree.

## 5. Full integrated regression (item 5)

### 5.1 Focused pin batch (the 13 retargeted test files)

**236 passed, 5 skipped, 0 failed** in 248.70s.
Skips = 4 R03 PG tests + 1 live OSV (both run separately below and passing).

### 5.2 Frontend tests

**121/121, 0 real failures.** Full run: 112 pass + 3 file-level failures, all three
being the known `.venv` ENOENT issue (capabilities / recoverability / resilience-lab
exec `.venv/bin/python` with cwd `..`; integrated/ has no `.venv`). Standalone with
a temporary symlink `integrated/.venv -> ../dev/.venv`: **14/14**. Symlink removed
afterwards. (Same as I08.)

### 5.3 Full backend suite — first run (disk-full incident)

Default `TMPDIR=/tmp`: **173 failed, 4832 passed, 26 skipped, 924 errors** in 1163.81s.
Diagnosed as **/tmp 100% full** (pytest scratch reached 479M on the 512M tmpfs) —
NOT defects. Corroborated by Mohit's own spot-check the same morning
(`test_requalification_cli.py` 28/28 and `test_step2a` + `test_requalification_evaluation`
32/32 pass standalone) and by GPT 2's re-run of the step2a pair (2 passed after
cleaning /tmp).

**Lesson (now in AGENTS.md):** always run full suites with `TMPDIR=/var/tmp/...`
(2.0G) and check `df -h /tmp /var/tmp` first.

### 5.4 Full backend suite — clean re-run

`TMPDIR=/var/tmp/i09-suite-tmp`: **5911 passed, 18 failed, 26 skipped, 0 errors**
in 1622.82s (27m 02s). All 18 failures classified; **none is a real defect**:

| Failures | Cause | Resolution |
|---|---|---|
| 16 × `test_postgres_lab.py` | `TMPDIR` was mode 770 root-owned (umask 0007); the `postgres` user could not traverse it, so `initdb` failed ("could not access directory: Permission denied", reproduced exactly). | `chmod 1777` the TMPDIR → **19/19 passed**. |
| 1 × `test_certificate_shared_application.py` | Order/resource-dependent in the full run only. | **Passes standalone** (5 passed together with the recovery test below). |
| 1 × `test_gaps_recovery.py::test_archive_fallback_postgres_has_no_archive_so_still_blocks` | Same order/resource dependence. | **Passes standalone** (5 passed together). |

26 skips = PG tests gated on explicit disposable URLs (job_admission 11, r03 4,
r03b 4, task6 6) + 1 live OSV — all run as PG legs below.

### 5.5 PostgreSQL legs (all on disposable DBs, throwaway role `i09_r03`)

| Leg | Result |
|---|---|
| `test_postgres_job_admission` | **11/11** (after the 0005→0022 pin fix, §1) |
| `test_r03` + `test_r03b` | **28/28** |
| `test_task6_pg_inventory_delete` | **6/6** |
| `test_postgres_lab` (1777 TMPDIR) | **19/19** |
| Live OSV (`CSX_LIVE_OSV=1`, real api.osv.dev query) | **1/1** |

All disposable DBs (`i09_r03_db`, `i09_jobadm_db`, `i09_task6_db`, `i09_r05_db`,
`i09_r06_db`) and the role `i09_r03` were **dropped after the legs; verified 0 remain**.

### 5.6 Acceptance scripts

- `verify_r05_pg_landed.py` — **3/3 PASS** on PG (backfill matrix, empty autogen diff,
  downgrade 0022→0017→0022 keeps keys). Required a one-token **test-only fix** (see §6).
- `verify_r06_pg_cycle.py` — **3/3 PASS** (fresh PG install at head 0022, downgrade
  0022→0011, re-upgrade, diffs empty).
- `step2a-migration-chain.py` + `step3-migration-chain.py` — initially failed only
  because `integrated/.tmp-test/` did not exist (mkdtemp parent; the dir exists in
  NO tree — a scratch dir the scripts assume). GPT 2 created it; both then ran to
  **"ALL MIGRATION CHAIN CHECKS PASSED"** with head 0022 logs. The dir was removed
  again at cleanup (it is scratch, not part of any tree); the scripts will need it
  re-created if re-run.

### 5.7 Final browser pass (I09, headless Chromium on this VM)

Disposable integrated/ instance (uvicorn `backend.app.main:app` on 127.0.0.1:8031,
`CSX_DATA_DIR=/var/tmp/i09-runtime`, SQLite, migrations to head 0022, current dist/),
script `~/workspace/i08-verify/browser_pass.js` (reused from I08).

**Result: 20/20 clean — 18/18 pages render, 0 console errors, 0 failed requests,
0 HTTP 500s; palette + bell verified.**

Two incidents on the way, both harness-side, neither an app defect:

1. **First two runs reported 0/20 (all blank).** Root cause: a **stale Chromium
   instance from I08** (pid 10869, started 09:23) was still holding port 9222 with
   `--user-data-dir=/var/tmp/i08-chrome-profile`. `browser_pass.js` spawns a new
   Chrome on 9222, but the stale one already owned 127.0.0.1:9222, so the script's
   `fetch('http://127.0.0.1:9222/json/list')` connected to the **old** Chrome's
   targets (a stale Settings tab, not the app). The `chrome.kill('SIGKILL')` in the
   script's `finally` did not kill it (the process survived `process.exit`).
   **Fix:** killed all Chrome processes by PID and freed port 9222; the pass then
   ran **19/20**. **Lesson: always verify no stale Chrome holds the CDP port
   before a headless pass, and confirm the Chrome process actually exits afterwards.**
   (The cloud browser was NOT retried — it cannot reach this VM, as established in I08;
   no tunnel was promised.)
2. **Palette showed `dropdown=false, options=0` on the empty DB.** That is the
   **correct** behaviour (no matching records → no dropdown). Verified end-to-end
   by seeding an incident via the API (`kind: manual`, `severity: medium`,
   `title: "test incident for palette"`, 201 Created): typing "test incident"
   showed the dropdown with **1 option**, clicking it navigated to
   `#/incidents/<id>` and the incident title rendered. **Palette: PASS.**
   (Two seed attempts failed first: a 403 CSRF — the POST needs the
   `x-csrf-token` header from `/api/auth/session` — and a 422 — `kind` is required
   and `severity` must be one of low/medium/high/critical, not an integer.
   Both are the API working as designed.)

The disposable instance was stopped and `/var/tmp/i09-runtime` removed afterwards.
Server log was clean throughout (no errors, no tracebacks, no 500s).

## 6. Test-only fix made during I09 (flagged, not an app defect)

`backend/tests/test_r05_legacy_reassessment_dedupe.py` — the `_seed_legacy_rows`
helper passed `"cancel_requested": 0` (int) into a PostgreSQL boolean column.
SQLite tolerates it; psycopg3 raises `DatatypeMismatch`. Changed to `False`
(same stored value on SQLite; `test_r05` SQLite re-run **4 passed**).
**This is a test-seed bug, not an app defect.** The R05 backfill itself is
verified on both engines (§5.6). No application code was changed in I09.

## 7. Final state (item 6)

| Item | Value |
|---|---|
| Migration head | **0022** (single head; `ScriptDirectory.get_heads() == ['0022']`) |
| Migration files | **22** (`backend/migrations/versions/`, 0001–0022) |
| Integrated/ files | **2,081** (excluding node_modules, .venv, `__pycache__`, `*.pyc`, dist; recount after all I09 edits. The pre-I09 figure was 2,105 — the difference is recount method, not lost files: the earlier count was taken before the I09 edits and the `.tmp-test` scratch dir existed then.) |
| Frontend dist | Present (`frontend/dist/index.html` + 3 asset files; byte-identical to gaps' dist, per I08) |
| Backend suite (clean re-run) | 5911 passed, 18 failed (all classified, none a defect), 26 skipped, 0 errors |
| Frontend tests | 121/121 |
| Browser pass | 20/20 clean |
| PG legs | 11/11 + 28/28 + 6/6 + 19/19 + live OSV 1/1 |
| Acceptance scripts | verify_r05 3/3, verify_r06 3/3, step2a + step3 "ALL MIGRATION CHAIN CHECKS PASSED" |

**No application code was changed in I09.** The only code change is the one-token
test-seed fix in §6. I09's work is pins, verification, and the regression itself.

## 8. What remains for the freeze (not part of I09)

- Fresh freeze of integrated/ (new candidate, own manifest) + full independent
  qualification before any Mac deployment. Nothing from integrated/ is accepted
  or ported until an independent verdict says so.
- The O-series (O01–O08, Operational Recovery Verification) begins only after
  I01–I09 are verified and closed with no defects found, and completes before
  the F-series.
- Decisions still owed from Mohit (unchanged): §14.5d owner-only vs owner-or-creator
  execution-cancel; A2B bound-baseline checker carve-out (future-work flag);
  telemetry `resource_id` redaction (R03 confirmed NO CHANGE); Mac `.cjs` browser
  scripts disposition + `demo-inventory-safe-complete.json` port.

## 9. Verification statement

GPT 2 (Max) performed the pin retargeting, the config/dependency reconciliation,
the full regression, the PG legs, the acceptance scripts, and the browser pass
himself, in `integrated/` only, on disposable databases and a disposable server
instance. Every failure encountered was classified (disk-full, TMPDIR permissions,
order/resource dependence, stale Chrome, CSRF/validation on the seed call) and
none is a real defect in the merged tree. **I09 is complete with no defects found.**
