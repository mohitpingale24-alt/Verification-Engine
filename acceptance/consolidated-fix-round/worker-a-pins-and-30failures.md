# Worker A — pins, re-verification, 30-failure table (consolidated fix round)

**Worker:** A (pins, re-verification, 30-failure table)
**Date:** 2026-12-01 ~12:05–12:20 IST
**Working tree:** `~/workspace/eri_data_collection/dev/` only. `qual-r4/`, `qual-final/`,
`qual-final2/`, `replica/` never touched. No Mac writes. No production code edits
(test files + acceptance scripts + verification runs only). No acceptance declared.
**Full backend suite NOT run** — Workers B/C/D were still editing production code;
targeted files only, per brief.

## 0. Head state at time of writing (BEFORE the 0015 pin pass)

- `alembic heads`: **single head `0014`**, linear chain `0001→0014`
  (`0014_pg_destination_allowlist.py`, down_revision `0013`).
- **Worker D's 0015 schema-merge migration had NOT landed** when this work finished
  (checked 12:05 and again 12:20 IST: no `0015_*.py` in
  `backend/migrations/versions/`, `alembic heads` still `0014`).
- **Per the correction to this brief: the B1 pin work is PENDING-0015.**
  Nothing was pinned to 0014 in this round. All pin sites currently assert
  `0014` (the allowlist round's state) and pass at 0014; they must be moved to
  `0015` after Worker D lands, then re-run. The complete 0015 pin list is §1.3.

## 1. B1 — migration head pins — STATUS: PENDING-0015 (re-verified at 0014, not yet re-pinned)

### 1.1 What the allowlist round already did

Every test-file head pin is already at `0014` (allowlist round did the
0013→0014 maintenance). Whole-tree grep for `"0012"` / `"0013"` / `"0014"` over
`backend/tests/`, `backend/app/`, `scripts/`, `acceptance/` (excluding
`migrations/versions/` and `__pycache__`) found **no stale `0012` or `0013`
head pin** in any test file. The only `0012`/`0013` strings left are legitimate
non-head references:

- `test_l10_incident_downgrade_preserves.py:57,58,73,74` — pins `"0012"` as a
  **scenario** target (upgrade to 0012, downgrade to 0011), not the head. Untouched.
- `test_postgres_job_admission.py:155` — pins `"0005"` as a scenario downgrade
  target. Untouched.
- `test_step2a_relationships.py:741,743,870` — `_load_migration_0012()` loads the
  0012 migration module by filename to test its upgrade/downgrade directly.
  Legitimate; untouched.
- `test_step2a_relationships.py:885` — test function **name**
  `test_fresh_head_0013_schema` is stale (it asserts the current head, now
  `0014`, at :900). Naming nit for the 0015 pass — rename to
  `test_fresh_head_0015_schema` or drop the revision from the name.
- `test_data_collection_gate_original_defects.py:190-191` — B.6 downgrade step
  `0014 → 0013` (one step back from head). Correct at 0014; becomes `0015 → 0014`
  in the 0015 pass.
- `acceptance/step2a-migration-chain.py` / `step3-migration-chain.py` —
  intermediate-chain steps (`0009→0010→0011→0012`, `0012→0013`, downgrades) are
  scoped to specific migrations, not the head; correctly left as-is.

### 1.2 Chain scripts updated 0014 and verified (second pass to 0015 still owed)

The two acceptance chain scripts were the only stale head pins in the tree
(they asserted fresh-install head `0012` / `0013` and would fail at head 0014).
Updated **head asserts only** (same assertion strength; intermediate-chain
steps untouched) and verified:

| Script | Change | Result |
|---|---|---|
| `acceptance/step2a-migration-chain.py` | fresh-install + both re-upgrade head asserts `0012` → `0014`; docstring + log lines | **ALL MIGRATION CHAIN CHECKS PASSED** (55 s; fresh head 0014, 0009→0010→0011→0012 chain, 0012→0011→0010 downgrades, re-upgrade 0014) |
| `acceptance/step3-migration-chain.py` | fresh-install + re-upgrade head asserts `0013` → `0014`; docstring + log lines | **ALL MIGRATION CHAIN CHECKS PASSED** (44 s; fresh head 0014, 0012→0013 upgrade, 0013→0012 downgrade, re-upgrade 0014) |

Commands (from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`TMPDIR=/var/tmp/qual-suite`; `dev/.tmp-test/` created first, as the scripts expect it):

```bash
python3 acceptance/step3-migration-chain.py
python3 acceptance/step2a-migration-chain.py
```

**Owed after 0015 lands:** move the head asserts in both scripts `0014` → `0015`
and re-run both. The scripts do not verify 0014's own tables
(`pg_destinations`, `pg_destination_audit`) — out of scope for this item, but
the 0015 pass is the natural place to consider adding a 0015-table check to the
fresh-install section.

### 1.3 Complete 0015 pin list (do after `0015_incidents_merged.py` lands + `alembic heads` shows single head 0015)

| # | File:line | Current | → 0015 |
|---|---|---|---|
| 1 | `backend/tests/test_data_collection_g2_osv_correctness.py:388` | `== "0014"` | `== "0015"` |
| 2 | `backend/tests/test_data_collection_gate_original_defects.py:189` | `version_num() == "0014"` | `"0015"` |
| 3 | `backend/tests/test_data_collection_gate_original_defects.py:190-191` | downgrade `"0013"`, assert `"0013"` | downgrade `"0014"`, assert `"0014"` (one step back from head) |
| 4 | `backend/tests/test_data_collection_gate_original_defects.py:193` | `== "0014"` | `"0015"` |
| 5 | `backend/tests/test_data_collection_gate_original_defects.py:164-165` | docstring "head is 0014 … downgrade to 0013" | "head is 0015 … downgrade to 0014" |
| 6 | `backend/tests/test_data_collection_gate_original_defects.py:204,212-213` (B.6 grep-check) | requires `"0014"` present, `"0013"` absent | requires `"0015"` present, `"0014"` absent (same pattern; the `"0006"`-absence check stays) |
| 7 | `backend/tests/test_evidence_monitoring_migration.py:74` | `== "0014"` | `== "0015"` |
| 8 | `backend/tests/test_evidence_review_migration.py:121` | `== "0014"` | `== "0015"` |
| 9 | `backend/tests/test_workspace_backup.py:33` | `== '0014'` | `== '0015'` |
| 10 | `backend/tests/test_step2a_relationships.py:844` | `== "0014"` | `== "0015"` |
| 11 | `backend/tests/test_step2a_relationships.py:900` | `== "0014"` | `== "0015"` |
| 12 | `acceptance/step2a-migration-chain.py` (head asserts + log/docstring) | `0014` | `0015` |
| 13 | `acceptance/step3-migration-chain.py` (head asserts + log/docstring) | `0014` | `0015` |

**Coverage gap in the B.6 grep-check (flag, not a weakening):** the grep-check
(`test_b6_migration_tests_expect_0009`) only greps three files
(`test_evidence_monitoring_migration.py`, `test_evidence_review_migration.py`,
`test_workspace_backup.py`). It does **not** cover the G2 pin (#1) or the two
step2a-relationships pins (#10–11). The 0015 pass should extend the file list
to all five pin files — same assertion strength, broader coverage. (This is
how the 0013 staleness escaped the check in the first place: the G2 pin was
outside the grepped set.)

**Re-run owed after the 0015 pin pass:** the 8-file batch in §6 (expect
156 passed, 1 skipped at 0014 → same counts at 0015) + both chain scripts.

### 1.4 Current-state verification (head 0014, pins as-found)

The 8-file batch in §6 (which includes every pin file) passed **156 passed,
1 skipped** at head 0014 — i.e. every pin currently asserts the true head and
holds. This is re-verification of the current state, NOT the 0015 pin pass.

## 2. B2 — D6/D7 repair tests — STATUS: RE-VERIFIED PASSING

- **Listener intact:** `sanitize_telemetry` still registered in
  `backend/app/database.py:362-364` (`@event.listens_for(TelemetryEvent,
  "before_insert")` / `"before_update"`). Line numbers shifted from the
  handover's `299-310` (0014 models added above it) — see §8, doc nit.
- **Handover record intact:** `dev/HANDOVER.md` §11 ("Fix-round correction /
  addition (2026-12-01) — previously unrecorded `sanitize_telemetry`
  listener", line 508) still present, unchanged.
- **Raw-SQL planting intact:** `_plant_telemetry_rows_raw` at
  `backend/tests/test_data_collection_gate_d6_d7_telemetry_repair.py:32`,
  used at :115, :151, :187 (the three named tests). Assertions unchanged
  (repaired counts 3/5/7, idempotency, ≥3 bounded `LIMIT` SELECTs).
- **Run:** included in the 8-file batch (§6) — all 7 tests in the file pass
  (156 passed, 1 skipped overall). Repair path genuinely exercised (prior
  round's proof: `{scanned: 5, repaired: 5}` first run, `0` second;
  250 rows → 5 repaired with bounded SELECTs).

## 3. B3 — C4 pause-cancel contract — STATUS: RE-VERIFIED PASSING

- **Contract still in production code:** `backend/app/data_collection/service.py:584`
  raises `Cancelled()` when a queued sync job finds its source disabled
  ("Paused after the job was queued: do not discover. The Cancelled handler
  marks the run and its job cancelled."). Note the line moved from the
  verdict's `539-542` (0014 destination re-validation inserted above it);
  the behaviour is unchanged.
- **Test still asserts the contract:** `test_c4_concurrent_sync_and_config_change`
  (`backend/tests/test_data_collection_gate_combined_failures.py:132-150`)
  asserts `runs[0]["status"] == "cancelled"` (:148); pause-still-sticks and
  second-sync-409 asserts unchanged; accepts only `cancelled`, not either outcome.
- **Run:** included in the 8-file batch (§6) — passes.

## 4. B9 — dark-theme contrast — STATUS: RE-VERIFIED PASSING (computed ratios; live-app check still owed to qualification)

Checker: `dev/acceptance/b9-contrast-check.py` (parses `tokens.css` + live
`var()` references in `styles.css`; 31 pairs × 2 themes).
Log: `dev/acceptance/consolidated-fix-round/b9-contrast-worker-a.log`.

```
python3 acceptance/b9-contrast-check.py
→ EXIT 0 — RESULT: PASS — all listed pairs >= 4.5:1 in both themes
```

| Pair | Light | Dark | Verdict before → now |
|---|---|---|---|
| D1 primary fill vs white text (`.button.primary`) | 5.72:1 (`#fff` on `#1668b4`) | **5.71:1** (`#fff` on `#2769a9`) | 2.54 → 5.71 |
| D1 primary hover fill vs white text | 8.34:1 (`#fff` on `#0f4f8c`) | **7.17:1** (`#fff` on `#1d5a92`) | 1.98 → 7.17 |
| D2 danger fill vs white text (`.button.danger`) | 6.67:1 (`#fff` on `#a83226`) | **6.02:1** (`#fff` on `#b53428`) | 2.93 → 6.02 |
| D3 breadcrumb sep vs surface (`.ds-crumb-sep`) | **4.97:1** (`#5f7284` on `#ffffff`) | **5.41:1** (`#8498a9` on `#16222e`) | 1.53 → 4.97 / 1.74 → 5.41 |
| D3 path divider vs surface (`.path-divider`) | **4.97:1** | **5.41:1** | 1.53 → 4.97 / 1.74 → 5.41 |

Thinnest passing margins unchanged from the prior round: dark
`--nav-ink-dim` 4.55:1, light `--faint` on `--bg` 4.59:1. No pair below 4.5:1
in either theme. Token values unchanged since the B9 fix
(`--accent-fill` / `--accent-fill-hover` / `--bad-fill` still in place;
`.button.primary` / `.button.danger` still reference them).

**Frontend suite** (`node --test tests/*.test.mjs` from `dev/frontend`):
**121 passed, 0 failed** (matches the allowlist round's 121/121; prior round
was 111/111 before the allowlist round added 10 tests).

**NOT claimed:** no live-browser / live-app contrast check — that belongs to
qualification, per brief. The checker computes ratios from token values only.

## 5. B10 — single TMPDIR arrangement — STATUS: RE-VERIFIED PASSING

Arrangement (unchanged from worker D): `TMPDIR=/var/tmp/qual-suite`,
`chmod 0755` on the directory, whole suite under that one TMPDIR.
`/tmp` must NOT be used for the full suite (512 MB tmpfs; the lab file alone
peaked at 446/512 MB in the prior round).

- `/var/tmp/qual-suite` perms at run time: **`0755`** (verified with
  `stat -c '%a'` immediately before the run; re-applied `chmod 0755` anyway).
- `/var/tmp` is a 2.0 GB tmpfs, 2% used at run time; `/tmp` 512 MB, 1% used.
- Postgres cluster 16 main online on :5432 throughout
  (`pg_isready` → accepting connections). No reinstall needed.

```
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite \
  python3 -m pytest backend/tests/test_postgres_lab.py -p no:cacheprovider -q
→ 19 passed in 148.38s
```

All 19 lab tests pass under the single arrangement — the 16 that failed in
the Phase 6 suite re-run included. Root cause (per worker D, re-confirmed by
the log evidence below): the suite re-run's `/var/tmp/qual-suite` was
`drwxrwx---` (umask 0007), so `su postgres` could not traverse into it and
initdb failed reading the postgres-owned 0600 password file — not a lab
defect, not a filesystem/chown defect.

## 6. Targeted re-run evidence — the 8-file batch (B1 + B2 + B3 files)

Command (from `dev/`):

```bash
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite \
  python3 -m pytest backend/tests/test_data_collection_g2_osv_correctness.py \
    backend/tests/test_data_collection_gate_original_defects.py \
    backend/tests/test_evidence_monitoring_migration.py \
    backend/tests/test_evidence_review_migration.py \
    backend/tests/test_workspace_backup.py \
    backend/tests/test_evidence_review_application.py \
    backend/tests/test_data_collection_gate_combined_failures.py \
    backend/tests/test_data_collection_gate_d6_d7_telemetry_repair.py \
    -p no:cacheprovider -q
→ 156 passed, 1 skipped in 232.13s
```

The 1 skip is the pre-existing live-OSV check in the G2 file
(`CSX_LIVE_OSV=1` not set). Count is higher than the prior round's 142
because the batch now includes the D6/D7 file (7 tests) and the G2 file
gained the L9 severity tests since then.

§4 tests were run **by node ID only** (not the whole step2a files — the
B5/B6/B8 targeted files were not re-run, per brief §7):

```bash
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite \
  python3 -m pytest \
    "backend/tests/test_step2a_invalidation_requalify.py::test_scan_finding_flags_dependent_analysis_via_release_chain" \
    "backend/tests/test_step2a_invalidation_requalify.py::test_scan_finding_without_release_link_flags_nothing" \
    "backend/tests/test_step2a_invalidation_requalify.py::test_requalify_endpoint_auth_and_edge_invalidation" \
    "backend/tests/test_step2a_relationships.py::test_no_string_matching_prefix_has_scan" \
    -p no:cacheprovider -q
→ 4 passed in 12.66s
```

## 7. The 30-failure table

Source: `~/workspace/eri_data_collection/acceptance/full-suite-integrated-2026-12-01-rerun.log`
(30 failed / 5,495 passed / 12 skipped in 857.52s). Log-line citations are to
that file. "Fix" names the consolidated-round fix; "Evidence" is the targeted
re-run in current `dev/` from §5–§6 (head 0014, except the 0015 pin pass which
is still owed — see §1).

### 7a. Postgres lab — 16 failures (B10, environmental)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 1 | `test_postgres_lab.py::test_protected_lifecycle_local` | B10 — initdb `CalledProcessError` (log:545-621; `su postgres` initdb exit 1) | B10: single TMPDIR `/var/tmp/qual-suite`, chmod 0755 | 19/19 pass (§5) |
| 2 | `test_postgres_lab.py::test_unprotected_lifecycle_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 3 | `test_postgres_lab.py::test_containment_before_restore_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 4 | `test_postgres_lab.py::test_validate_postgres_payments_unit` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 5 | `test_postgres_lab.py::test_app_login_and_orders_after_restore_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 6 | `test_postgres_lab.py::test_workflow_postgres_recovered_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 7 | `test_postgres_lab.py::test_scenario_app_unavailable_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 8 | `test_postgres_lab.py::test_scenario_backup_unavailable_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 9 | `test_postgres_lab.py::test_scenario_compromised_app_identity_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 10 | `test_postgres_lab.py::test_scenario_recovery_identity_unavailable_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 11 | `test_postgres_lab.py::test_scenario_backup_integrity_failure_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 12 | `test_postgres_lab.py::test_scenario_shared_dependency_failure_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 13 | `test_postgres_lab.py::test_scenario_wrong_business_data_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 14 | `test_postgres_lab.py::test_scenario_deadline_exceeded_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 15 | `test_postgres_lab.py::test_scenario_interrupted_recovery_local` | B10 — same initdb failure | B10 | 19/19 pass (§5) |
| 16 | `test_postgres_lab.py::test_correspondence_checker_rejects_tampered_entry` | B10 — same initdb failure | B10 | 19/19 pass (§5) |

Note: only 16 of the file's 19 tests failed in the suite re-run (3 passed
there); all 19 pass now under the fixed arrangement.

### 7b. Stale head pins — 5 failures (B1, test-code defect)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 17 | `test_data_collection_g2_osv_correctness.py::test_migration_0010_requalifies_stored_defective_scan` | B1 — `assert '0013' == '0012'` (log:119-120) | B1 pin → 0015 (PENDING, §1.3 #1); currently asserts 0014 = true head | Passes in 8-file batch at 0014 (§6); re-run owed after 0015 pin |
| 18 | `test_data_collection_gate_original_defects.py::test_b6_migration_head_is_0009_upgrade_downgrade_reupgrade` | B1 — `assert '0013' == '0012'` (log:350-351) | B1 pin → 0015 + downgrade step → 0014 (PENDING, §1.3 #2–5) | Passes in 8-file batch at 0014 (§6); re-run owed after 0015 pin |
| 19 | `test_evidence_monitoring_migration.py::test_upgrade_from_review_revision_preserves_all_prior_rows_and_reviews` | B1 — `assert '0013' == '0012'` (log:394-395) | B1 pin → 0015 (PENDING, §1.3 #7) | Passes in 8-file batch at 0014 (§6); re-run owed after 0015 pin |
| 20 | `test_evidence_review_migration.py::test_upgrade_from_previous_revision_preserves_every_prior_row_and_is_repeatable` | B1 — `assert '0013' == '0012'` (log:503-504) | B1 pin → 0015 (PENDING, §1.3 #8) | Passes in 8-file batch at 0014 (§6); re-run owed after 0015 pin |
| 21 | `test_workspace_backup.py::test_backup_restore_preserves_evidence_and_stops_pending_work` | B1 — `assert '0013' == '0012'` (log:2230-2231) | B1 pin → 0015 (PENDING, §1.3 #9) | Passes in 8-file batch at 0014 (§6); re-run owed after 0015 pin |

The B.6 grep-check itself (`test_b6_migration_tests_expect_0009`) did not fail
in the suite run — it passed while enforcing the stale pin. Its 0015 update
(§1.3 #6) is part of the pending pin pass.

### 7c. D6/D7 repair — 3 failures (B2, test-planting defect)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 22 | `test_data_collection_gate_d6_d7_telemetry_repair.py::test_d6_repair_is_idempotent` | B2 — repair `{scanned: 5, repaired: 0}`, expected repaired 3 (log:205-211); unrecorded `sanitize_telemetry` listener self-redacted ORM-planted rows | B2: plant via raw SQL (`_plant_telemetry_rows_raw`); listener kept intact | Passes in 8-file batch (§6); listener verified present §2 |
| 23 | `test_data_collection_gate_d6_d7_telemetry_repair.py::test_d7_repair_selects_use_bounded_batches` | B2 — same listener cause (250 rows → `{scanned: 250, repaired: 0}`, expected 5; log:254-255) | B2: raw-SQL planting | Passes in 8-file batch (§6) |
| 24 | `test_data_collection_gate_d6_d7_telemetry_repair.py::test_d7_repair_reports_progress` | B2 — same listener cause | B2: raw-SQL planting | Passes in 8-file batch (§6) |

### 7d. §4 scan-`failed` — 4 failures (test-helper defect, §4-settings-fix)

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 25 | `test_step2a_invalidation_requalify.py::test_scan_finding_flags_dependent_analysis_via_release_chain` | §4 — scan ended `failed`, `tool: 'pending'` (log:2056-2063 shows the failed scan row); verdict's "contended VM" attribution is WRONG — deterministic: helpers called `_run_sbom_scan` without `settings=`, so `validate_filesystem_path` shrank approved roots to the repo root and rejected the `tmp_path` target ("Path is outside the approved collection roots") | §4-settings-fix (worker F, prior round): pass `settings=` in the test helpers, exactly as production does (`worker.py:347-350`) | 4/4 pass by node ID in 12.66s (§6) |
| 26 | `test_step2a_invalidation_requalify.py::test_scan_finding_without_release_link_flags_nothing` | §4 — same scan-`failed` root cause | §4-settings-fix | 4/4 pass by node ID (§6) |
| 27 | `test_step2a_invalidation_requalify.py::test_requalify_endpoint_auth_and_edge_invalidation` | §4 — same scan-`failed` root cause | §4-settings-fix | 4/4 pass by node ID (§6) |
| 28 | `test_step2a_relationships.py::test_no_string_matching_prefix_has_scan` | §4 — same scan-`failed` root cause | §4-settings-fix | 4/4 pass by node ID (§6) |

### 7e. C4 + evidence-review application — 2 failures

| # | Test id | Verdict attribution (log evidence) | Fix | Targeted re-run evidence |
|---|---|---|---|---|
| 29 | `test_data_collection_gate_combined_failures.py::test_c4_concurrent_sync_and_config_change` | B3 — run came back `cancelled`, test expected `succeeded` (log:163-168: `'cancelled' == 'succeeded'`) | B3: assert `cancelled` per Step 2b pause-cancel contract (`service.py:584` raises `Cancelled()` when a queued job finds its source disabled) | Passes in 8-file batch (§6); contract verified §3 |
| 30 | `test_evidence_review_application.py::test_contract_edits_do_not_rewrite_prior_review_history_or_exports` | **Not a head pin** — the verdict §3 mislabels it as a 6th pin site; no `0012` string exists in that file. Real cause (prior round, worker A): after a contract update, `GET /api/analyses/{id}` gains exactly three summary keys (`reassessment_needed: True`, `stale_as_of_run_id: "contract-update:<id>"`, `stale_reason: …`) added deliberately by Step 2a (`_mark_flagged_analyses_stale`), while the test asserted strict `GET == saved` | Test-only annotation fix (prior round): the three keys are popped with exact-value asserts, then `fetched == saved`, so any other added/changed key still fails | Passes in 8-file batch (§6) |

### 7f. Distinct-root-cause check

**No failure in the 30 has a distinct root cause outside B1–B10 / the
§4-settings-fix**, with one nuance recorded: failure #30 (evidence-review
application) is not a head pin at all — its cause is the Step 2a 3-key summary
annotation, a separate test-only fix that was already applied in the prior
round and re-verified passing here. Every other failure maps exactly to
B1 (5), B2 (3), B3 (1), B10 (16), or the §4 settings fix (4), plus #30's
annotation fix — 5+3+1+16+4+1 = 30. No production defect was found hiding
inside the 30 in this re-verification.

## 8. Still open / flags for the coordinator

1. **B1 pin pass to 0015 is PENDING** — Worker D's 0015 had not landed when
   this work finished (head still 0014 at 12:20 IST). Full pin list in §1.3
   (13 sites incl. both chain scripts + the B.6 grep-check). After the pass,
   re-run the 8-file batch (§6) + both chain scripts. The chain scripts were
   already moved 0012/0013 → 0014 and verified at 0014; they need the second
   move to 0015.
2. **B.6 grep-check coverage gap** — it greps only 3 files; the G2 pin and
   the two step2a-relationships pins are outside it (§1.3). Recommend
   extending the file list in the 0015 pass.
3. **Stale identifiers (docs/naming only, not edited — out of scope):**
   `HANDOVER.md` §11 cites the listener at `database.py:299-310`, but it now
   sits at `:362-364` (0014 models shifted it). `test_step2a_relationships.py:885`
   is still named `test_fresh_head_0013_schema` while asserting the current
   head. `service.py` C4 `Cancelled()` moved from the verdict's `539-542` to
   `:584` (0014 code inserted above it). All behaviour verified; only the
   references are stale.
4. **B4/B5/B6/B8 targeted files NOT re-run** by this worker, per brief —
   the coordinator re-runs them after Workers B/C finish. (Only the four §4
   test IDs were run by node ID from those files.)
5. **Full backend suite NOT run** — Workers B/C/D were still editing; the
   re-qualification track runs it.
6. **Live-app B9 browser check still owed to qualification** — computed
   ratios only (§4).
7. **No acceptance declared.** Nothing in this file is a verdict; the
   candidate still awaits independent re-qualification after the 0015 pin
   pass and the full suite.

## Appendix — commands run (all from `dev/`, unless noted)

```bash
# Graph / head
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 -m alembic -c alembic.ini heads
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages python3 -m alembic -c alembic.ini history
# Pin sweep
grep -rn -E '"001[234]"|'"'"'001[234]'"'"'' backend/tests/ backend/app/ scripts/ acceptance/
# Chain scripts (after 0014 head-assert updates)
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite python3 acceptance/step3-migration-chain.py
PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages TMPDIR=/var/tmp/qual-suite python3 acceptance/step2a-migration-chain.py
# 8-file batch (B1+B2+B3): 156 passed, 1 skipped, 232.13s
# §4 node IDs: 4 passed, 12.66s
# Postgres lab: 19 passed, 148.38s (TMPDIR=/var/tmp/qual-suite, perms 0755)
# B9 contrast: python3 acceptance/b9-contrast-check.py → exit 0
# Frontend: node --test tests/*.test.mjs (from dev/frontend) → 121 passed, 0 failed
```
