# Task 7 — L10 containment-policy downgrade data preservation

- **Date:** 2026-12-01 (~15:06–15:30 IST)
- **Tree:** `~/workspace/eri_data_collection/dev/` ONLY, under an explicit
  GPT-2 hold. No writes to `qual-r4/`, `qual-final/`, `qual-final2/`,
  `qual-final3/`, `replica/`, `app-gaps/`, or the Mac.
- **Hold (GPT 2, confirmed before any edit):** the two files below are
  this task's. The fix-round coordinator was told not to edit either
  while the hold is in force. Edit location is `dev/` under the hold
  (not an isolated copy).
- **Verdict on L10: COMPLETE and VERIFIED** for the task's defined scope
  (0012→0011 archival + restore on re-upgrade, both engines, full-row
  byte-identical). No PASS/ACCEPT claim for any candidate is made here —
  only an independent qualification verdict can accept one.
- **One adjacent defect was found and is NOT fixed here** (see §5):
  on the 0015→0011 path, non-NULL `finding_id` / `event_id` links are
  silently dropped by the 0013/0015 downgrades before 0012 archives the
  table. Fixing it needs a follow-up hold on `0013_step3_pages.py` and
  `0015_incidents_merged.py`, which are outside this task's hold.

## 1. What the existing fix already covered (Phase 0, read-only)

Worker D (consolidated fix round) had already implemented L10 in
`backend/migrations/versions/0012_domain_relationships.py`
(35,501 bytes; **unchanged by this task** — SHA-256 `7f2384b5…dc81`,
byte-identical to `qual-final3/`'s copy):

- `downgrade()`: drops `domain_relationships`,
  `hardening_recommendations`, `release_rebuilds`; renames `incidents` →
  `incidents_0012_archive` and `containment_policies` →
  `containment_policies_0012_archive`, each guarded by a `has_table`
  check (the guard was added after 0015's downgrade was found to drop
  an empty `incidents` table first).
- `upgrade()`: renames either archive back instead of creating an empty
  table, and skips index creation for renamed-back tables (a renamed
  table keeps its indexes). Also tolerates a pre-existing (Mac narrow)
  `incidents` table by skipping creation + indexes.
- Existing tests (2) in
  `backend/tests/test_l10_incident_downgrade_preserves.py` covered
  archive → restore for one incident row (subset of columns) and one
  policy row with real parent rows (user + inventory + contract).

Phase 0 gaps found (before any edit): the existing tests assert only a
subset of columns (incident: id/kind/status/title; policy:
id/contract_id/name/status) — no full-row (every column incl. ids,
JSON payloads, FKs, timestamps) comparison existed anywhere; and no
Postgres full-row verification had been run by this task. The 0012
migration itself needed no change.

## 2. What this task verified (Phase 1, disposable DBs only)

All verification used throwaway databases under the task's own TMPDIR
(`/var/tmp/task7-l10`); no shared dev runtime DB, no other track's DB.

### 2.1 L10 test file — 3 passed

`TMPDIR=/var/tmp/task7-l10 PYTHONPATH=... python3 -m pytest
backend/tests/test_l10_incident_downgrade_preserves.py -p no:cacheprovider -v`

- `test_l10_downgrade_0012_to_0011_archives_incidents` — PASSED
- `test_l10_downgrade_0012_to_0011_archives_containment_policies` — PASSED
- `test_l10_downgrade_0012_to_0011_preserves_full_rows` — PASSED (new,
  §3)

**3 passed in 2.68 s.**

### 2.2 SQLite full-row verification — case A 36/36, case B 70/72

Script `/tmp/task7-l10-verify.py` (log `/var/tmp/task7-l10/verify.log`).
Seeds: 3 incidents (open / investigating / resolved; one FK-linked to
a data source with nested JSON details + `resolved_at`; one unicode
title; one minimal) and 2 policies (active + superseded; nested JSON
operations), with real parent rows (user, data source, inventory,
2 contracts). Full `SELECT *` snapshots before downgrade; archive rows
and restored rows must equal the snapshot exactly.

- **Case A (0012→0011→0012): 36/36 checks PASS.** Archive rows and
  restored rows byte-identical (every column incl. ids, FKs, JSON,
  timestamps); archive tables gone after re-upgrade; no duplicates;
  all 6 incident + 3 policy indexes intact; sibling tables back empty.
- **Case B (0015→0011→0015): 70/72 checks PASS.** The 2 failures are
  the archive column-set difference: the archive has 12 columns, the
  head table 14 — `finding_id` and `event_id` are already dropped by
  the 0013/0015 downgrades before 0012 archives (see §5). In this run
  both values were NULL in the seeds, so no data was lost; the
  restored rows are byte-identical to the seeds, the
  contained→investigating remap (0013's documented behaviour) is
  asserted explicitly, and all other checks pass.

### 2.3 SQLite loss demo — loss reproduced (reproduction evidence, §5)

Script `/tmp/task7-l10-loss-demo.py` (log
`/var/tmp/task7-l10/loss-demo.log`), exit 0. Seeded at head 0015 one
incident with `finding_id='f-l10'`, `event_id='ev-l10'`:

- SEEDED at 0015: `finding_id=f-l10 event_id=ev-l10`
- ARCHIVE at 0011: 12 columns (no `finding_id`/`event_id`); row present
- RESTORED at 0015: `finding_id=None event_id=None`

The associations are silently dropped; the row itself survives.

### 2.4 Postgres 16.2 full-row verification — 71 PASS, 0 FAIL

Postgres is absent from this VM (the apt install was wiped by a VM
reset; another track's `apt-get update`, PID 2531, has held the apt
lock for 12+ minutes and was not disturbed). This task instead started
a throwaway PostgreSQL 16.2 from the surviving `pgserver` binaries
(`pgserver/pginstall/bin`, copied to `/var/tmp/task7-l10/pgbin`;
socket `/var/tmp/task7-l10/pgrun`, port 55433, data dir
`/var/tmp/task7-l10/pgdata`, run as user `nobody` — Postgres refuses
root; driver `psycopg` 3.3.6). Throwaway DB `csx_task7_l10`, dropped
afterwards; server stopped; data dir and binary copies removed.
Script `/tmp/task7-l10-pg.py` (log `/var/tmp/task7-l10/pg-verify.log`),
exit 0, **71 PASS, 0 FAIL**:

- **Case pgA (0012→0011→0012): 34/34 PASS** — archive rows and
  restored rows byte-identical on Postgres with FK enforcement on;
  indexes intact; no duplicates; sibling tables back empty.
- **Case pgB (0015→0011→0015, real FK parents): 37 checks PASS** —
  all other columns byte-identical; the two `LOSS` checks reproduce
  the §5 loss on Postgres with real parent rows (`sbom_scans` →
  `vulnerability_findings`, `telemetry_events`) and FK enforcement:
  restored `finding_id` NULL (was `'f-l10'`), restored `event_id`
  NULL (was `'ev-l10'`); contained→investigating remap asserted.

### 2.5 Migration-chain regressions — both ALL PASSED

- `acceptance/step2a-migration-chain.py` — **ALL MIGRATION CHAIN
  CHECKS PASSED**, exit 0 (fresh install head 0015, chain
  0009→0012, downgrades 0012→0011→0010, re-upgrade to head).
- `acceptance/step3-migration-chain.py` — **ALL MIGRATION CHAIN
  CHECKS PASSED**, exit 0 (fresh install head 0015, 0012→0013 with a
  seeded incident + finding, downgrade 0013→0012, re-upgrade to head).
- `dev/.tmp-test/` was created as the scripts' scratch parent and
  removed afterwards, as in prior rounds. The scripts rewrote their
  own logs (`step2a/step3-migration-chain.log`).

### 2.6 Migration-pin files — 44 passed, 0 failed

`python3 -m pytest backend/tests/test_evidence_monitoring_migration.py
backend/tests/test_evidence_review_migration.py
backend/tests/test_workspace_backup.py -p no:cacheprovider -q` →
**44 passed in 17.52 s.** The 3 head-pin failures worker D recorded
(`assert '0015' == '0014'`) are gone — Worker A has since updated the
pins to 0015. No failures attributable to this task.

### 2.7 Frozen candidates — intact

`qual-r4/` verified **273/273, 0 missing, 0 mismatched** at the start
and at the end of this task (read-only `qual-r4-work/verify_manifest.py`).
`qual-final3/`'s 0012 migration is byte-identical to dev/'s (same
SHA-256, §1); only the L10 test file differs, by this task's addition.
The app does not call `create_all` anywhere in `backend/app/` (grep:
zero hits), so no startup path can recreate a live `incidents` /
`containment_policies` table while an archive exists and break the
rename-back restore.

Full backend suite NOT run (per the brief — another track's regression
batch may be running). Coverage run instead: L10 file (3) + both chain
scripts + pin files (44).

## 3. Files changed (this task only)

| File | Change |
|---|---|
| `dev/backend/tests/test_l10_incident_downgrade_preserves.py` (172 → 301 lines) | Added `test_l10_downgrade_0012_to_0011_preserves_full_rows` + helpers `_snapshot_full` / `_indexes`, and a docstring note. The two pre-existing tests are untouched. |
| `dev/backend/migrations/versions/0012_domain_relationships.py` | **NO CHANGE.** 35,501 bytes, mtime unchanged, SHA-256 identical to `qual-final3/`. The fix was already present and correct; verification found nothing in it to fix. |
| `dev/acceptance/task7-l10-downgrade-preservation.md` | This report (new file). |

No authorization, recovery, UI, or unrelated file was touched. No other
worker's file was touched. Scratch kept (not in dev/):
`/tmp/task7-l10-verify.py`, `/tmp/task7-l10-pg.py`,
`/tmp/task7-l10-loss-demo.py`, logs under `/var/tmp/task7-l10/`
(`verify.log`, `pg-verify.log`, `loss-demo.log`, `chain2a.log`,
`chain3.log`). Disposable SQLite files and the throwaway Postgres
server/data dir were removed.

## 4. L10 completeness statement

**L10 is COMPLETE for its defined scope.** The 0012→0011 downgrade
archives operator-created `containment_policies` and `incidents` rows
with the agreed rename-archive approach; re-upgrade restores them
byte-identically (contents AND identifiers) with indexes intact and no
duplicates; incident archival behaviour is preserved; no silent loss
occurs on the 0012→0011 path on either engine (SQLite + Postgres 16.2).
The hold lifts when this report lands and GPT 2 verifies it.

## 5. Remaining limitation — finding_id / event_id loss on 0015→0011 (FOUND, NOT FIXED)

**What:** on the head→0011 downgrade path, a non-NULL incident
`finding_id` (set when an incident is linked to a vulnerability
finding, Vulnerabilities page) or `event_id` (telemetry association,
from the Mac 0008 merge) is silently dropped before 0012 archives
the table, and re-upgrade recreates the columns as NULL. The row
itself survives; the associations do not. Reproduced on both engines
(SQLite §2.3, Postgres §2.4 with real parent rows and FK enforcement).

**Why it happens:** the downgrade chain runs 0015's downgrade (drops
the `event_id` column when rows exist — worker D §3.5 documents this
as intended) then 0013's downgrade (drops `finding_id`, remaps
`contained`→`investigating`) before 0012's downgrade archives the
table. By the time 0012 runs, the values are already gone; 0012
faithfully archives everything it receives and cannot recover them.

**Why not fixed here:** the fix belongs in `0013_step3_pages.py`
and/or `0015_incidents_merged.py` (e.g. preserve the two columns'
values across their downgrades, or fail loudly when non-NULL values
would be dropped). Both files are outside this task's GPT-2 hold,
which covers only 0012 + the L10 test file, and the multi-chat
protocol forbids editing files without ownership confirmation.
`event_id` can only be non-NULL on rows that came through the Mac
0008 merge (no dev code sets it — verified by grep); `finding_id`
can be non-NULL on dev rows created via the finding-link flow.

**Follow-up owed:** a hold on 0013 + 0015 to decide preserve-vs-refuse
for these two columns, with a test seeding non-NULL values (the
scripts in §2.3/§2.4 already do this and can be reused).

## 6. Other known limitations (recorded, not fixed)

1. **Postgres downgrade to `base` fails while an L10 archive exists**
   (`cannot drop table data_sources because other objects depend on
   it` — the archive's FK). OUT OF MATRIX for Task 7 per GPT-2's
   explicit confirmation: the required downgrade matrix stops at 0011;
   archive tables are expected to persist as orphans at 0011/0010/0009;
   recorded in the consolidated report (§L10 + residuals item 4) and
   worker D §6.3. Not reproduced by this task (no `base` downgrade was
   attempted); not fixed.
2. **No full backend suite run** (see §2.7).
3. **Docker-dependent paths unqualified** (Docker absent in this VM) —
   not relevant to L10.
4. `dev/` now differs from frozen `qual-final3` by this task's L10
   test addition (test-only) plus the other tracks' auth work
   (Tasks 1–4C); the next freeze must be a new directory with a new
   manifest + full re-qualification (already recorded in MEMORY).
