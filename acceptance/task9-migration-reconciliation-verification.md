# Task 9 — final migration reconciliation verification

Date: 2026-12-01. Worker: GOT 3 (this chat). Scope: `dev/` only.
Hold: GPT 2 confirmed explicitly (migrations directory 0001–0015,
verification-first, plus one new test file; edits only in 0011–0015
for confirmed defects; app-gaps/ 0016–0019 read-only inspection).
The hold lifts when this report lands and GPT 2 verifies it.

## 0. Verdict

**Task 9 is complete. No confirmed migration defect was found. No
migration file was changed.**

- SQLite verification script: **162 passed / 0 failed** (exit 0;
  log `/var/tmp/task9/run5.log`).
- PostgreSQL 16.15 verification script: **120 passed / 0 failed**
  (exit 0; log `/var/tmp/task9/pg-run9.log`).
- pytest batch (new Task 9 file + Tasks 7/7B/7C + pin files):
  **65 passed / 0 failed** in 59.86 s.
- `acceptance/step2a-migration-chain.py` and
  `acceptance/step3-migration-chain.py`: **ALL MIGRATION CHAIN
  CHECKS PASSED** (both).
- qual-r4: **273 checked, 0 missing, 0 mismatched** (see §8).

This is a verification result for the dev/ chain only. It is **not**
a PASS/ACCEPT claim for any candidate — only an independent
qualification verdict can accept one. dev/ now diverges further from
frozen qual-final3 (Tasks 4D.1–4D.4, 5, 6, 7, 7B, 7C, 8, 9 and the
new test file are all post-freeze); the next freeze must be a NEW
directory with a NEW manifest plus full re-qualification before any
Mac deployment. Nothing was ported.

Files changed: **one new test file only** —
`backend/tests/test_9_migration_reconciliation.py` (6 tests).
No migration file, app file, or any other file was modified:
0012 is byte-identical to the frozen copy (SHA-256 `7f2384b5…dc81`,
35,501 bytes), 0013 untouched since 10:03 UTC, 0015 untouched since
10:16 UTC (both predate Task 9).

## 1. Chain proof (requirement 1)

dev/ holds exactly 15 migration files, 0001–0015, one head `0015`,
linear walk 0015→0001 with no duplicate revision and no branch
(no revision has more than one child). Exactly one 0008 exists in
the versions directory: `0008_collection_roots.py` — the two 0008s
never coexist in one versions directory. `alembic check` is clean
on the fresh install on both engines (SQLite test
`test_9_fresh_install_head`; PG check PG-A6 after the fresh
install). Per-revision purpose (read in full during Phase 0):

| rev | content |
|-----|---------|
| 0001 | base schema (audit_events, users, inventories, jobs, login_sessions, workspace, recovery_contracts, …) |
| 0002 | evidence_reviews |
| 0003 | evidence_monitoring tables |
| 0004 | reviewer role |
| 0005 | collection indexes |
| 0006 | lab_runs |
| 0007 | data_sources, collection_runs, collected_resources, resource_observations |
| 0008 | collection_roots (dev's; the Mac's 0008_incidents is NOT here) |
| 0009 | sbom_scans.finished_at |
| 0010 | G2 OSV requalification (defective correlator; one-way status reset) |
| 0011 | sbom_scans.target_sealed |
| 0012 | domain_relationships + incidents / containment_policies / hardening_recommendations / release_rebuilds + backfill; downgrade rename-archives incidents + policies (L10) |
| 0013 | vulnerability_finding_reviews + recovery_selections + incidents.finding_id + status check widened to the four L1 values; downgrade archives finding_id + 'contained' status (7B side archive) |
| 0014 | pg_destinations + pg_destination_audit + data_sources.destination_revoked |
| 0015 | incidents merge: absent / narrow / dev-full / merged shapes detected by SQLAlchemy inspector, never by version number; marker view `_0015_incidents_origin`; 7B `incidents_0015_archive` (event_id) + finding archive; 7C `incidents_0015_narrow_archive` + pre-check `_check_narrow_reversible` |

## 2. Method and engines

- SQLite script `/tmp/task9-verify.py` (162 checks, parts A–G);
  Postgres script `/tmp/task9-pg.py` (120 checks, PG-A–PG-G).
  Both drive alembic directly on disposable databases only.
- SQLite: throwaway files under `/var/tmp/task9`
  (`fresh.db`, `mac0007.db`, `mac0008.db`, `origin1.db`,
  `gaps19.db`).
- PostgreSQL 16.15: throwaway server from the apt PG16 binaries,
  initdb as user `nobody`, socket `/var/tmp/task9/pgrun`, port
  55436, trust auth; one throwaway database per section
  (`csx_task9_fresh`, `csx_task9_m7`, `csx_task9_m8`,
  `csx_task9_o1`, `csx_task9_g19`). All five dropped afterwards;
  the server was stopped and its data dir removed. FK enforcement
  on throughout (this caught two real seed errors — see §7).
- Operational seed (identical on both engines, 0007-era columns):
  2 users (collaborator/reviewer — owner is the workspace admin,
  not a stored `User.role`), 2 data sources, 1 collection run,
  2 collected resources, 1 resource observation, 1 inventory
  (payload with a depends_on relationship), 1 recovery contract,
  1 analysis, 1 evidence review, 1 evidence monitor, 2 SBOM scans
  (defective OSV `scan-def`, grype `scan-gry`), 1 SBOM component,
  1 vulnerability finding, 4 telemetry events. Every incident
  association in the probes points at a REAL seeded parent row.

## 3. Mac-0007 upgrade path (requirement 2)

Disposable DB built at 0001–0007 exactly as the Mac has it
(`alembic_version = '0007'` per Mohit's own 2026-12-01 sqlite3
run; the Mac's 0008_incidents NOT applied).

- At 0007: no `incidents` table, no `collection_roots` table, no
  marker view (SQLite C1–C4, PG-C1–C4).
- Upgrade to head 0015 on both engines. All 14 seeded operational
  tables byte-identical afterwards (values of pre-existing columns;
  0014 legitimately ADDS `data_sources.destination_revoked = 0` —
  the comparison projects onto the before-columns, as in §7 of the
  7B/7C reports).
- 0010 requalification verified on this path, both engines: the
  defective OSV scan goes to status `unknown`, `advisory_stale`
  true, `advisory_fetched_at` NULL, correction notice containing
  "G2 correction", `finding_count` 0; the grype scan is untouched;
  exactly ONE `sbom_scan.requalified_g2` audit row.
- 0012 backfill produces edges of all nine expected types
  (DERIVED_FROM, COLLECTED_FROM, PROTECTS, BACKS_UP, ASSESSES,
  EVIDENCES, MONITORS, CONTAINS, AFFECTS).
- `collection_roots` created by dev's 0008; `incidents` empty at
  head; no marker view; no side-archive tables.
- A full 14-column incident (all columns incl. `contained` status,
  `finding_id`, `event_id`) is insertable at head; a bogus status
  is rejected by the head check (IntegrityError, both engines).
- Final merged schema asserted from the actual schema (§4).

## 4. Mac-0008_incidents upgrade path (requirement 3) and actual-schema evidence (requirement 4)

Disposable DB built at 0007, then the narrow incidents table
created with **the Mac's 0008 DDL as recorded by the fix round**
(`dev/acceptance/consolidated-fix-round/evidence/worker-d-0015-matrix.py`):
`CREATE TABLE incidents (id VARCHAR(36) NOT NULL PRIMARY KEY,
event_id VARCHAR(36) NOT NULL UNIQUE REFERENCES telemetry_events(id),
status VARCHAR(16) NOT NULL, created_by VARCHAR(36) NOT NULL
REFERENCES users(id), created_at FLOAT NOT NULL, CONSTRAINT
ck_incident_status CHECK (status IN ('open', 'resolved')))` plus
the `(created_at, id)` index — then `alembic_version` stamped to
`0008`, exactly as the Mac's 0008_incidents migration would leave
it. Two real narrow incidents seeded (`inc-mac1` event `ev-m7`
open, `inc-mac2` event `ev-m7b` resolved, both with real parents).

- `_shape()` returns `'narrow'` from the ACTUAL schema, not the
  version number (SQLite D1, PG-D1). Dev's 0008 `collection_roots`
  is absent on this DB before upgrade (D3 / PG-D3).
- Upgrade to head 0015 on both engines. All operational rows
  preserved (same projection rule as §3); 0010 requalification and
  the single G2 audit row verified again on this path; backfill
  edges present.
- Narrow rows preserved with placeholder fills — correct, because
  Mac rows never had values: `('inc-mac1', 'ev-m7', 'open', 'u-m7',
  1764560100.0, '', 'medium', '', '', '{}', None, None, None, None)`
  and the matching `inc-mac2` row (D9 / PG-D9, asserted field by
  field).
- Marker view `_0015_incidents_origin` present after the transform;
  `collection_roots` created by 0015's `_ensure_collection_roots`
  (dev's 0008 is skipped by version on this path); no side-archive
  tables after a pure Mac-0008 upgrade.
- Final merged schema, inspected from the actual schema on both
  engines (SQLite B4/C15/D13, PG-B4/C14/D13):
  - 14 columns: id, source_id, kind, severity, status, title,
    message, resource_id, finding_id, details, created_by,
    created_at, resolved_at, event_id.
  - Status check = the four L1 values (`open`, `investigating`,
    `contained`, `resolved`); severity check = `low`, `medium`,
    `high`, `critical`. (On PG the checks render as
    `= ANY (ARRAY[...])`; the literals were asserted, not the SQL
    text.)
  - Four FKs: source_id → data_sources, finding_id →
    vulnerability_findings, created_by → users, event_id →
    telemetry_events. `created_by` nullable. No UNIQUE constraint
    on event_id.
  - Six merged indexes: ix_incidents_created_id,
    ix_incidents_source_id, ix_incidents_kind,
    ix_incidents_status, ix_incidents_resource_id,
    ix_incidents_created_at (plus `incidents_pkey` on PG).
  - The two Mac paths converge on the SAME final schema:
    fingerprint (columns set, constraint defs, FKs, indexes)
    identical between the Mac-0007 and Mac-0008 heads on both
    engines (SQLite D14, PG-D14).

### Column order (observed, semantically inert)

Physical column order differs by origin, as already documented
for PG in the 7C report (§4.4). Values sit in their correct
columns on every path; the app maps by name; autogenerate does
not compare order (PG-B3 diff empty; 7C pgN3 proved the same for
the restored narrow-origin DB).

- SQLite, 0012-chain path (fresh install / Mac-0007):
  `id, source_id, kind, severity, status, title, message,
  resource_id, details, created_by, created_at, resolved_at,
  finding_id, event_id` (finding_id appended by 0013, event_id
  by 0015).
- SQLite, narrow-transform path: `id, source_id, kind, severity,
  status, title, message, resource_id, finding_id, details,
  created_by, created_at, resolved_at, event_id` (_MERGED_DDL order).
- PG, 0012-chain path / fresh install: same as the SQLite
  0012-chain order above.
- PG, narrow-transform path (and after the 0015→0011→0015 cycle):
  `id, event_id, status, created_by, created_at, finding_id,
  source_id, kind, severity, title, message, resource_id,
  details, resolved_at`.

## 5. Full 0013 incident-table alteration (requirement 6)

Verified on BOTH origins, both engines.

- Origin 1 (0012-chain table, step-3 pattern re-verified here):
  at 0012, `contained` is rejected by the old check; after upgrade
  to 0013, `finding_id` exists, the check is the four L1 values,
  the pre-0013 incident survives with `finding_id` NULL, and
  `contained` inserts succeed (SQLite E1–E6, PG-E1–E6).
- Origin 2 (table that came through the merged 0015 path): two
  narrow-representable post-merge rows at head (one with
  `finding_id='f-m7'`), downgrade to 0012 (narrow table, 5
  columns; narrow archive holds all 4 rows; finding archive holds
  `inc-pm1`'s link), upgrade to 0013 (finding_id restored,
  finding archive consumed, check widened), upgrade to head —
  full rows byte-identical to the pre-downgrade snapshot, no
  archives left, marker present again (SQLite E7–E19, PG-E7–E19;
  on PG the byte comparison is per column, because of the
  column-order difference in §4).

## 6. Fresh install and downgrade/re-upgrade paths (requirements 8, 9)

- Fresh install: `alembic upgrade head` from empty to 0015 on
  both engines; `alembic check` clean; autogenerate diff empty
  (SQLite B1–B4, PG-B1–B6; also `test_9_fresh_install_head`).
  All 30 expected tables present; no marker view; no archives.
- Full cycle 0015→0011→0015 on the Mac-0008 DB, both engines:
  at 0011 the 0012 archive holds the narrow incidents table
  (4 rows), the narrow archive holds 4 rows, the finding archive
  holds `inc-pm1`'s link, the policy archive holds 2 rows;
  re-upgrade restores incidents and containment policies
  byte-identical (per column on PG), no archives left, marker
  present, backfill edges recomputed identically by rel_type
  (SQLite F1–F12, PG-F1–F12).
- Tasks 7, 7B and 7C remain passing (requirement 10): L10 file
  3 passed, 7B file 6 passed, 7C file 6 passed, pin files 44
  passed, new Task 9 file 6 passed — **65 passed / 0 failed**
  in one batch (59.86 s). `step2a-migration-chain.py` and
  `step3-migration-chain.py`: **ALL MIGRATION CHAIN CHECKS
  PASSED** (both; run with `dev/.tmp-test/` created as the
  scratch parent and removed afterwards, as in prior rounds).

## 7. Confirmed defects

**None.** No migration defect was found on either engine, so no
migration file was changed.

Two apparent failures during the work turned out to be probe
errors, and both are recorded here rather than hidden:

1. **PG `incidents_narrow_pkey` (probe error, corrected).** The
   first PG run failed 2 checks (PG-D13/D14): the Mac-0008 path's
   final table carried PK index `incidents_narrow_pkey` instead of
   `incidents_pkey`. Investigation showed the cause was the
   probe's own construction: it built the narrow table as
   `incidents_narrow` (0015's `_NARROW_DDL`) and renamed it — the
   same convention the 7B/7C tests use — and on PG a table rename
   does not rename its indexes. The fix round's evidence
   (`worker-d-0015-matrix.py`) records the Mac's actual DDL as
   creating the table AS `incidents`, so the real Mac path has
   `incidents_pkey` throughout: 0015's PG transform alters the
   table in place (never rebuilds it), and its reverse does the
   same, so no rename ever occurs on the real path. The probe
   was corrected to the Mac's DDL; the re-run passes 120/120.
   Consequence for the 7B/7C test files: their rename convention
   leaves `incidents_narrow_pkey` on PG, but none of their
   assertions touches index names, so their row/association
   conclusions stand. Task 9's new test file uses the Mac's
   direct DDL (documented in its docstring).
2. **Seed errors (probe errors, corrected).** The first PG seed
   omitted 0007 NOT NULL columns (`collection_runs.discovered`,
   etc.) and used a dangling `evidence_monitors.source_id`
   (`evsrc-m7`, no `evidence_sources` row — SQLite does not
   enforce FKs by default, PG does). Both were fixed by porting
   the SQLite seed faithfully (full 0007-era columns, PG-safe
   insert order, a real `evidence_sources` row). No migration
   change resulted.

## 8. Provisional app-gaps migrations 0016–0019 (requirement 11, read-only)

Inspected, never merged, never edited. Scratch copy of the dev/
migrations directory + the four files; chain and apply/downgrade
tested on disposable databases on BOTH engines (SQLite G1–G12,
PG-G1–G10).

- Chain: exactly one head `0019`, linear 0019→0001, 19
  revisions. Each down_revision chains cleanly onto 0015.
- 0016 (`recovery_executions` + 3 indexes): no incidents /
  archive / marker reference. Applies cleanly after dev head
  0015; table created; downgrade drops it.
- 0017 (`notifications` + 7 indexes): no incidents / archive /
  marker reference. Same result.
- 0018 (jobs: `retried_from_job_id` self-FK, `retry_count`,
  `retry_depth` + index; idempotent add, downgrade drops columns
  if present): no incidents / archive / marker reference. Same
  result.
- 0019 (five search indexes): the ONLY incidents touch in
  0016–0019 is `ix_incidents_title` on `incidents(title)` —
  an additive index, no column/constraint/archive/marker change.
  Same result.
- No file touches the incidents table's columns or constraints,
  the 0013/0015 archives, or the marker view. The four migrations
  are integration-compatible with a dev/ head-0015 database on
  both engines; the merge itself is still owed at parent level.

## 9. Remaining limitations

- **Postgres downgrade-to-`base` with an L10 archive still fails**
  (out of matrix, per GPT 2's confirmation; recorded in the
  Task 7/7B/7C reports, not re-proved here).
- **Narrow-path dev-column loss is pre-existing**: rows that
  originated narrow keep placeholder fills after a narrow round
  trip (associations + status survive; full dev values survive
  only for post-merge rows via the 7C archive). Not a Task 9
  finding — recorded in the 7C report.
- **Status-only archive rows** for incidents deleted at the lower
  revision are dropped with the archive (7B report §5).
- A lingering side-archive table shows in the autogenerate diff
  at head until it is resolved (7B/7C reports).
- PG narrow full-chain column order differs (§4); values are
  correct per column and autogenerate is empty — inert, but the
  two origins are not byte-identical at the physical level.
- Mac-side verification is still owed: this verification ran on
  the VM only (throwaway SQLite + throwaway Postgres 16.15).
  Docker-dependent recovery paths remain unqualified here, as
  before. The Mac `data_sources` enumeration from Mohit's
  2026-12-01 sqlite3 output is still partially owed (not Task 9
  scope).
- qual-r4 manifest check: 273 checked, 0 missing, 0 mismatched.
  The 6,011 "extra files" the verifier lists are pre-existing
  `.venv/` and `__pycache__` artifacts dated 2026-11-29 (the
  freeze itself), not modifications to manifest files.
- The round-3 verdict (qual-final3 PASS/ACCEPT) covers the frozen
  candidate only, NOT current dev/. The final integrated
  application (dev/ + app-gaps/ merge) still needs its own freeze
  + full independent qualification before any Mac deployment.
