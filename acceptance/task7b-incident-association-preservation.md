# Task 7B — incident association preservation across downgrade / re-upgrade

- **Date:** 2026-12-01 (~15:20–16:00 IST)
- **Tree:** `~/workspace/eri_data_collection/dev/` ONLY, under an explicit
  GPT-2 hold. No writes to `qual-r4/`, `qual-final/`, `qual-final2/`,
  `qual-final3/`, `replica/`, `app-gaps/`, or the Mac.
- **Hold (GPT 2, confirmed before any edit):** the two migration files
  below are this task's. The fix-round coordinator was told not to edit
  either while the hold is in force. Edit location is `dev/` under the
  hold (not an isolated copy).
- **Verdict on Task 7B: COMPLETE and VERIFIED** for the task's defined
  scope (non-NULL incident `finding_id` / `event_id` preserved through
  downgrade and re-upgrade on the 0015→0011 path, both engines,
  byte-identical rows, no silent loss, loud refusal when preservation
  is unsafe). No PASS/ACCEPT claim for any candidate is made here —
  only an independent qualification verdict can accept one.

## 1. Root cause (Phase 0, read-only, confirmed first-hand)

Task 7 reproduced the loss on both engines; the mechanism, read in the
migration files themselves:

- **0013** (`backend/migrations/versions/0013_step3_pages.py`,
  downgrade old lines 110–136): the downgrade remaps
  `status='contained'` → `'investigating'` and then drops the
  `finding_id` column outright (Postgres `drop_column`, SQLite batch
  recreate). Non-NULL `finding_id` values were discarded silently.
  Its comment noted the `'contained'` status itself was "not
  recoverable on re-upgrade".
- **0015** (`backend/migrations/versions/0015_incidents_merged.py`,
  downgrade old lines 389–415): on the non-narrow path with rows
  present, the downgrade drops only the `event_id` column — silently
  discarding non-NULL `event_id` values. (Empty table → drops the
  table, no loss.) On the narrow-transform path the reverse transform
  drops the `finding_id` column too (Postgres `NARROW_FILL` loop,
  SQLite explicit rebuild), again silently.
- **0012** then archives whatever remains
  (`incidents` → `incidents_0012_archive`), so by the time it runs the
  values are already gone; 0012 faithfully archives everything it
  receives and cannot recover them. L10 itself (0012→0011) was already
  complete — Task 7 verified it.

## 2. Preservation design (side archives)

A durable side archive is written by the downgrade **before** the
column is dropped, consumed by the matching upgrade to restore the
values, then dropped. The archives survive at 0011 alongside 0012's
`*_0012_archive` tables and never collide with them or with 0015's
marker view.

- `incidents_0013_archive` (id PK, finding_id NULL, status NULL):
  written by **0013's downgrade** for rows with `finding_id IS NOT
  NULL OR status = 'contained'`, before the remap; also written by
  **0015's narrow-path downgrade** (finding_id only) before the
  reverse transform. Consumed by **0013's upgrade** after the column
  is re-added and the status check widened.
- `incidents_0015_archive` (id PK, event_id NOT NULL): written by
  **0015's downgrade** (non-narrow path, rows present) before the
  `event_id` drop. Consumed by **0015's upgrade** (dev-full path)
  after the column is re-added.

Semantics, each enforced in code:

1. **Restore only where the parent still exists.** `finding_id` is
   restored only if a `vulnerability_findings` row with that id exists
   and the live value is still NULL; `event_id` likewise against
   `telemetry_events`. No parent is ever invented, no live value is
   ever overwritten. (This matters in practice: `delete_source`
   deletes a source's findings and telemetry events, and rescan deletes
   and recreates a scan's findings with new ids — both legitimately
   orphan live associations. Verified by grep over `backend/app`.)
2. **Never silently discard.** Rows that cannot be restored stay in
   the archive table with a loud printed `WARNING (Task 7B)` naming
   the incident ids and values and the remediation; the table is left
   in place and is dropped only once fully consumed. Fully consumed
   rows are deleted from the archive as they are restored, so the
   table at head holds exactly the unrestored rows.
3. **Refuse the downgrade loudly.** If a side archive already exists
   when a downgrade would write it, the downgrade raises
   `RuntimeError` ("refusing downgrade: … already exists with
   unrestored … links … inspect the table, resolve … by hand, then
   drop the table and retry") and the transaction rolls back with the
   data intact. This can only happen when a previous cycle left
   unrestored rows behind (see 2); in the normal flow the archive is
   absent at downgrade time. Any DB error during the archive write
   fails the same way (exception propagates, rollback).
4. **Status is preserved, not just the links.** The original
   `'contained'` status is archived alongside `finding_id` and restored
   on re-upgrade — precisely: only rows the downgrade remapped
   (archived `'contained'`, live `'investigating'`) get their original
   status back, so a status changed deliberately while at the lower
   version is never clobbered. The live table is still remapped at the
   lower version (the old check at 0012 forbids `'contained'`), so all
   lower-version observable behaviour is unchanged.
5. **No foreign keys on the archives** (deliberate): an archive must
   hold values whose parent row is gone, and it must survive 0012
   renaming the incidents table aside while the chain sits at 0011.
   Validity is enforced by the restore logic (EXISTS guards), not by
   DB constraints.
6. **Idempotent across cycles.** Each downgrade writes the archive
   from the current live values; each upgrade consumes and drops it.
   Partial cycles compose (verified: 0015→0013→0015, and three full
   cycles byte-identical on both engines).
7. **Narrow path keeps its fail-closed behaviour.** The reverse
   transform still fails (transaction rolls back) on rows violating
   the narrow constraints (e.g. status `'contained'`, NULL `event_id`);
   the finding archive is written before the reverse in the same
   transaction, so a failed reverse leaves no partial archive. 0013's
   downgrade skips the archive entirely when the `finding_id` column
   is absent (narrow table), so an archive written by 0015 in the
   same chain is never clobbered or refused downstream.
8. **0012's L10 mechanism is untouched** (byte-identical to
   `qual-final3/`, SHA-256 `7f2384b5…dc81`); the Task 7 test file is
   untouched and still passes (3/3).

## 3. Files changed (this task only)

| File | Change |
|---|---|
| `dev/backend/migrations/versions/0013_step3_pages.py` (266 lines) | Docstring: Task 7B note. New: `FINDING_ARCHIVE` constant (line 51), `_write_finding_archive` (54), `_restore_finding_archive` (90). Downgrade (230): archives before the remap, guarded by `has_finding` (251). Upgrade (149): restores after the column add + check widening (227). No other behaviour changed: the live table is still remapped, the column is still dropped, the two Step 3 tables are still dropped. |
| `dev/backend/migrations/versions/0015_incidents_merged.py` (552 lines) | Docstring: Task 7B paragraph. New: `EVENT_ARCHIVE` / `FINDING_ARCHIVE` constants (116–117), `_write_event_archive` (333), `_restore_event_archive` (362), `_write_finding_archive_0013` (405). Downgrade (520): narrow path archives finding_id before the reverse (529); non-narrow path archives event_id before the column drop (540). Upgrade (458): dev-full path restores the event archive (475). Narrow-transform reverse, marker logic, `collection_roots` handling, and the empty-table drop are unchanged. |
| `dev/backend/tests/test_7b_incident_association_preservation.py` (541 lines, new) | 6 tests (see §4.1). Seeds REAL parent rows for every association; the only dangling seeds are in the dedicated dangling test, which proves the unrestorable path. |
| `dev/acceptance/task7b-incident-association-preservation.md` | This report (new file). |

No authorization, recovery, UI, r4 migration, or unrelated file was
touched. No other worker's file was touched. The step2a/step3 chain
logs (`acceptance/step2a/step3-migration-chain.log`) were rewritten by
running the scripts, as in prior rounds. Two test bugs found and fixed
during this task (both caught by the tests, not by review): SQLite
rejects a table alias on a `DELETE` target (`near "a": syntax error` —
all 6 tests failed until the DELETEs were rewritten without aliases),
and the narrow-path test needed `ALTER TABLE incidents_narrow RENAME
TO incidents` after creating the narrow table (the DDL names the table
`incidents_narrow`, as in 0015).

## 4. Verification (disposable databases only)

Own TMPDIR `/var/tmp/task7b`; venv python `dev/.venv/bin/python`
(sqlalchemy 2.1.9, alembic 1.20.1, psycopg 3.3.6, sqlite 3.45.1).
No shared dev runtime DB, no other track's DB. Full backend suite NOT
run (per the brief — another track's regression batch may be running).

### 4.1 SQLite — new test file: 6 passed

`TMPDIR=/var/tmp/task7b .venv/bin/python -m pytest
backend/tests/test_7b_incident_association_preservation.py
-p no:cacheprovider -v` → **6 passed in 8.65 s**
(log `/var/tmp/task7b/pytest-7b-l10.log` for the combined re-run:
9 passed in 12.88 s).

- `test_7b_sqlite_0015_roundtrip_72_checks` — PASSED. The Task 7
  72-check set (case A 36 + case B 36), all green. Case B seeds
  inc-both (`finding_id='f-7b1'`, `event_id='ev-7b1'`,
  status `'contained'`), inc-finding (`'f-7b2'`, NULL),
  inc-event (NULL, `'ev-7b2'`), inc-neither (NULL, NULL) plus 2
  policies; the restored rows are byte-identical to the ORIGINAL
  snapshot (ids, FKs, JSON, timestamps, both links, `'contained'`).
  Pre-7B this failed on the archive column-set checks and the
  restored-links checks; now 72/72.
- `test_7b_side_archives_visible_at_0011` — PASSED. At 0011:
  `incidents_0013_archive` =
  `[('inc-both','f-7b1','contained'), ('inc-finding','f-7b2','investigating')]`,
  `incidents_0015_archive` =
  `[('inc-both','ev-7b1'), ('inc-event','ev-7b2')]`; both tables gone
  after re-upgrade; per-incident links asserted individually.
- `test_7b_three_cycles_byte_identical` — PASSED. Three consecutive
  0015→0011→0015 cycles; final rows byte-identical to the seed
  snapshot; no archive tables left; no duplicates.
- `test_7b_partial_cycle_0015_to_0013_and_back` — PASSED. 0015→0013:
  `event_id` column gone (archived), `finding_id` still live;
  re-upgrade to 0015 restores byte-identical rows.
- `test_7b_dangling_parent_kept_and_warned` — PASSED. inc-good
  (`'f-7b1'`/`'ev-7b1'`, real parents) restored; inc-dangling
  (`'f-gone'`/`'ev-gone'`, no parents) comes back NULL/NULL with the
  `WARNING (Task 7B)` printed naming both values; both archives
  retained with the dangling rows; a later downgrade raises
  `RuntimeError` matching "refusing downgrade" and the version stays
  0015.
- `test_7b_narrow_path_finding_preserved` — PASSED. Narrow-origin DB:
  inc-n1 keeps `event_id='ev-7b1'`; inc-n2 keeps
  `finding_id='f-7b1'` and `event_id='ev-7b2'` through the
  downgrade/reverse/re-upgrade/transform. (Its title is refilled to
  `''` — see limitation 1 in §6.)

### 4.2 SQLite — regressions

- L10 test file: **3 passed in 4.13 s** (combined re-run with the 7B
  file: 9 passed).
- Migration-pin files (`test_evidence_monitoring_migration.py`,
  `test_evidence_review_migration.py`, `test_workspace_backup.py`):
  **44 passed in 33.50 s** (log `/var/tmp/task7b/pytest-pins.log`).
- `acceptance/step2a-migration-chain.py`: **ALL MIGRATION CHAIN
  CHECKS PASSED** (fresh install head 0015, autogenerate diff empty).
- `acceptance/step3-migration-chain.py`: **ALL MIGRATION CHAIN
  CHECKS PASSED** (fresh install head 0015, autogenerate diff empty;
  step 3a still asserts the `contained`→`investigating` remap at
  0012 — the lower-version behaviour is unchanged, as designed).
  `dev/.tmp-test/` was created as the scripts' scratch parent and
  removed afterwards, as in prior rounds.

### 4.3 PostgreSQL 16.15 — 89 checks, 0 failures

Script `/tmp/task7b-pg.py` (log `/var/tmp/task7b/pg-verify.log`,
exit 0). Throwaway server from the apt PostgreSQL 16 binaries,
initdb as user `nobody`, socket `/var/tmp/task7b/pgrun`, port 55434,
trust auth, throwaway DB `csx_task7b`; DB dropped, server stopped,
data dir removed afterwards. FK enforcement on throughout.

- **pgA-0012: 34/34 PASS** — 0012→0011→0012, full-row byte-identical.
- **pgB-0015: 45/45 PASS** — 0015→0011→0015, association matrix +
  `'contained'`: restored rows byte-identical to the original
  snapshot; side-archive contents at 0011 asserted
  (finding `[('inc-both','f-7b1','contained'),
  ('inc-finding','f-7b2','investigating')]`, event
  `[('inc-both','ev-7b1'), ('inc-event','ev-7b2')]`);
  per-incident link/status assertions (inc-both both links +
  `'contained'`; inc-finding / inc-event single links; inc-neither
  NULL/NULL); archives gone after restore; indexes intact; siblings
  empty. The restore `UPDATE … FROM …` with the parent-existence
  guard runs under real FK enforcement — no violation.
- **pgC-cycles: 10/10 PASS** — three consecutive 0015→0011→0015
  cycles, rows byte-identical, no archive tables left.
- **TOTAL: 89 checks, 0 failures.**

### 4.4 Fresh install

Covered by both chain scripts (step 1 in each): empty DB → head
0015, autogenerate diff empty — **PASS** on both
(`step2a/step3-migration-chain.log`).

### 4.5 Frozen candidates — intact

`qual-r4/` verified **273 checked, 0 missing, 0 mismatched**
(`qual-r4-work/verify_manifest.py`; the only `EXTRA` lines are
`__pycache__` artifacts). `qual-final3/`'s 0012 migration is
byte-identical to dev/'s (SHA-256 `7f2384b5…dc81`); its 0013/0015
differ from dev/'s only by this task's change (see §5).

## 5. Divergence note

`dev/` now differs further from frozen `qual-final3`: 0013 and 0015
carry this task's preservation change, plus the new test file (the
Task 7 test addition was already there). The next freeze must be a
new directory with a new manifest + full re-qualification (already
recorded in MEMORY). The hold lifts when this report lands and GPT 2
verifies it.

## 6. Remaining limitations (recorded, not fixed)

1. **Narrow-path dev-column loss (reproduced, pre-existing).**
   On a narrow-origin database, a 0015→0011→0015 cycle preserves the
   row, its associations and its status, but dev-only column contents
   (kind/title/message/details/source_id/resource_id/severity/
   resolved_at) of rows created AFTER the merge are dropped by the
   reverse transform and refilled with placeholders on re-transform
   (test asserts `title == ''` after the round trip). This is 0015's
   existing reverse-transform behaviour, not the association loss
   this task fixes; redesigning the transform was out of scope (the
   brief requires the narrow path to keep its fail-closed behaviour).
2. **Status-only archive rows for incidents deleted at the lower
   version** are dropped with the archive (they carry no association
   value; the incident they belonged to is gone). Association values
   themselves are never dropped while their incident exists.
3. **A lingering side-archive table** (unrestorable rows, §2.2) shows
   up in an autogenerate diff at head until the operator resolves it
   — by design: it IS unrestored data, and the warning names the
   table and the remediation. Fresh-install diff is empty.
4. **Dangling-parent case is SQLite-only in tests**: Postgres FK
   enforcement makes a dangling seed un-insertable, so the
   keep-and-warn path is exercised on SQLite only. The Postgres
   restore uses the identical code path and the same EXISTS guard,
   verified by the restorable cases.
5. **No full backend suite run** (per the brief — another track's
   regression batch may be running). Coverage run instead: 7B file
   (6) + L10 (3) + pins (44) + both chain scripts + Postgres script
   (89).
6. **0015 narrow reverse still fails closed on `'contained'` rows**
   (pre-existing); **Postgres downgrade to `base` with an L10 archive
   still fails** (Task 7 limitation 1, out of the required matrix).
   Both unchanged by this task.
