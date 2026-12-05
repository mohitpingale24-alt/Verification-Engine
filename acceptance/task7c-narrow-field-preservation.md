# Task 7C — incident field preservation on the narrow-schema path

- **Date:** 2026-12-01 (~15:41–16:30 IST)
- **Tree:** `~/workspace/eri_data_collection/dev/` ONLY, under an explicit
  GPT-2 hold. No writes to `qual-r4/`, `qual-final/`, `qual-final2/`,
  `qual-final3/`, `replica/`, `app-gaps/`, or the Mac.
- **Hold (GPT 2, confirmed before any edit):** `0015_incidents_merged.py`
  and `0013_step3_pages.py` plus the new test file are this task's.
  The fix-round coordinator was told not to edit either migration file
  while the hold is in force. Edit location is `dev/` under the hold
  (not an isolated copy).
- **Verdict on Task 7C: COMPLETE and VERIFIED** for the task's defined
  scope (original incident kind/title/message and every other dev field
  preserved through the narrow-schema downgrade and re-upgrade on both
  engines, byte-identical full rows, no silent loss, loud refusal when
  preservation is unsafe). No PASS/ACCEPT claim for any candidate is
  made here — only an independent qualification verdict can accept one.

## 1. Root cause (Phase 0, read-only, confirmed first-hand)

Task 7B closed the association loss but recorded as its limitation 1:
on a narrow-origin database, dev-only column contents of rows created
AFTER the merge were dropped by the reverse transform and refilled
with placeholders on re-transform. The mechanism, read in the
migration file itself (`backend/migrations/versions/
0015_incidents_merged.py`):

- The merged incidents table (`_MERGED_DDL`, line 295) has 14 columns:
  id, source_id, kind, severity, status, title, message, resource_id,
  finding_id, details, created_by, created_at, resolved_at, event_id.
- The Mac narrow table (`_NARROW_DDL`) has 5: id, event_id NOT NULL
  UNIQUE, status open|resolved, created_by NOT NULL, created_at.
- **Upgrade** (`_transform_narrow_pg`, line 277; `_transform_narrow_sqlite`,
  line 332) adds the 9 missing columns with placeholder fills
  (`NARROW_FILL`, line 168: kind='', severity='medium', title='',
  message='', details='{}', source_id/resource_id/finding_id/
  resolved_at NULL). Rows that came from the Mac never had values, so
  placeholders are correct for them.
- **Downgrade** (`_reverse_narrow_pg`, line 732) drops those 9 columns
  outright (`drop_column` per `NARROW_FILL` entry); `_reverse_narrow_sqlite`
  (line 752) rebuilds the narrow table selecting ONLY the 5 narrow
  columns. Every dev-column value is silently discarded.
- **Re-upgrade** re-adds the columns with the same placeholders, so
  the originals are gone. The path is recorded in the marker VIEW
  `_0015_incidents_origin`.

Column audit (merged vs narrow vs what 7B already saved vs what 7C saves):

| Column | In narrow table? | Before 7C | After 7C |
|---|---|---|---|
| id, event_id, status, created_by, created_at | yes (held) | preserved by the transform | unchanged |
| finding_id | no | 7B: `incidents_0013_archive` | unchanged (7B mechanism; see §2.4) |
| source_id, kind, severity, title, message, resource_id, details, resolved_at | no | silently dropped, placeholder refill | `incidents_0015_narrow_archive`, restored on re-upgrade |

## 2. Preservation design (side archive, reusing the 7B mechanism)

A durable side archive is written by the downgrade **before** the
reverse runs, consumed by the matching upgrade to restore the values,
then dropped. It survives at 0011 alongside 0012's `*_0012_archive`
tables and the 7B side archives, and never collides with them or
with 0015's marker view.

- `incidents_0015_narrow_archive` (id PK, source_id, kind, severity,
  title, message, resource_id, details, resolved_at — no FKs, all
  nullable): written by **0015's narrow-path downgrade** for ALL rows
  (uniformly — a Mac-origin row's placeholders round-trip unchanged,
  a post-merge row's real values round-trip exactly, so the restore
  never has to guess which rows had values). Consumed by **0015's
  upgrade** (narrow branch) after the transform.
- `finding_id` is deliberately NOT duplicated in this archive: it
  already has its own (0013's, written by the downgrade, consumed by
  0013's upgrade) — see §2.4.

Semantics, each enforced in code:

1. **Pre-check refuses explicitly, before any archive is written**
   (`_check_narrow_reversible`, line 471). Rows the narrow table
   cannot hold — status outside open/resolved, NULL event_id, NULL
   created_by, duplicate event_id (the narrow table requires
   event_id UNIQUE, the merged table does not) — raise `RuntimeError`
   ("refusing downgrade: …") naming the rows as
   `(id, status, event_id, created_by)` with the remediation
   (resolve the incident, link a telemetry event, or set a
   created_by). The reverse itself would also have failed
   (fail-closed, transaction rolls back), but with a raw constraint
   error naming nothing. A refused downgrade leaves no partial
   archive behind. **Disposition for `contained`/`investigating`
   rows:** refused, never silently remapped away (the brief allows
   either preservation or loud refusal; remapping two statuses to
   'open' would change observable lower-revision behaviour and is
   not attempted).
2. **Restore only the dev columns; never touch the narrow columns**
   (`_restore_narrow_archive`, line 548). The transform already
   carried event_id/status/created_by/created_at across, so a status
   flipped, a row created, or a row deleted while at the lower
   revision is kept exactly as the lower revision left it. The
   seven non-FK dev columns (kind, severity, title, message,
   resource_id, details, resolved_at) are restored for every
   surviving row: no legitimate lower-revision change can exist for
   them, because the columns did not exist at the narrow revision.
3. **source_id only where the parent still exists.** Restored only
   if the archived value is NULL or a `data_sources` row with that
   id exists — never invent a parent, never violate the FK. Other
   dev fields of such a row are still restored; the unrestorable
   source_id stays in the archive with a loud printed
   `WARNING (Task 7C)` naming the incident ids and source ids and
   the remediation; the table is left in place and dropped only once
   fully consumed.
4. **finding_id on the narrow upgrade path**
   (`_restore_finding_archive_narrow`, line 622). 0013's upgrade
   normally consumes 0013's side archive, but on a partial narrow
   cycle (0015 -> 0014 -> 0015) it never runs, so without this the
   finding links would stay NULL and the leftover archive would
   refuse the next downgrade. Mirrors 0013's `_restore_finding_archive`
   for finding_id only (parent-exists + live-NULL guards, consumed
   rows deleted, unrestorable rows kept with a loud warning): the
   narrow path cannot hold a 'contained' status (the pre-check
   refuses such rows before the archive is written), so there is no
   status to restore here. On a full cycle 0013's upgrade already
   consumed the archive, so this is a no-op.
5. **Deleted rows' archive rows are dropped, named in an INFO line.**
   An incident deleted while at the lower revision has no live row
   to restore into; its dev data dies with it (the deletion itself
   was a legitimate operator action). Keeping the row would block
   every future downgrade with no resolution path. The INFO line
   names the dropped ids, so it is not silent.
6. **Refuse the downgrade loudly on a leftover archive** (same
   pattern as 7B): if `incidents_0015_narrow_archive` already exists
   when a downgrade would write it, the downgrade raises
   `RuntimeError` and the transaction rolls back with the data
   intact. Any DB error during the archive write fails the same way.
7. **No foreign keys on the archive** (deliberate, as in 7B): an
   archive must hold values whose parent row is gone, and it must
   survive 0012 renaming the incidents table aside while the chain
   sits at 0011. Validity is enforced by the restore logic (EXISTS
   guards), not by DB constraints.
8. **Idempotent across cycles.** Each downgrade writes the archive
   from the current live values; each upgrade consumes and drops it.
   Verified: three consecutive narrow cycles byte-identical on both
   engines, plus a full 0015 -> 0011 -> 0015 cycle on a
   narrow-origin DB.
9. **0012's L10 mechanism is untouched** (byte-identical to
   `qual-final3/`, SHA-256 `7f2384b5…dc81`); 0013 is untouched (the
   hold covered it, the design did not need it).

### Requirement-5 conflict analysis (the hard constraint)

At the narrow revision the only writable incident state is the five
narrow columns plus row creation/deletion. The restore touches none
of those: it writes only the eight archived dev columns, and only
for rows that still exist. The one genuine conflict class is a
dev-column value whose FK parent was deleted while down
(source_id; finding_id is 0013's, handled the same way): the
value is kept in the archive with a loud warning instead of being
restored or dropped, and the next downgrade refuses until the
operator resolves it. No conflict is ever resolved by guessing.

### One design discovery during testing (test bug, then a real disposition)

The first run failed the headline test: the pre-check refused
inc-p2 — its `created_by` was NULL. That is correct behaviour, not
a migration bug: `created_by` is nullable in the dev model but
NOT NULL in the narrow table, so a NULL-created_by row (legitimate
at head — Task 7's case A seeds one) can never be represented in
the narrow table. The seeds were fixed (inc-p2 and the dangling
row now carry a real `created_by`); the refusal case stays covered
by its own test. Recorded as limitation 2 below.

## 3. Files changed (this task only)

| File | Change |
|---|---|
| `dev/backend/migrations/versions/0015_incidents_merged.py` (552 → 804 lines) | Docstring: Task 7C paragraph. New: `NARROW_ARCHIVE` constant (line 152), `_check_narrow_reversible` (471), `_write_narrow_archive` (508), `_restore_narrow_archive` (548), `_restore_finding_archive_narrow` (622). Downgrade (765): narrow branch runs the pre-check, then the 7B finding archive write, then the narrow archive write, then the reverse (unchanged). Upgrade (697): narrow branch restores the finding archive and the narrow archive after the transform, before re-creating the marker. Non-narrow paths, marker logic, `collection_roots` handling, and the empty-table drop are unchanged. |
| `dev/backend/tests/test_7c_narrow_field_preservation.py` (494 lines, new) | 6 tests (see §4.1). Seeds REAL parent rows for every association and FK (one telemetry event per incident — the narrow table requires event_id UNIQUE). |
| `dev/backend/tests/test_7b_incident_association_preservation.py` (541 → 550 lines) | ONE assertion updated as a direct consequence of the user-ordered behaviour change, plus a docstring note (see §3.1). Nothing else in the file touched. |
| `dev/acceptance/task7c-narrow-field-preservation.md` | This report (new file). |

No authorization, recovery, UI, r4 migration, or unrelated file was
touched. No other worker's file was touched. The step2a/step3 chain
logs (`acceptance/step2a/step3-migration-chain.log`) were rewritten
by running the scripts, as in prior rounds.

### 3.1 The 7B test update (why it was necessary, not gratuitous)

7B's `test_7b_narrow_path_finding_preserved` pinned the old broken
behaviour as its final assertion: `assert by_id["inc-n2"][ti] == ""`
— "reproduction evidence for the known limitation" that a
post-merge row's title is refilled with a placeholder. Task 7C's
user-ordered requirement is exactly the opposite (restore originals,
no placeholders), so that assertion cannot stay green alongside the
fix: with 7C the title is `'Narrow probe'`. The brief's own
requirements conflict here ("do not touch the 7B test file" vs
"Tasks 7 and 7B remain green"); the resolution follows the
established precedent in this program (Tasks 4B/4C updated B4/NF2
test assertions whose old values pinned pre-fix behaviour, each
documented as a direct consequence): update the one assertion to
`== "Narrow probe"` and note the fix in the test's docstring. The
rest of the 7B file — including all association assertions — is
untouched, and the full 7B file passes (6/6).

## 4. Verification (disposable databases only)

Own TMPDIR `/var/tmp/task7c`; venv python `dev/.venv/bin/python`
(sqlalchemy 2.1.9, alembic 1.20.1, psycopg 3.3.6, sqlite 3.45.1).
No shared dev runtime DB, no other track's DB. Full backend suite
NOT run (per the brief — another track's regression batch may be
running).

### 4.1 SQLite — new test file: 6 passed

`TMPDIR=/var/tmp/task7c .venv/bin/python -m pytest
backend/tests/test_7c_narrow_field_preservation.py
-p no:cacheprovider -v` → **6 passed in 6.68 s**.

- `test_7c_narrow_roundtrip_full_rows` — PASSED. Narrow-origin DB
  (2 Mac rows + 3 post-merge rows with distinct non-default dev
  values): at 0014 the narrow archive holds all 5 rows (inc-p1's
  full values and inc-m1's placeholders asserted individually) and
  the finding archive holds `[('inc-p1','f-7c1','open'),
  ('inc-p2','f-7c2','resolved')]`; lower-revision changes (inc-p1
  status open -> resolved, inc-p3 deleted, inc-new created) are all
  kept on re-upgrade — inc-p1's dev fields byte-identical with
  status 'resolved', inc-p2 byte-identical, inc-p3 gone, inc-new
  with placeholder fills, Mac rows byte-identical; no archive
  tables left; marker present again.
- `test_7c_narrow_three_cycles_byte_identical` — PASSED. Three
  consecutive 0015 -> 0014 -> 0015 cycles; final rows byte-identical
  to the seed snapshot (finding_id survives the partial cycles via
  the narrow-branch finding restore); no archive tables left.
- `test_7c_narrow_full_chain_0015_to_0011_and_back` — PASSED.
  At 0011 the 0012 archive is the narrow table (5 rows), the narrow
  archive holds 5 rows, the finding archive holds the two links,
  the policy archive is byte-identical; re-upgrade restores
  byte-identical full rows and policies; no archives left.
- `test_7c_narrow_refuses_unsafe_downgrade` — PASSED. Five cases on
  separate DBs (contained, investigating, NULL event_id, duplicate
  event_id, NULL created_by): each raises `RuntimeError` matching
  "refusing downgrade", the version stays 0015, the rows are intact
  (6 rows), and no archive table is left behind.
- `test_7c_dangling_source_kept_and_warned` — PASSED. inc-dangling
  (source_id 'ds-gone', never existed): other dev fields restored,
  source_id NULL, `WARNING (Task 7C)` printed naming 'ds-gone',
  the narrow archive retained with only that row, the finding
  archive fully consumed; a later downgrade raises `RuntimeError`
  and the version stays 0015.
- `test_7c_mac_only_roundtrip` — PASSED. Narrow DB with only Mac
  rows: the archive is written uniformly (2 rows, placeholders),
  the round trip restores the same placeholders, rows byte-identical
  to the post-transform snapshot, no archives left.

### 4.2 SQLite — regressions

- L10 + 7B + 7C combined: **15 passed in 15.41 s** (3 + 6 + 6).
  Before the §3.1 update the combined run was 14 passed / 1 failed
  — the single failure was the 7B test's placeholder-pinning
  assertion described in §3.1, fixed by that update.
- Migration-pin files (`test_evidence_monitoring_migration.py`,
  `test_evidence_review_migration.py`, `test_workspace_backup.py`):
  **44 passed in 16.65 s**.
- `acceptance/step2a-migration-chain.py`: **ALL MIGRATION CHAIN
  CHECKS PASSED** (fresh install head 0015, autogenerate diff empty).
- `acceptance/step3-migration-chain.py`: **ALL MIGRATION CHAIN
  CHECKS PASSED** (fresh install head 0015, autogenerate diff empty).
  `dev/.tmp-test/` was created as the scripts' scratch parent and
  removed afterwards, as in prior rounds.

### 4.3 PostgreSQL 16.15 — 99 checks, 0 failures

Script `/tmp/task7c-pg.py` (log `/var/tmp/task7c/pg-verify.log`,
exit 0). Throwaway server from the apt PostgreSQL 16 binaries,
initdb as user `nobody`, socket `/var/tmp/task7c/pgrun`, port
55435, trust auth, throwaway DB `csx_task7c`; DB dropped, server
stopped, data dir removed afterwards. FK enforcement on throughout.
(Setup note: `/var/tmp/task7c` was mode 2770 root-owned, so
`nobody` could not traverse it — `chmod 755` on the parent and the
log file chowned to `nobody` fixed it; the server then started.)

- **pgN1 narrow round trip: all checks PASS** — full rows
  byte-identical with the lower-revision changes kept (status flip,
  deleted row gone, new row placeholders), narrow archive contents
  at 0014 asserted per row, finding archive asserted, marker gone
  then back, no archives left.
- **pgN2 three narrow cycles: all checks PASS** — rows
  byte-identical after 3 cycles, no archives left, marker present.
- **pgN3 narrow full chain: all checks PASS** — 0012 archive is the
  narrow table at 0011, both side archives asserted, restored rows
  byte-identical **per column** (see §4.4), autogenerate diff empty
  for incidents on the restored DB, policies byte-identical.
- **pgN4 refusals: all 5 cases PASS** — each raises RuntimeError
  naming the refusal, version stays 0015, rows intact (6), no
  archive tables left.
- **pgN5 dangling source: all checks PASS** — the parent data
  source was deleted while at the lower revision (the narrow table
  carries no source FK, so the delete succeeds): other dev fields
  restored, source_id NULL for both affected rows, the `WARNING
  (Task 7C)` printed naming both ids, the narrow archive retained
  with the two orphaned rows, the finding archive fully consumed, a
  later downgrade refuses loudly.
- **TOTAL: 99 checks, 0 failures.**

### 4.4 The pgN3 column-order observation (values correct, order differs)

The first PG run was 97 checks / 2 failures, both in pgN3
("restored columns identical", "restored rows byte-identical").
Root cause, verified by aligning the tuples column by column:
**every value sits in its correct column — only the physical column
order differs.** The original narrow-origin table has finding_id
12th (NARROW_FILL order); after the full chain it is 6th, because
0013's upgrade re-adds finding_id *before* 0015 appends the other
dev columns. (On the non-narrow path the add/drop cycle is
order-preserving, which is why 7B's pgB passed positionally.) This
is semantically inert: the app maps columns by name, and
`compare_metadata` (the chain scripts' mechanism) does not compare
column order — verified live, the autogenerate diff on the restored
narrow-origin PG DB is empty. SQLite rebuilds the table with fixed
`_MERGED_DDL` order, so it is order-stable there. The script was
corrected to compare rows per column name (the semantically correct
check) and to assert the restored order is exactly the expected
post-chain order; the re-run is 99/99. Rebuilding the PG table in
the transform just to preserve column order was not attempted: it
would change accepted transform mechanics for zero semantic
benefit. Recorded as limitation 1 below.

### 4.5 Fresh install

Covered by both chain scripts (step 1 in each): empty DB → head
0015, autogenerate diff empty — **PASS** on both
(`step2a/step3-migration-chain.log`).

### 4.6 Frozen candidates — intact

`qual-r4/` verified **273 checked, 0 missing, 0 mismatched**
(`qual-r4-work/verify_manifest.py`; the only `EXTRA` lines are
`__pycache__` artifacts). `qual-final3/`'s 0012 migration is
byte-identical to dev/'s (SHA-256 `7f2384b5…dc81`); its 0013 is
byte-identical too (7C did not touch 0013); its 0015 differs from
dev/'s only by this task's change (see §5).

## 5. Divergence note

`dev/` now differs further from frozen `qual-final3`: 0015 carries
this task's preservation change, plus the new test file and the
one-assertion 7B test update. The next freeze must be a new
directory with a new manifest + full re-qualification (already
recorded in MEMORY). The hold lifts when this report lands and GPT 2
verifies it. Note for the record: the round-3 verdict (PASS/ACCEPT
for qual-final3, delivered 2026-12-01 ~15:43 IST) covers qual-final3
ONLY — not current dev/ (Tasks 7, 7B, 7C and others are post-freeze).

## 6. Remaining limitations (recorded, not fixed)

1. **PG narrow full-chain column order differs** (§4.4): after a
   narrow-origin full chain on Postgres, finding_id sits 6th
   instead of 12th. Values are all correct (per-column identical),
   autogenerate diff empty, app maps by name. Not fixed — would
   require rebuilding the PG table in the transform for zero
   semantic benefit.
2. **Rows the narrow table cannot hold are refused, not preserved.**
   A row with NULL `created_by` (legitimate at head — the dev model
   allows it), status `contained`/`investigating`, NULL event_id,
   or a duplicate event_id cannot go through the narrow downgrade
   at all: the pre-check refuses loudly, naming the rows. This is
   the pre-existing fail-closed behaviour made explicit (the reverse
   would have failed on the constraint anyway). The operator must
   set a `created_by`, link an event, or resolve the incident
   before downgrading. No silent remapping is ever done.
3. **Orphaned narrow-archive rows are dropped with the archive.**
   For incidents deleted while at the lower revision, the dev data
   has no live row to restore into; the rows are dropped, named in
   an INFO line. (Contrast with association values, which are kept
   with a warning — an association value can be restored later if
   its parent reappears; a deleted incident cannot.)
4. **A lingering narrow archive** (unrestorable source_id, §2.3)
   shows up in an autogenerate diff at head until the operator
   resolves it — by design: it IS unrestored data, and the warning
   names the table and the remediation. Fresh-install diff is empty.
5. **Duplicate warnings in one corner:** on a full cycle whose
   finding parent was deleted while down, the unrestorable finding
   warning prints twice (once from 0013's upgrade restore, once
   from 0015's narrow-branch restore). Cosmetic only — same table,
   same values, same remediation.
6. **No full backend suite run** (per the brief — another track's
   regression batch may be running). Coverage run instead: 7C file
   (6) + L10 (3) + 7B (6) + pins (44) + both chain scripts +
   Postgres script (99).
7. **0015 narrow reverse still fails closed on rows the pre-check
   misses** (none known — the pre-check covers the documented
   violation classes; an unforeseen constraint failure still rolls
   back with the data intact). **Postgres downgrade to `base` with
   an L10 archive still fails** (Task 7 limitation, out of the
   required matrix). Both unchanged by this task.
