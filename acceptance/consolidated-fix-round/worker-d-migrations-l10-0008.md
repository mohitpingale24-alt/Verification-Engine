# Worker D — Migrations: L10 containment_policies + 0008 schema-merge (0015)

- **Worker:** D (migrations)
- **Date:** 2026-12-01 (~12:05–12:30 IST)
- **Tree:** `~/workspace/eri_data_collection/dev/` ONLY. No writes to
  `qual-r4/`, `qual-final/`, `qual-final2/`, `replica/`, or the Mac.
  No acceptance declared.
- **Head after this work:** **0015** (was 0014).
- **Verdict basis for L10:** `acceptance/FINAL-VERDICT-integrated-r2-2026-12-01.md`
  **§7 item 4** ("L10 — archive `containment_policies` on 0012→0011 with the
  same rename-archive + restore-on-upgrade pattern proven for incidents, +
  test"), evidence **§3.4** (reproduced exactly: incidents archived/restored
  correctly, containment_policies row LOST; BLOCKING because the rows are
  operator-created and non-derivable and the handover warning is docs-only
  with no runtime guard). The earlier "archive OR refuse" choice is decided
  in favour of archive; refuse was NOT implemented.

## Per-item status

| # | Item | Status |
|---|---|---|
| 1 | L10 — `containment_policies` rename-archive on 0012→0011 (+ restore on upgrade, + test) | **DONE** (archive, per verdict §7 item 4) |
| 2 | Migration graph — linear 0001→0015, single head, no branches; `alembic check` clean; autogenerate empty | **DONE** |
| 3 | Step verification — fresh install to head; step upgrades 0007→…→0015; downgrades 0015→0014→0013→0012→0011; re-upgrade to head; `step3-migration-chain.py` ALL PASSED | **DONE** |
| 4 | 0008 reconciliation + 0015 schema-merge supporting BOTH Mac DB states | **DONE in dev/** (see §5 for the mandatory wording) |
| 5 | 0013 tolerance fix (alter skips when `incidents` absent) + explicit 0013-against-merged-table case | **DONE** |
| 6 | 0012 tolerance fix (skip creation when `incidents` pre-exists — required for path (b)) | **DONE** |
| 7 | Migration test re-runs (L10 file + chain + neighbours) | **DONE** (see §7; 3 pin-file failures are Worker A's 0014→0015 pins, not regressions) |
| 8 | Postgres coverage of the 0015 matrix | **DONE** (throwaway DBs, dropped afterwards) |

## 1. L10 — `containment_policies` archived like `incidents` (DONE)

**Choice:** archive (verdict §7 item 4 settles it; the "archive OR refuse"
choice in the addendum is decided for archive). Downgrade 0012→0011 renames
`containment_policies` → `containment_policies_0012_archive` instead of
dropping it; upgrade renames the archive back, restoring the rows, and skips
index recreation for the restored table (a renamed-back table keeps its
indexes). The other three 0012 tables are still dropped, as documented:
`domain_relationships` (derived edges), `hardening_recommendations` /
`release_rebuilds` (re-derivable by re-running the jobs that produced them).
The old docstring claim that `containment_policies` rows are "re-derivable
by re-running jobs" was inaccurate for this table and is corrected in the
migration docstring and downgrade comment.

**File:** `dev/backend/migrations/versions/0012_domain_relationships.py`
(584 lines)

- Module docstring: downgrade now "drops three tables and renames `incidents`
  and `containment_policies` aside"; plus a note that upgrade tolerates a
  pre-existing `incidents` table (see §4).
- Upgrade, containment_policies block (~:480–500): `restored_policies =
  has_table("containment_policies_0012_archive")`; rename back if present,
  else create the table.
- Index loop (~:535–537): skip `ix_containment_policies_created_id` when
  restored; specific indexes (~:556) guarded by `if not restored_policies:`.
- Downgrade (~:584): `containment_policies` removed from the drop list;
  `op.rename_table("containment_policies",
  "containment_policies_0012_archive")` added; comment corrected (three
  tables dropped, not four).

**Test:** `dev/backend/tests/test_l10_incident_downgrade_preserves.py`
(172 lines) — new `test_l10_downgrade_0012_to_0011_archives_containment_policies`
(:127), mirroring the incidents test: fresh DB → upgrade 0012 → insert a
policy with real parent rows (user + inventory + contract via reflected
metadata) → downgrade 0011 → `containment_policies` gone,
`containment_policies_0012_archive` holds the row (`pol-l10`, contract
`c-l10`, status `active`), the other three 0012 tables gone → upgrade 0012 →
row back, archive gone, indexes intact (`ix_containment_policies_status`,
`ix_containment_policies_contract_id`, `ix_containment_policies_created_id`),
sibling tables back empty. Module docstring updated (three tables dropped,
not four). **Result: 2 passed** (see §7).

## 2. Migration graph (DONE)

From `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`:

```
$ python3 -m alembic history
0014 -> 0015 (head), 0015: merge the Mac's 0008_incidents into the dev incidents table.
0013 -> 0014, Migration 0014: PostgreSQL destination allowlist.
0012 -> 0013, Step 3: operator-action tables for the five new pages.
0011 -> 0012, Step 2a / P1: persistent typed relationship architecture + real records.
0010 -> 0011, R1: seal secret-bearing SBOM scan targets at storage.
0009 -> 0010, G2 requalification: correct stored OSV scans from the defective correlator.
0008 -> 0009, SBOM scan completion timestamp (D3: cancelled scans record finished_at).
0007 -> 0008, Owner-approved filesystem roots for data collection.
0006 -> 0007, Persist data sources, collection history, telemetry and SBOM scans.
0005 -> 0006, Persist isolated local exercise evidence separately from cloud assessments.
0004 -> 0005, Composite keyset indexes for bounded workspace browsing.
0003 -> 0004, Add explicit read-only reviewer accounts; preserve existing writer access.
0002 -> 0003, Persist explicit evidence sources and durable local review schedules.
0001 -> 0002, Retain independently checked evidence freshness and drift reviews.
<base> -> 001, Initial persistent application schema.
```

- `alembic heads`: `0015 (head)` — single head.
- `alembic branches`: (empty) — no branches.
- `alembic check` on a fresh head DB: **CLEAN** ("No new upgrade operations
  detected", both SQLite and Postgres — see §6).
- `alembic check` via the CLI against the default `runtime/cloudsentinel.db`
  reports "Target database is not up to date" — that file has NO
  `alembic_version` row (un-migrated file DB, never migrated); it is not a
  graph defect. The meaningful check (fresh DB at head) is clean.
- Autogenerate diff at head 0015: **EMPTY** on fresh-DB, step-upgraded,
  (iii), (iii-empty), (iv-b) and create_all-comparison DBs, SQLite and
  Postgres (see §6).

## 3. The 0015 schema-merge (DONE in dev/)

**File:** `dev/backend/migrations/versions/0015_incidents_merged.py`
(415 lines, `revision = '0015'`, `down_revision = '0014'`).

### 3.1 The conflict (coordinator-verified first-hand, 2026-12-01 ~12:07 IST)

- VM dev/: `0008_collection_roots.py`, revision `0008`, down `0007`. Creates
  `collection_roots` + indexes; downgrade drops the table. Identical SHA-256
  in all 8 workspace trees (see §5). **NOT renumbered** — inside the accepted
  r4 chain (0008→0009→0010); renumbering would break r4 immutability.
- Mac: `/Users/mohit/College/ERI/backend/migrations/versions/` holds ONLY
  0001–0007 plus `0008_incidents.py` (854 bytes, created 2026-12-01
  04:26:46Z). Docstring: "Retain investigations linked to observed
  telemetry." `revision="0008"`, `down_revision="0007"`. Creates a narrow
  `incidents` table (see §5). Same revision + same down-revision, different
  content → Alembic duplicate-revision error if both land in one versions
  directory.
- Mac DB state, **confirmed** from the user's own sqlite3 run (~12:11 IST):
  `alembic_version.version_num = '0007'` — the Mac's 0008_incidents migration
  has NOT been applied. Nothing is claimed here about Mac `data_sources` rows
  or the Mac incidents/collection_roots table list (that output did not come
  through).

### 3.2 Merged form

Dev's full model columns (`id`, `source_id` FK data_sources nullable,
`kind`, `severity`, `status`, `title`, `message`, `resource_id`,
`finding_id` FK vulnerability_findings nullable, `details` JSON,
`created_by` FK users nullable, `created_at`, `resolved_at`) PLUS the Mac's
`event_id` as an OPTIONAL link (nullable FK `telemetry_events.id`, NOT
unique, NOT NOT NULL). Status check = dev's four L1 values
(open/investigating/contained/resolved) WITH the check constraint kept
(`ck_incident_status`); severity check kept (`ck_incident_severity`);
`created_by` nullable. The Mac's open/resolved-only check does not survive
the merge. No new endpoint, no producer changes, no privilege change.

**Model change required for a clean autogenerate:** `event_id` was added to
the SQLAlchemy model, `dev/backend/app/database.py:606-608` (nullable
`ForeignKey("telemetry_events.id", name="fk_incidents_event_id")`, with a
docstring note at :582). Without it, the migrated DB would carry a column
the model lacks and the autogenerate diff at head would be non-empty. The
FK is explicitly named (like `finding_id`'s): SQLite batch mode requires a
name when ADD COLUMN carries a foreign key (found during testing, §8). No
dev code references `event_id` for incidents — re-verified by grep over
`backend/app/` and `backend/migrations/` (zero hits) and over
`backend/` + `frontend/src/` (zero hits); all three `Incident()` producers
create incidents with no telemetry event, and `created_by` is nullable with
code passing `None` when the user row is missing (a required `created_by`
would break dev).

### 3.3 Detection — actual schema, never the version number

`_shape()` (`0015:130`) inspects the live table via the SQLAlchemy
inspector:

- no `incidents` table at all → **create** the full merged table.
- Mac narrow table present (`event_id` present, `title` missing: only
  `id` / `event_id` NOT NULL UNIQUE / `status` open|resolved /
  `created_by` NOT NULL / `created_at`) → **transform in place** (below).
- dev full-model table present (`title` etc. present, no `event_id` — from
  `create_all`, or from the 0012+0013 chain) → **add the `event_id` column
  only** (plus `finding_id` if it is somehow missing).
- already merged (`event_id` + full columns) → no-op (idempotent).

The two 0008s share a revision number with different schemas, so the
version number cannot tell the states apart; the branch is on
table/column/constraint presence only.

### 3.4 Narrow transform (in place, rows preserved, table never dropped)

- **Postgres** (`_transform_narrow_pg`, :217): `ADD COLUMN` for the 9
  missing columns (server_default fills pre-existing rows), `ALTER COLUMN
  event_id / created_by DROP NOT NULL`, `ALTER COLUMN status TYPE
  VARCHAR(20)` (the narrow table declares VARCHAR(16); the model uses
  String(20)), drop the `event_id` unique constraint (name discovered via
  the inspector — Postgres auto-names it `incidents_event_id_key`,
  verified in the Postgres run), reconcile checks (status → 4 L1 values,
  severity check added if absent), ensure the 6 merged indexes.
- **SQLite** (`_transform_narrow_sqlite`, :272): explicit rebuild, because
  SQLite batch mode cannot drop an inline UNIQUE (the inspector does not
  even report the narrow table's column-level UNIQUE — probe-verified):
  `CREATE TABLE incidents_merged` (full merged DDL) →
  `INSERT INTO ... SELECT ...` (narrow columns mapped, new columns filled)
  → `DROP TABLE incidents` → `ALTER TABLE incidents_merged RENAME TO
  incidents` → recreate indexes. No table has an FK *to* `incidents`
  (verified by grep), so the DROP is safe on both dialects.
- **Fill values** for columns the narrow table lacks (placeholders, not
  invented data — the Mac rows carried no values for these fields):
  `kind=''`, `severity='medium'` (model default), `title=''`,
  `message=''` (model default), `details='{}'` (model default);
  `source_id` / `resource_id` / `finding_id` / `resolved_at` NULL.
  `event_id` / `status` / `created_by` / `created_at` are carried over
  unchanged (event associations and status history preserved).

### 3.5 Downgrade — reverse per path, never destroy pre-existing rows

- **Narrow-transform path:** the path is recorded in a marker VIEW
  `_0015_incidents_origin` (`_create_marker`, :298), created ONLY on the
  narrow path. The view is invisible to `alembic check` and to autogenerate
  (views are not reflected by default — probe-verified on SQLite: check
  clean + diff empty with the view present). Downgrade reads the view and
  reverses the transform, preserving rows (Postgres: reverse ALTERs;
  SQLite: rebuild to the narrow DDL + `INSERT SELECT` of the 5 narrow
  columns), then drops the view. If post-merge rows violate the narrow
  constraints (e.g. status `investigating`, NULL `event_id`), the reverse
  statements fail and the transaction rolls back — fail-closed, rows
  untouched.
- **Created-table / added-column path (no marker view):** if the table is
  empty → drop it; if it holds rows → drop only the `event_id` column
  (`finding_id` is left alone: it belongs to 0013, not 0015). Documented
  deviation from the letter of the spec for one corner: a created-by-0015
  table that gained rows after the upgrade keeps its rows (column-only
  drop) instead of being dropped. A fully deterministic per-path flag would
  need a marker object outside the model; the view covers the narrow path
  (the only one whose reverse must restore constraints), and the row-count
  rule covers the rest without ever destroying rows.
- `collection_roots` ensure (see §3.6) is one-way: the downgrade never
  drops it.

### 3.6 Both-states support — the `collection_roots` gap (found during testing)

A path-(b) database carries version `0008` from the Mac migration but never
received dev 0008's `collection_roots` table, so the dev chain from version
0008 would never create it — the first full matrix run proved it: after the
narrow upgrade, `alembic check` reported `add_table collection_roots` +
its indexes. 0015 therefore creates `collection_roots` if it is missing
(`_ensure_collection_roots`, :308; exactly 0008's DDL), so both upgrade
paths converge on the same head schema. The downgrade never drops it (it
belongs to 0008, and 0014 needs it). No manual stamp was used anywhere:
the path-(b) fixture applies the narrow DDL (the schema transform the Mac's
0008 performs, reconstructed from the coordinator's first-hand spec) and
then records the version that migration would record — fixture construction
on a disposable copy with the transform applied, not a bare stamp of a real
database.

## 4. 0013 + 0012 tolerance fixes (DONE)

**Ordering problem, investigated:** in the dev chain 0012 DOES create
`incidents`, so a fresh dev-DB upgrade never hits 0013-without-incidents.
The tolerance still matters, and is implemented as briefed, for (a) the
explicit case (iii) re-upgrade path — after a 0015 create-path downgrade
drops the table, the way back up runs 0013 with no `incidents` table — and
(b) port-time databases. Probe-verified before fixing: 0013 upgrade with
`incidents` missing → `NoSuchTableError: incidents`; 0012 upgrade with a
narrow `incidents` present → `OperationalError: table incidents already
exists`.

**0013** (`dev/backend/migrations/versions/0013_step3_pages.py`, 136 lines):

- Upgrade (:84–90): the incidents alter is skipped entirely when the table
  does not exist ("0015 creates it in final form"); the two Step 3 tables +
  indexes are still created unconditionally.
- Downgrade (:111–136): the incidents block (status remap UPDATE + check /
  column revert) is guarded by `has_table("incidents")`, and the
  `finding_id` drop is additionally guarded on column presence; the two
  Step 3 tables are still dropped unconditionally.

**0012** (`dev/backend/migrations/versions/0012_domain_relationships.py`):

- Upgrade (:450–453): `preexisting_incidents = has_table("incidents")`;
  creation is skipped when the table already exists (path (b): the narrow
  table), and its indexes are skipped too (they reference columns the
  narrow table lacks) (:535, :550). 0013 widens the table and 0015 merges
  it; nothing is lost by skipping. This is REQUIRED for path (b) to reach
  0015 at all. The change is strictly more permissive: when the table is
  absent (the normal chain) behaviour is unchanged.
- Module docstring notes the tolerance.

## 5. 0008 hash table + reconciliation statement

Workspace verification (run 2026-12-01 ~12:05 IST; `sha256sum` + `wc -c`):

| Tree | SHA-256 | Bytes |
|---|---|---|
| dev/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| replica/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| qual/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| qual-r2/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| qual-r3/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| qual-r4/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| qual-final/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |
| qual-final2/ | `47354309e1cbbedd8371c999125705dfedf960c3be95b9770d84f7ae7fd5cd3a` | 756 |

File: `backend/migrations/versions/0008_collection_roots.py`,
revision `0008`, down_revision `0007`. Creates `collection_roots`
(`id` String(36) PK, `path` String(4096) NOT NULL, `created_by` String(36)
FK `users.id` NOT NULL, `created_at` Float NOT NULL) + indexes
`ix_collection_roots_created_at` and `ix_collection_roots_created_id`;
downgrade drops the table. Origin: 2026-11-29 defect-2/4 boundary fix
(owner-approved collection roots). Expected hash prefix `47354309e1cbbedd…`
matched; all 8 trees identical.

Workspace-wide search (`find ~/workspace/eri_data_collection -name "*0008*"`):
the ONLY `*0008*` migration files in the workspace are the 8 copies of
`0008_collection_roots.py` above. `mac_base/` has no migrations directory
at all in this snapshot (only `backend/app/` + `frontend/src/`), so 0008 is
absent there trivially; the Mac is at head 0007 per the confirmed DB state.

**The Mac's different 0008** (coordinator-verified first-hand on the Mac,
2026-12-01 ~12:07 IST; NOT present in this workspace, so not hashable from
the VM): `0008_incidents.py`, 854 bytes, created 2026-12-01 04:26:46Z,
revision `0008`, down_revision `0007`, docstring "Retain investigations
linked to observed telemetry." Creates the narrow `incidents` table
(`id` String(36) PK, `event_id` String(36) FK `telemetry_events.id`
NOT NULL UNIQUE, `status` String(16) NOT NULL CHECK IN ('open','resolved')
(`ck_incident_status`), `created_by` String(36) FK `users.id` NOT NULL,
`created_at` Float NOT NULL; index `ix_incidents_created_id`
(`created_at`, `id`)); downgrade drops the table. The Mac versions
directory holds ONLY 0001–0007 plus this file. The Mac DB is confirmed at
head 0007 (user's sqlite3 run), so this migration has NOT been applied to
the live Mac DB — but the reconciliation supports the applied state too
(path (b)), as ordered. Mac DB revision remains 0007 per the confirmed
sqlite3 output; nothing is claimed here about Mac `data_sources` rows or
the Mac incidents/collection_roots table list.

**Mandatory wording (security track):** the 0008 outcome is
"reconciled in the dev/ candidate (0015); Mac file disposition remains OPEN
until port time, owned by the security track."

**Ownership split (recorded):** application track records the conflict as
BLOCKED/OWED and is NOT fixing it; security track owns Mac-side
reconciliation at integration time (retiring/replacing the Mac's
`0008_incidents` with the renumbered schema-merge migration, preserving
any rows, confirming the Mac DB's applied head and incidents row count
from the Mac side); this track owns the dev-side merge (0015).

**Port-time row preservation (OPEN, owned by the security track, NOT this
track):** if the Mac DB turns out to have actually applied `0008_incidents`
and holds incident rows, the port must migrate those rows into the merged
schema, not drop/recreate the table. No port step was attempted; nothing
was written to the Mac.

## 6. Test matrix results

All runs from `dev/` with
`PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`TMPDIR=/var/tmp/qual-suite` (chmod 0755), `-p no:cacheprovider`.
SQLite scripts: `/tmp/worker-d-0015-matrix.py` (full log
`/tmp/worker-d-0015-matrix.log`); Postgres script:
`/tmp/pg-0015-matrix.py` (log `/tmp/worker-d-pg-0015-matrix.log`), run as
OS user `postgres` over the Unix socket against throwaway databases
`csx_wd_0015` / `csx_wd_0015b` (both dropped afterwards; staging copies in
`/tmp/pgdeps`, `/tmp/pg-dev` removed). Postgres was required because the
SQLite run never exercises the Postgres-only branches (ALTER-based narrow
transform/reverse, plain `add_column`).

### 6.1 SQLite — ALL 0015 MATRIX CHECKS PASSED

- **(i) Fresh install → head 0015** PASS; `alembic check` CLEAN; autogenerate
  diff EMPTY; merged schema verified (14 columns, `event_id`+`created_by`
  nullable, 4-value status check, severity check, 6 indexes, 4 FKs).
  Fresh head has 34 model tables + `alembic_version`.
- **(ii-a) Path (a), step-upgrade 0007→0008→0009→0010→0011→0012→0013→0014→0015:**
  every step PASS; merged schema verified at head. Downgrades:
  0015→0014 PASS (event_id dropped, rows kept, 0014 tables stay),
  0014→0013 PASS (pg tables gone), 0013→0012 PASS (finding_id gone,
  incident kept), 0012→0011 PASS (L10: both archives hold rows; the three
  sibling tables dropped). Re-upgrade 0011→head 0015 PASS (both rows
  restored, merged schema verified).
- **(iii) Explicit 0013-against-merged-table case:** 0014 → DROP incidents →
  0015 (create path; merged schema verified) → seed open + `contained`
  rows → downgrade 0015→0014 PASS (rows kept, event_id column dropped) →
  downgrades to 0012 PASS (0013's downgrade acted on the merged-created
  table: finding_id gone, `contained`→`investigating`, open stays open) →
  re-upgrade 0012→0013 PASS (0013's alter applied cleanly to the
  merged-created table: finding_id back, check widened) → 0014 → 0015:
  merged schema verified, `alembic check` clean, autogenerate diff EMPTY,
  both rows present. **ALL PASS.**
- **(iii-empty) Create-path empty-table round-trip:** 0015 creates the
  table → downgrade to 0012 drops it (0 rows) → re-upgrade 0013 skips the
  alter (no table) → 0015 recreates; merged schema verified, autogenerate
  diff EMPTY. **ALL PASS.**
- **(iv-b) Path (b), narrow table applied:** fixture (0007 + narrow DDL +
  2 rows, version `0008`) → step upgrades 0009→0010→0011→0012→0013→0014→
  0015, every step PASS; merged schema verified at head; narrow rows
  preserved with event associations + status history (`inc-b1/ev1/open`,
  `inc-b2/ev2/resolved`, fills `title=''`, `kind=''`,
  `severity='medium'`); marker view present. Downgrade 0015→0014 PASS
  (narrow shape restored: 5 columns, `event_id` NOT NULL UNIQUE —
  duplicate insert correctly rejected with `IntegrityError` —,
  `created_by` NOT NULL, open/resolved check, rows preserved, view
  dropped). Re-upgrade to head 0015: merged schema verified, `alembic
  check` clean, autogenerate diff EMPTY. **ALL PASS.**
- **(v) Merged schema == create_all model schema:** column set, checks,
  6 indexes match. **PASS.**

### 6.2 Postgres — ALL POSTGRES 0015 MATRIX CHECKS PASSED

Same cases on PostgreSQL 16.15 (throwaway DBs):

- **(i-pg) Fresh install → head 0015** PASS; `alembic check` CLEAN;
  autogenerate diff EMPTY; merged schema verified (checks compared by
  value set — Postgres normalises `IN (...)` to `= ANY (ARRAY[...])`).
- **(iii-pg) Downgrades 0015→0014→0013→0012→0011** with L10 seed rows:
  all PASS (both archives hold rows); re-upgrade to head 0015 PASS (both
  rows restored, merged schema verified).
- **(ii-pg) Path (b):** narrow fixture at version 0008 → step upgrades to
  0015, every step PASS. The Postgres inspector DOES report the narrow
  table's auto-named unique constraint
  (`{'column_names': ['event_id'], 'name': 'incidents_event_id_key'}`) —
  the transform's discovery path is confirmed on Postgres. Rows preserved;
  marker view present. Downgrade 0015→0014 PASS (narrow shape restored:
  5 columns, `event_id` NOT NULL UNIQUE, `created_by` NOT NULL,
  open/resolved check, rows preserved; duplicate `event_id` rejected).
  Re-upgrade to head 0015: merged schema verified, `alembic check` clean,
  autogenerate diff EMPTY. **ALL PASS.**

### 6.3 Observation (not in the required matrix, recorded, no fix attempted)

On Postgres, a downgrade to `base` fails while an L10 archive table exists:
`cannot drop table data_sources because other objects depend on it`
(`incidents_source_id_fkey` on `incidents_0012_archive`). This is
pre-existing L10 behaviour (the archive's FK to `data_sources`); on SQLite
it is invisible (FK enforcement off). The required downgrade matrix stops
at 0011 and does not include `base`; the archive tables are expected to
persist as orphans at 0011/0010/0009. Recorded for the coordinator; the
Postgres matrix was restructured to use a second database instead of a
downgrade-to-base reset. No migration code was changed for this.

## 7. Test commands + pass counts

All from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`TMPDIR=/var/tmp/qual-suite`, `-p no:cacheprovider`:

| Command | Result |
|---|---|
| `python3 -m pytest backend/tests/test_l10_incident_downgrade_preserves.py -p no:cacheprovider -v` | **2 passed** (incidents archive + new containment_policies archive) in 2.39 s |
| `python3 acceptance/step3-migration-chain.py` | **ALL MIGRATION CHAIN CHECKS PASSED** — fresh install head **0015**, 0012→0013, 0013→0012, re-upgrade to head 0015 (log `acceptance/step3-migration-chain.log`) |
| `python3 /tmp/worker-d-0015-matrix.py` | **ALL 0015 MATRIX CHECKS PASSED** (SQLite, §6.1) |
| `su postgres -c "PYTHONPATH=/tmp/pgdeps:/tmp/pg-dev ... python3 /tmp/pg-0015-matrix.py"` | **ALL POSTGRES 0015 MATRIX CHECKS PASSED** (§6.2) |
| `python3 -m pytest backend/tests/test_l1_incident_status_machine.py backend/tests/test_step3_pages.py backend/tests/test_step2a_invalidation_requalify.py -p no:cacheprovider -q` | **35 passed** in 46.78 s (neighbours of the model change) |
| `python3 -m pytest backend/tests/test_evidence_monitoring_migration.py backend/tests/test_evidence_review_migration.py backend/tests/test_workspace_backup.py -p no:cacheprovider -q` | **3 failed, 41 passed** — all 3 failures are ONLY `assert '0015' == '0014'` head-pin asserts (monitoring :74, review :121, backup manifest :33). All row-preservation asserts in those files passed. These pins belong to **Worker A** (head 0014→0015; the coordinator is telling Worker A separately). NOT edited by this worker, NOT regressions from this change. |

`step3-migration-chain.py` head expectations were updated 0014→0015
(fresh-install assert, re-upgrade assert, docstring, log lines); the
0012→0013 step checks are unchanged. It already read 0014 on first read
(updated during the allowlist round); the 0013→0014→0015 progression is
this worker's edit.

Full backend suite NOT run (re-qualification track's job, ~100 min).

## 8. Probes + real bugs found during testing (all fixed, all in the matrix)

Probes (`/tmp/worker-d-probe.py`, log `/tmp/worker-d-probe.log`):

- P1: SQLite inspector on the narrow table reports columns, the named
  `ck_incident_status` check, `ix_incidents_created_id`, both FKs — but
  **unique constraints: `[]`** (the column-level UNIQUE is invisible).
  Consequence: SQLite narrow transform/reverse must rebuild the table
  explicitly; batch mode cannot drop the uniqueness.
- P2: marker view `_0015_incidents_origin` is **invisible** to
  `alembic check` (CLEAN) and to `compare_metadata` (diff `[]`).
- P3: 0013 upgrade with `incidents` missing → `NoSuchTableError:
  incidents` (tolerance required — fixed in §4).
- P4: 0012 upgrade with a narrow `incidents` present → `OperationalError:
  table incidents already exists` (tolerance required — fixed in §4).

Bugs found by the matrix runs (not by inspection):

1. **SQLite `op.add_column` with a foreign key raises
   `NotImplementedError`** ("No support for ALTER of constraints in SQLite
   dialect"). Hit in 0015's dev-full branch (adding `event_id`). Fixed by
   using batch mode on SQLite (`_add_column_if_missing`).
2. **Batch-mode `add_column` with an FK requires a NAMED constraint**
   (`ValueError: Constraint must have a name`). Fixed by naming the
   `event_id` FK `fk_incidents_event_id` in the model and in all 0015
   paths (and naming `finding_id`'s FK in the rebuild DDL, matching the
   model). Autogenerate stays empty on all paths after this.
3. **Postgres `status` type VARCHAR(16) vs model String(20):** the
   Postgres ALTER-based narrow transform never changed the column type,
   so the re-upgraded head failed `alembic check` with
   `modify_type incidents.status VARCHAR(16) -> String(20)` (SQLite was
   unaffected — the rebuild DDL declares VARCHAR(20)). Fixed by widening
   `status` to `String(20)` in `_transform_narrow_pg` and restoring
   `String(16)` in `_reverse_narrow_pg`.
4. **My own script error, not a migration defect:** the matrix asserted
   `pg_destinations` gone after downgrading *to* 0014 — wrong: 0014's
   tables stay at 0014; they are dropped by downgrading *to* 0013.
   Corrected in the script; the migration was right.

## 9. Files changed (this worker only)

| File | Change |
|---|---|
| `dev/backend/migrations/versions/0015_incidents_merged.py` (new, 415 lines) | 0015 merge migration (see §3). `revision='0015'`, `down_revision='0014'` |
| `dev/backend/migrations/versions/0012_domain_relationships.py` | L10 containment_policies archive/restore (§1); pre-existing-incidents tolerance (§4) |
| `dev/backend/migrations/versions/0013_step3_pages.py` | 0013 upgrade/downgrade tolerance for absent `incidents` (§4) |
| `dev/backend/app/database.py` (:577–608) | `Incident.event_id` nullable FK `fk_incidents_event_id` + docstring note (§3.2). No producer/endpoint changes |
| `dev/backend/tests/test_l10_incident_downgrade_preserves.py` | New containment_policies archive test (:127) + docstring update (§1) |
| `dev/acceptance/step3-migration-chain.py` | Head expectations 0014→0015 (§7) |

No other worker's file touched; the consolidated report not touched.
`dev/acceptance/step3-migration-chain.log` was rewritten by running the
script (its own log). Scratch `dev/.tmp-test/` removed after the runs.
Throwaway Postgres DBs `csx_wd_0015` / `csx_wd_0015b` dropped; staging
copies `/tmp/pgdeps`, `/tmp/pg-dev` removed. Probe/matrix scripts remain
in `/tmp` (`worker-d-probe.py`, `worker-d-0015-matrix.py`,
`pg-0015-matrix.py`) with logs (`worker-d-probe.log`,
`worker-d-0015-matrix.log`, `worker-d-pg-0015-matrix.log`,
`worker-d-step3-chain.log`).

## 10. Still open / for the coordinator

1. **Worker A head pins → 0015.** The three pin files
   (`test_evidence_monitoring_migration.py`,
   `test_evidence_review_migration.py`, `test_workspace_backup.py`) plus
   the B.6 grep-check still pin `0014`; they fail with
   `assert '0015' == '0014'` (row-preservation asserts pass). The
   coordinator is telling Worker A separately; this worker did not touch
   them.
2. **HANDOVER §14H is now stale.** It records the L10
   `containment_policies` residual ("rows are OPERATOR-CREATED and are
   lost on a 0012→0011 downgrade") — the fix in §1 resolves it. The
   handover section was NOT edited (not in this track's ownership); the
   coordinator should annotate it. Same for the L10 residual line in
   `dev/acceptance/fix-round-integrated.md` Items 11–12 (a historical
   record of the prior round).
3. **Port-time row preservation** (security track, §5): if the Mac DB
   turns out to have applied `0008_incidents` and holds incident rows,
   the port must migrate those rows into the merged schema. The dev-side
   transform preserves rows when run against such a DB (proven in §6.1/6.2
   path (b)), but the port step itself is not this track's.
4. **Mac 0001–0007 content not verifiable from the VM.** The path-(a)
   fixture builds from dev's 0001–0007; the Mac versions directory was
   confirmed to hold ONLY 0001–0007 + `0008_incidents.py`, but byte
   equality of 0001–0007 was not established from the VM. If Mac 0001–0007
   differed, the port-time run would surface it.
5. **Mac `data_sources` rows / incidents/collection_roots table list**
   still owed from the Mac side (the user's sqlite3 output did not include
   them); nothing is claimed about them here.
6. **Postgres downgrade to `base`** fails while an L10 archive exists
   (FK to `data_sources`, §6.3). Pre-existing L10 behaviour, outside the
   required matrix; recorded, not fixed.
7. **0014 allowlist untouched** by this track (default-deny authorisation
   intact; no destination auto-authorised, including at port time).
   `qual-r4/` (273/273) and `qual-final/` / `qual-final2/` were never
   written to.
