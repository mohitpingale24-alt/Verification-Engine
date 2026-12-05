# Task R03 — PostgreSQL telemetry collection failures from filesystem paths over 64 characters

**Date:** 2026-12-01 ~18:10 IST · **Track:** GOT 3 (isolated copy only)
**Scope:** fix only, in the isolated copy `~/workspace/eri_data_collection/taskr03-fix/`
(copied from dev/ 2026-12-01 ~17:59 IST, head 0016; PROVENANCE.md in the copy,
byte-identical to dev/ on database.py, adapters.py, service.py and the 0016
migration at copy time). **dev/ was NOT edited.** No r4, frozen candidates or
Mac touched. No independent qualification verdict — merge (port decision) +
freeze + full re-qualification still owed before any Mac deployment.

## Verdict: COMPLETE

The confirmed defect was reproduced live on PostgreSQL pre-fix, fixed by
widening one column via migration 0017, and verified live on PostgreSQL and
SQLite: real `cloud_import` collection + sync with a long path now succeeds
on both engines with the exact path stored, all six path cases green, and
the existing telemetry/collection regressions green.

## 1. Root cause (confirmed live, not from reading alone)

- **Exact column:** `telemetry_events.resource_id` — `TelemetryEvent.resource_id`,
  `backend/app/database.py:363`, `String(64)`, nullable, indexed (btree, used by
  the `main.py:916` `TelemetryEvent.resource_id == …` filter).
- **Exact writer:** `backend/app/data_collection/adapters.py:1241` — `_cloud_import`
  emits `_telemetry("log", f"Cloud inventory import: …", str(path), …)`, the full
  filesystem path as `resource_id`. Single persistence point:
  `service.py:700` (`db.add(TelemetryEvent(…, resource_id=event.get("resource_id"), …))`,
  capped at `MAX_TELEMETRY_EVENTS_PER_RUN` events per run).
- **Scope is wider than cloud_import:** NINE `_telemetry` call sites pass a
  filesystem path/root as `resource_id` — local-dir scan (672, `str(root)`),
  git (704, `str(root)`), SQLite DB (762, `str(path)`), Postgres DB (824,
  `"host/dbname"`), log scan (1071/1074 `str(path)`, 1079 `str(root)`), release
  artifact (1107, `str(root)`), backup (1154, `str(root)`), SBOM import (1184,
  `str(path)`), cloud import (1241, `str(path)`). A column-level fix covers all
  of them at once; a per-adapter fix would not.
- **Failure:** PostgreSQL raises `StringDataRightTruncation: value too long for
  type character varying(64)` on `INSERT INTO telemetry_events (…)`; SQLite
  does not enforce the length, so it passes there. Matches Task 6 report §6
  exactly. The trigger is pytest tmp_path nesting (~100–200 chars); real
  collection roots are tens of chars, and there is no PATH_MAX in
  limits.py/boundaries.py (Linux PATH_MAX is 4096 bytes).

## 2. Reproduction (pre-fix, live)

Script `/tmp/r03_repro.py` — a REAL collection through the app (create source
+ sync + worker drain) in the isolated copy, inventory at a 113-char path,
throwaway Postgres role `r03` + disposable DB `r03_db` (TCP password auth,
verified `TCP-OK`; the Phase 0 probe hung only because the fresh cluster's
`postgres` role has no password set — TCP auth itself works):

- **PostgreSQL, pre-fix:** run `failed`, error
  `psycopg2.errors.StringDataRightTruncation: value too long for type character
  varying(64)` on `INSERT INTO telemetry_events (id, source_id, kind,
  resource_id, message, details, created_at)`, **0 telemetry rows** for the
  source. The whole collection run fails — not just the telemetry row.
- **SQLite, pre-fix (same 113-char path):** run `succeeded`, 1 telemetry row,
  `resource_id` stored exactly (113 chars).
- **PostgreSQL, post-fix (same script, fresh DB):** run `succeeded`, 1 telemetry
  row, `resource_id` stored exactly (113 chars).

## 3. Fix

**Widen `TelemetryEvent.resource_id` String(64) → String(2048), model +
migration.** Reasons: preserves the exact path (recoverable, still filterable
by `main.py:916`, zero identity collisions — two long paths sharing a prefix
stay distinct); 2048 matches the codebase's existing convention
(`SbomScan.target`, `CollectedResource.external_id`); keeps the existing btree
index usable (2048 ASCII chars < PostgreSQL's ~2712-byte index-tuple limit);
single-column, data-preserving ALTER, no backfill, existing rows untouched.
Silent truncation is ruled out (it would collapse distinct paths into one
stored identity, exactly the collisions the brief forbids); hashing the path
would break recovery and the exact-match filter. No writer changed — the
column fix covers all nine call sites. No redaction change (GPT 2 decision):
`sanitize_telemetry` redacts `message` and `details` only, not `resource_id`,
and a secret-bearing path is stored verbatim as the identifier — the same as
before for short paths; redacting `resource_id` would break recovery and the
filter, so that stays a separate design decision.

### Changed files (isolated copy only, 3)

1. `backend/app/database.py` — one line: `TelemetryEvent.resource_id`
   `String(64)` → `String(2048)` (line 363). `Incident.resource_id` (line 601)
   stays `String(64)` — out of scope with evidence (see §5).
2. `backend/migrations/versions/0017_telemetry_resource_id_width.py` — NEW,
   revision `'0017'`, down_revision `'0016'` (confirmed by GPT 2; dev/ head is
   0016, no conflict with the app-gaps/ provisional 0016–0019 chain, renumbered
   at merge). Upgrade: PostgreSQL `alter_column` to `String(2048)`; SQLite
   `batch_alter_table` recreate, as 0013 does. Downgrade: **fail-closed (7B/7C
   pattern)** — raises `RuntimeError` if any stored `resource_id` exceeds 64
   characters, else alters back to `String(64)`; never truncates on downgrade.
3. `backend/tests/test_r03_telemetry_resource_id_width.py` — NEW, 14 tests
   (10 SQLite + 4 PostgreSQL, skip-if-gated on `CSX_R03_PG_URL`).

No other file in the copy differs from dev/ except PROVENANCE.md and
dev-side additions made after the copy time (ROLE_PERMISSION_MATRIX.md,
task-r04 report, `.tmp-test`, HANDOVER/step2a/step3 chain files — other
tracks' later work in dev/, not this task's). Verified with
`diff -rq` excluding `__pycache__`/`.venv`/`runtime`.

## 4. Migration requirements

- **Revision:** `'0017'`, **down_revision:** `'0016'`, file
  `0017_telemetry_resource_id_width.py`. Single head after application: 0017
  (17 version files, linear chain 0017→0001, verified in the new test file).
- **Upgrade:** data-preserving ALTER only; no backfill; existing rows untouched
  (verified: a pre-existing short telemetry row survives 0016→0017 on both
  engines, byte-identical values).
- **Downgrade:** fail-closed; refuses loudly when a >64-char `resource_id`
  exists (verified on both engines: `RuntimeError: refusing downgrade`, version
  stays 0017, the long row intact); succeeds and restores `VARCHAR(64)` once
  no long row remains, with the pre-existing short row intact.
- **Autogenerate:** fresh install to head has an empty autogenerate diff
  (`compare_metadata` with `compare_type=True` — verified in the new test file).
- **Port note:** when this lands in dev/, the pin files that assert head 0016
  (test_9, the six pin files, test_5b migration file) need the same
  0016 → 0017 head-pin update that Task 5B's landing required for 0015 → 0016.
  They were NOT updated in the copy — the copy is a scratch fork and the pins
  belong to dev/.

## 5. Neighbours checked, out of scope (with evidence)

- **`Incident.resource_id` (database.py:601, String(64)):** OUT. The API already
  caps it (`IncidentCreate.resource_id`, schemas.py:454, `max_length=64`), and
  the only other writer sets a 36-char scan UUID (`service.py:1812`,
  `resource_id=scan_id`). No filesystem path flows there.
- **`CollectedResource.id` (String(64) PK):** OUT. Derived via
  `canonical_resource_id` from inventory-document resource ids, never from
  filesystem paths. Observation only, not in scope: a very long document
  external_id could overflow the 64-char PK — a different defect class.
- **Gaps:** NOT affected — result gaps flow into the inventory payload JSON
  (`service.py:362,387`, `gap_count`), no VARCHAR cap.

## 6. Exact test results

New test file `backend/tests/test_r03_telemetry_resource_id_width.py`:
**14 passed in 20.28s** (CSX_R03_PG_URL set; without it, 10 passed / 4 skipped).

| Test | Engine | Result |
|---|---|---|
| chain single head 0017 (walk 0017→0001, 17 files) | SQLite | pass |
| fresh install to head, empty autogenerate diff, type VARCHAR(2048) | SQLite | pass |
| path lengths: short (40 chars), exactly 64, long (120) — real collection, exact stored value | SQLite | 3 pass |
| shared-prefix long paths stay distinct (first 100 chars identical) | SQLite | pass |
| Unicode long path (110 chars, données-✓-üñïçødé) | SQLite | pass |
| secret-bearing long path (sk-… segment): run succeeds, source config holds only the redacted display copy + sealed real path, telemetry message/details contain no secret | SQLite | pass |
| upgrade 0016→0017 preserves pre-existing row; downgrade to 0016 restores VARCHAR(64), row intact, index present | SQLite | pass |
| downgrade refuses with long row present (RuntimeError, version stays 0017, row intact) | SQLite | pass |
| long-path (120) real collection + sync | PostgreSQL | pass |
| shared-prefix long paths stay distinct | PostgreSQL | pass |
| Unicode long path (110 chars) | PostgreSQL | pass |
| upgrade 0016→0017 preserves row (64→2048); downgrade refused with long row; downgrade allowed after removal (2048→64), row intact | PostgreSQL | pass |

Existing regressions (isolated copy, SQLite): **100 passed in 144.88s** —
`test_data_collection.py` + `test_data_collection_gate_d6_d7_telemetry_repair.py`
+ `test_data_collection_redaction.py` + `test_data_collection_gate_d1_redaction.py`,
0 failed. (The D6/D7 file is the telemetry-repair regression named in the brief.)

Two first-run failures were test bugs, not implementation defects, fixed and
re-run clean: (a) the file initially contained literal `<redacted>` placeholders
copied from a redacted tool display of the Task 6 fixture — replaced with the
real values (`hide_password=False`, `database_url=url`, `secret="test-secret-" * 4`);
(b) the Postgres `information_schema` length query returned multiple rows because
the shared `r03_db` also holds the repro script's `public`-schema tables — fixed
by scoping to `table_schema = current_schema()`.

Secret redaction, filesystem boundaries and resource limits are preserved:
no path-acceptance boundary was widened (approved-root validation untouched),
no resource limit was lifted (`MAX_TELEMETRY_EVENTS_PER_RUN`, document limits
untouched), and the secret-path test pins the F5 seal + message/details
redaction behaviour unchanged.

## 7. Remaining limitations and follow-on findings

- **FINDING (not fixed — outside the confirmed hold):** `main.py` GET
  `/api/telemetry` caps its `resource_id` query parameter at `max_length=64`.
  The stored value is now exact up to 2048 chars, but filtering telemetry
  through the API by a >64-char `resource_id` still 422s. The stored value
  remains recoverable via the run/inventory views and direct reads. A one-line
  `main.py` change (raise the query cap to 2048) would close it; it needs a
  hold extension, so it is flagged here, not applied.
- **Residual:** a pathological >2712-byte multibyte `resource_id` could still
  fail at index insert on PostgreSQL (index-tuple limit); no legitimate
  collection path approaches it (Linux PATH_MAX is 4096 bytes, real roots are
  tens of chars).
- **Observation (different defect class, not this task's):** a very long
  inventory-document `external_id` could overflow the 64-char
  `CollectedResource.id` PK — recorded in §5, not fixed here.
- **Postgres test note:** the `r03` role + `r03_db` database used for the
  Postgres legs are disposable; they are dropped at the end of this task (see
  §8). The `public` schema of `r03_db` still holds the repro script's
  pre/post-fix tables until the drop.
- **This is verification of the isolated copy only** — the fix has NOT been
  ported to dev/. Port decision (GPT 2) → pin-file head updates → new freeze
  with a new manifest + full re-qualification before any Mac deployment.

## 8. Cleanup

- Throwaway Postgres role `r03` and disposable database `r03_db`: DROPPED
  after the final test run — verified 0 roles named `r03` and 0 databases
  named `r03_db` remain.
- Scratch: `/tmp/r03_repro.py` (reproduction script), `/var/tmp/r03-*` temp
  data dirs, `/var/tmp/r03-pgdata/*` per-test data dirs, `/var/tmp/r03t/*`
  short test bases. The isolated copy `taskr03-fix/` is left in place with its
  PROVENANCE.md and this report at `acceptance/task-r03-telemetry-path-length.md`.
