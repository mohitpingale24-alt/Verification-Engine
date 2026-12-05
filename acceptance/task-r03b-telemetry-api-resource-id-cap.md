# Task R03B — Telemetry API resource-id query cap (64 → 2048)

**Date:** 2026-12-01 ~18:48 IST · **Track:** GOT 3 (isolated copy only)
**Scope:** fix only, in the isolated copy `~/workspace/eri_data_collection/taskr03-fix/`
(copied from dev/ 2026-12-01 ~17:59 IST, head 0016 + R03's 0017; PROVENANCE.md
in the copy). **dev/ was NOT edited.** No r4, frozen candidates or Mac
touched. No independent qualification verdict — GPT 2 verifies this
extension before accepting it, then the port decision; landing order is
R03 (0017) first, then R05 (0018 down '0017').

## Verdict: COMPLETE

The follow-on finding from the R03 report was reproduced live pre-fix,
fixed with a one-line change, and verified live on PostgreSQL and
SQLite: filtering telemetry through the real API by a >64-char
resource_id now returns 200 with the exact row, all eight required
cases green, and the existing R03 + telemetry/collection regressions
green.

## 1. Root cause (confirmed live, not from reading alone)

- **Exact restriction:** `backend/app/main.py:909`, GET `/api/telemetry` —
  `resource_id: str = Query("", max_length=64)`, used at :916 as the
  exact-match filter `TelemetryEvent.resource_id == resource_id`.
- **Why it was wrong after R03:** migration 0017 widened
  `telemetry_events.resource_id` to `VARCHAR(2048)` (database.py:363),
  so a long path is stored exactly — but the API still rejected the
  same value at the query layer. The stored value was recoverable via
  the run/inventory views and direct reads, but not filterable through
  the API. Same defect class as R03; the R03 fix was incomplete
  end-to-end without this line.
- **Failure:** FastAPI validation, `422` with
  `{"loc": ["query", "resource_id"], "msg": "String should have at most
  64 characters", "type": "string_too_long"}`. SQLite and PostgreSQL
  behave identically here — the cap is in the route, not the engine.

## 2. Reproduction (pre-fix, live)

Script `/tmp/r03b_precheck.py` — a real app in the isolated copy with
the pre-edit `main.py` swapped back in (saved at `/tmp/r03b_main_pre.py`
before the edit), a telemetry row with a 120-char resource_id inserted,
filtered through the real API:

- **Pre-fix:** `GET /api/telemetry?resource_id=<120 chars>` →
  **422** `String should have at most 64 characters`.
- **Post-fix (same script, fixed file restored):** **200**, exactly
  1 item, `resource_id` the exact 120-char value.

## 3. Fix

**One line, `backend/app/main.py:909` only:**
`resource_id: str = Query("", max_length=64)` →
`resource_id: str = Query("", max_length=2048)`.

Verified by diff against the saved pre-edit copy (`/tmp/r03b_main_pre.py`):
exactly one line differs (909c909). The :916 exact-match filter is
unchanged; the endpoint's `require_user` gate is unchanged; the
`sanitize_telemetry` redaction behaviour is unchanged; no resource
limit was lifted. Values over 2048 chars are still rejected by the
query cap (422, no truncation, no 500). No migration — the 0017 column
already supports 2048; the query cap was the only remaining restriction.

### Changed files (isolated copy only, 2)

1. `backend/app/main.py` — one line: telemetry route's `resource_id`
   Query cap `max_length=64` → `max_length=2048` (line 909). Nothing
   else in main.py changed.
2. `backend/tests/test_r03b_telemetry_api_resource_id_cap.py` — NEW,
   14 tests (10 SQLite + 4 PostgreSQL, skip-if-gated on
   `CSX_R03_PG_URL`).

No other file in the copy differs from dev/ except the R03 files
(database.py one line, migration 0017, R03 test file), PROVENANCE.md,
and dev-side additions made after the copy time (ROLE_PERMISSION_MATRIX.md,
task-r04 report, HANDOVER/step2a/step3 chain files — other tracks'
later work in dev/, not this task's). Verified with `diff -rq`
excluding `__pycache__`/`.venv`/`runtime` (the only remaining diffs
are the `.pytest_cache` nodeids from test runs).

## 4. Exact test results

New test file `backend/tests/test_r03b_telemetry_api_resource_id_cap.py`:
**14 passed in 51.49s** (CSX_R03_PG_URL set; without it, 10 passed / 4 skipped).

| Test | Engine | Result |
|---|---|---|
| API filter path lengths: short (40 chars), exactly 64, long (120) — real collection, exact stored value, 200 not 422 | SQLite | 3 pass |
| API filter exactly 2048-char resource_id (direct row insert — a 2048-char filesystem path is not constructible under NAME_MAX) | SQLite | pass |
| oversized rejected: 2049 and 3000 chars → 422, stored 2048-char row still reachable by its full id | SQLite | 2 pass |
| shared-prefix long paths stay distinct through the API (first 100 chars identical, each filter returns only its own row) | SQLite | pass |
| Unicode long path (110 chars, données-✓-üñïçødé) through the API | SQLite | pass |
| exact match, no truncation: 64-char prefix of a 120-char id returns 0 items; full id returns 1 | SQLite | pass |
| unauthenticated filter by a 120-char id → 401 (authorization preserved) | SQLite | pass |
| API filter long path (120) — real collection + sync | PostgreSQL | pass |
| API filter exactly 2048-char id → 200 exact; 2049 → 422 | PostgreSQL | pass |
| shared-prefix long paths stay distinct through the API | PostgreSQL | pass |
| Unicode long path (110 chars) through the API | PostgreSQL | pass |

Existing regressions (isolated copy):
- `test_r03_telemetry_resource_id_width.py` (R03 file, CSX_R03_PG_URL set):
  **14 passed in 37.99s** (10 SQLite + 4 PostgreSQL).
- Telemetry/collection regression set (SQLite):
  `test_data_collection.py` +
  `test_data_collection_gate_d6_d7_telemetry_repair.py` +
  `test_data_collection_redaction.py` +
  `test_data_collection_gate_d1_redaction.py`:
  **100 passed in 245.20s**, 0 failed.

PostgreSQL legs used a throwaway role `r03b` + disposable database
`r03b_db` (TCP password auth, verified `TCP-SCRAM-OK` before the leg),
per the established pattern; both dropped after — verified 0 roles
named `r03b` and 0 databases named `r03b_db` remain.

Authorization, secret redaction and resource limits are preserved:
the endpoint's `require_user` gate is untouched (unauthenticated
filter is 401, pinned by test), `sanitize_telemetry` is untouched,
and no path-acceptance boundary or resource limit was widened.

## 5. Remaining limitations

- **Residual (inherited from R03, unchanged):** a pathological
  >2712-byte multibyte `resource_id` could still fail at index insert
  on PostgreSQL (index-tuple limit); no legitimate collection path
  approaches it (Linux PATH_MAX is 4096 bytes, real roots are tens
  of chars).
- The exactly-2048 test inserts its telemetry row directly rather
  than through a collection run: a 2048-char filesystem path cannot
  be constructed (NAME_MAX 255 per component). The column, the API
  cap and the filter are all exercised at exactly 2048; the
  collection path itself is covered at 120 chars (and at 110 Unicode).
- **This is verification of the isolated copy only** — the fix has
  NOT been ported to dev/. GPT 2 verifies this extension before
  accepting it; the port decision follows, with landing order R03
  (0017) first, then R05 (0018 down '0017'). When this lands in dev/,
  no pin-file change is needed for R03B itself (no migration, no head
  change); the R03 pin updates (0016 → 0017) are already owed by R03.

## 6. Cleanup

- Throwaway Postgres role `r03b` and disposable database `r03b_db`:
  DROPPED after the final test run — verified 0 roles named `r03b`
  and 0 databases named `r03b_db` remain.
- Scratch: `/tmp/r03b_precheck.py` (reproduction probe),
  `/tmp/r03b_main_pre.py` + `/tmp/r03b_main_fixed.py` (pre/post-edit
  main.py copies for the one-line diff proof), `/var/tmp/r03bt/*`
  short test bases, `/var/tmp/r03b-pgdata/*` per-test data dirs.
  The isolated copy `taskr03-fix/` is left in place with its
  PROVENANCE.md, the R03 report, and this report at
  `acceptance/task-r03b-telemetry-api-resource-id-cap.md`.

## 7. Process note (own error, caught and corrected)

During the pre-fix reproduction the restore step used a fallback
that copied the still-pre-fix file over the intended fixed copy, so
the file on disk was briefly the pre-fix version again. Caught
immediately (the post-swap diff was empty and line 909 still read
`max_length=64`), the one-line edit was re-applied, and the final
state was re-verified: diff against the saved pre-edit copy is
exactly line 909, and the post-fix probe returns 200 with the exact
row. No test was run against the wrong file state — the SQLite and
PostgreSQL legs ran after the re-verification.
