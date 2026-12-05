# Task I07 — Global search, JSON/CSV exports, evidence (FINAL — CLOSED)

**Status: CLOSED — file work complete, module-level and live HTTP
verification green, test-file review done.**
Owner: Max (GPT 2). Report: `integrated/acceptance/task-i07-search-exports-evidence.md`.

## 1. What I07 owns (I01 §10.7)

- `backend/app/gaps_search.py` + `backend/app/gaps_exports.py` — port as-is.
- `backend/app/evidence_monitoring.py` — dev/ base + I06's collector_stale
  transplant.
- Verify search never returns secrets and export injection/size-limit
  behaviour.
- Review (does not own) the search/export assertions in
  `test_gaps_notify_search_exports.py`.

## 2. Port verification — done

- `gaps_search.py` and `gaps_exports.py` in integrated/ are byte-identical
  to app-gaps/' versions (`cmp`, both files). They arrived via I03's
  foundation copy (mseries/ → integrated/); dev/ has no such files.
- `evidence_monitoring.py`: dev/ vs app-gaps/ differ in exactly one import
  + one `notify(db, kind="collector_stale", ...)` call in the
  `except MonitoringError` branch. I07 owns this file, so the transplant
  was applied directly from the app-gaps/ diff: integrated/'s file is now
  byte-identical to app-gaps/' (`diff` empty), and the diff vs dev/ is
  exactly the import + the call. `datetime`/`timezone` were already
  imported in dev/'s file, so no further import was needed. The `notify()`
  signature matches the call exactly
  (`notify(db, *, kind, title, body, link, record_id, dedupe_key, user_id)`),
  and its docstring confirms the call-site properties the transplant relies
  on: title/body pass through redaction, the write runs inside a SAVEPOINT
  so a notification failure rolls back only the notification, never the
  audit row, and the dedupe_key is unique (once per monitor per day).
  I06's spec, when it lands, must confirm this matches; if it differs,
  this file is adjusted. No other file was touched by I07.

## 3. Tests run on integrated/ — done

- Evidence-monitoring behaviour files
  (`test_evidence_monitoring_core.py`, `test_evidence_monitoring_application.py`,
  `test_evidence_monitoring_capacity.py`, `test_4d4_monitoring_authorization.py`):
  **98 passed in 165.07s**.
- Evidence-monitoring migration files
  (`test_evidence_monitoring_migration.py`, `test_evidence_review_migration.py`):
  **36 passed, 2 failed** — both failures are the known head-pin asserts
  (`'0022' == '0018'`), I09's to retarget.

## 4. Module-level verification — done (33/33)

Probe `~/workspace/i07-verify/verify_i07.py` on a disposable SQLite DB at
head 0022 (fresh Alembic upgrade, cfg.attributes set explicitly), seeded
with secret-bearing rows (password=/DSN-password/ghp_/AKIA/api_key=
patterns redact_obj is designed to catch):

- `_csv_cell`: 12/12 — `=`, `+`, `-`, `@`, tab/CR/space-prefixed formulas
  all prefixed with `'`; safe values, empty and None unchanged;
  non-leading `+` untouched.
- `_to_csv`: formula cells neutralised in the emitted CSV.
- `search_type` (incidents / jobs / vulnerabilities): no secret VALUE in
  the returned items, seeded row returned in each case; searching for a
  secret value itself does not surface it (the row matches on the raw
  title, the returned title is redacted).
- `_rows` export (incidents / jobs / vulnerabilities / audit-logs /
  resources): no secret VALUE in any row, seeded row returned in each case.
- Limits: `MAX_EXPORT_ROWS` 5000, `MAX_EXPORT_BYTES` 10 MB;
  search default 20 / max 50 (from `_DEFAULT_LIMIT` / `_MAX_LIMIT`).

## 5. Live HTTP verification — done (24/24)

Probe `~/workspace/i07-verify/verify_i07_live.py` (TestClient on
integrated/, disposable SQLite DB, own seeds — not a re-run of the test
file). The routes are registered (I02) and the test file is ported (I06):

- Search: no SECRET value, no AKIA key, no `password` in the response;
  200; incidents group present; items carry exactly the allowlisted
  fields {type, id, title, link, snippet, created_at}; q-too-short and
  bogus-type 422; unauthenticated 401.
- Exports: incidents JSON 200 with no SECRET; CSV formula cells
  neutralised (`'=2+5+cmd`, `'@SUM(A1:A10)`), no raw formula at any cell
  boundary, plain titles unchanged.
- Auth: bogus kind 404; xml format 422; collaborator exports jobs 200
  but audit-logs 403 (JSON and CSV); unauthenticated 401.
- Row-count limit: 5001 audit rows → 413 naming the 5000 limit.
- **Byte limit: a ~12 MB payload (200 audit rows × 60 KB) → 413 for
  both JSON and CSV.** The test file does not cover this (§6).

## 6. Test-file review — done

`test_gaps_notify_search_exports.py` was read in full. Its search/export
assertions are adequate and correctly targeted: all ten search types
with exactly the allowlisted fields; keyset pagination through three
pages + validation 422s; secrets (DataSource config password/DSN, DSN
in an incident title, AKIA key in a job message) absent from the search
body; JSON + CSV exports for five kinds + audit-logs; formula injection
neutralised at cell boundaries; the 5000-row limit (5001 rows → 413);
auth (collaborator 403 on audit-logs, unauthenticated 401, bogus kind
404, xml 422). **One gap:** the 10 MB byte limit is not covered by any
test in the file — verified by the live probe above (§5) instead. The
file runs 15/1 in integrated/ (parent's run); the one failure is
`test_migration_0017_metadata_and_table`, the known-stale pin
(FileNotFoundError for `0017_gaps_notifications.py`, now 0020) — I09's
to retarget. I06 confirmed the `collector_stale` transplant matches
(app-gaps/ diff empty); nothing to adjust.

## 7. Closure

All I07 work is done. No pin touched by I07. No app code changed beyond
the evidence_monitoring.py transplant (§2). dev/, app-gaps/, mseries/
untouched. No qualification claim — fresh freeze + full independent
qualification still owed before any Mac deployment.
