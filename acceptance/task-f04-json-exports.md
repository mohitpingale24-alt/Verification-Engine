# Task F04 — JSON Exports

**Date:** 2026-12-02 ~11:20 IST · **Track:** GOT 3 · **Worker:** F04 worker
**Hold:** GPT 2 confirmed before any run (Addendum 105): this track owns F04 and
this report file; GPT 2 verified the code read below exactly from the files
(all line numbers confirmed) and accepted the method. GPT 2 verifies this
report before F04 closes.
**Gate:** integrated/ at verified migration head 0022, R/M/I/O series closed.
**Scope:** verify JSON exports work for real — export actual application
records, independently compare exported contents against database records,
verify schema, completeness, authorization and redaction, verify row and
byte limits. CSV is F05's task, not this one; no CSV test was run here.

**Verdict on the task:** COMPLETE. All six JSON export kinds were verified
against direct database reads with zero field mismatches; the authorization
matrix behaved exactly as specified; no seeded secret leaked verbatim into
any export; both limits were tested genuinely (5,000-row boundary and the
10 MB boundary, each two-sided); parallel exports agree byte-for-byte; the
existing test file passes 16/16. No defect found. This is a verification
report only — **no PASS/ACCEPT claim for any candidate**; only an
independent qualification verdict can accept one.

## 1. Code verified (re-checked before relying on it)

- `integrated/backend/app/gaps_exports.py` (218 lines), registered at
  `main.py:2839` via `gaps_exports.register_export_routes(app, factory)`,
  before the frontend catch-all. Route:
  `GET /api/exports/{kind}?format=json|csv`; kinds: vulnerabilities,
  incidents, jobs, resources, releases, audit-logs.
- Gates: `require_user` on every kind (:153); audit-logs owner-only
  (:161 `workspace.admin_id` check → :163 403 "Only the workspace owner
  can export audit logs"). Matrix rows 1.8, 14.10, 15.6 agree.
- Rows: explicit allowlist per kind, then `redact_obj` as a second layer
  (:38 import; applied :72, :82, :93, :108, :114, :126); no DSN / token /
  target / password / secret column is selected; `SbomScan.target` is
  deliberately NOT an export kind (:18).
- Limits: `MAX_EXPORT_ROWS = 5000` (:44), `MAX_EXPORT_BYTES = 10 MB`
  (:45); 413s at :168 (row count, checked before rows are built) and
  :182 (bytes, checked after serialization).
- JSON shape: `{"kind", "count", "exported_at", "items": [...]}` (:191–193).
- Existing tests in `backend/tests/test_gaps_notify_search_exports.py`:
  4 export tests — `test_exports_json_and_csv` (:409),
  `test_export_csv_injection_neutralised` (:433),
  `test_export_size_limit` (:460),
  `test_export_auth_and_unknown_kind` (:472).
- Frontend: grep for `api/exports` in `frontend/src/` returns nothing —
  NO dedicated list-export control (see §10.5).

## 2. Method and environment

Five disposable legs, each a fresh SQLite app DB built from the integrated
models at head 0022 (`Base.metadata.create_all`, `auto_create_schema=False`)
served by a real uvicorn subprocess of the integrated app on a disposable
port, driven over real HTTP with httpx. Scratch: `/var/tmp/f04/`
(`serve.py`, `probe_f04.py`, `evidence.json`); `TMPDIR=/var/tmp`,
`PYTHONDONTWRITEBYTECODE=1`. All passwords/secrets in the probe were random
per-run values, never printed. Direct DB reads used a separate SQLAlchemy
session against the same DB file — independent of the app's session.

Probe-environment notes (not app findings): the sandbox egress proxy is
exported in env vars, and httpx honours it by default, so localhost
requests failed with `InvalidURL Invalid port` until every httpx client was
given `trust_env=False`. The first server-startup poll timed out on that
account and left one orphaned uvicorn behind; it was killed by hand (see
§10.3). Nothing about the app was changed to work around either.

## 3. Leg A — per-kind export vs direct DB read (field-by-field)

Seeded per kind (owner + collaborator created via the real API): 3
vulnerabilities, 3 incidents, 3 jobs, 2 resources, 2 releases, 3 audit rows
(snapshot: 5 audit rows including setup/login audit rows). Timestamps were
staggered out of id order (created_at 3000 / 1000 / 2000) so the
`created_at desc, id desc` ordering is genuinely tested. For each kind the
DB rows were snapshotted BEFORE the export (the audit-logs export writes a
row after reading — see §5), then every exported item was compared
field-by-field against its DB row, including nulls (`fixed_version`,
`started_at`, `finished_at`, `result_id`, `error`, `resolved_at`,
`source_digest`, `image_id`, `sbom_scan_id`, `actor_id`, `target_id`) and
booleans (`approved`, `cancel_requested`).

| Kind | HTTP | Content-Type | count | DB rows | count == items == DB | Order matches DB query | Field mismatches |
|---|---|---|---|---|---|---|---|
| vulnerabilities | 200 | application/json | 3 | 3 | yes | yes | 0 |
| incidents | 200 | application/json | 3 | 3 | yes | yes | 0 |
| jobs | 200 | application/json | 3 | 3 | yes | yes | 0 |
| resources | 200 | application/json | 2 | 2 | yes | yes | 0 |
| releases | 200 | application/json | 2 | 2 | yes | yes | 0 |
| audit-logs | 200 | application/json | 5 | 5 | yes | yes | 0 |

**Total field mismatches: 0.** Schema on every response: exactly the keys
`count`, `exported_at`, `items`, `kind`; `kind` echoes the requested kind;
`exported_at` parses as an ISO timestamp with timezone (e.g.
`2026-12-02T05:48:28.222083+00:00`); `Content-Disposition: attachment;
filename="cloudsentinel-{kind}-20261202.json"`. Item key sets are exactly
the allowlists in §1 (e.g. vulnerabilities: advisory_id, component_name,
component_version, created_at, fixed_version, id, scan_id, severity,
summary; resources: content_sha256, details, external_id, first_seen_at,
id, kind, last_change, last_seen_at, name, source_id — note the resource
view exposes no `created_at`, so ordering for resources was verified via
item-id order against the DB query order). No secret column name appears in
any item.

Caveat, stated plainly: the field-by-field comparison for free-text fields
applied `redact_text` (the code's own function) to the DB value before
comparing. The independent redaction evidence is §4, not this table.

## 4. Redaction — no seeded secret leaks verbatim

Seeded secret-bearing values: DSN `postgres://app:s3cret-pw@db.internal:5432/payments`
(incident message, vulnerability summary, resource details endpoint),
`password=hunter2` (vulnerability summary), `token=ghp_f04secretABC123`
(incident title), `api_key=AKIAIOSFODNN7EXAMPLE` (job message),
`ghp_f04secret123` (resource details `token` key), `tok_f04abc` (audit
details `token` key). Every export body was scanned for each value verbatim:

| Secret | vulnerabilities | incidents | jobs | resources | releases | audit-logs |
|---|---|---|---|---|---|---|
| `s3cret-pw` | absent | absent | absent | absent | absent | absent |
| `hunter2` | absent | absent | absent | absent | absent | absent |
| `ghp_f04secretABC123` | absent | absent | absent | absent | absent | absent |
| `ghp_f04secret123` | absent | absent | absent | absent | absent | absent |
| `AKIAIOSFODNN7EXAMPLE` | absent | absent | absent | absent | absent | absent |
| `tok_f04abc` | absent | absent | absent | absent | absent | absent |

Observed transforms (what the export actually contains):

- Incident message: `postgres://app:[redacted]@db.internal:5432/payments leaked in log`
  — DSN password redacted, scheme/user/host/database preserved.
- Vulnerability summary: `call me at password[redacted] for details` —
  the value after `password=` redacted.
- Resource details: `{"token": "[redacted]", "note": "plain", "endpoint":
  "postgres://app:[redacted]@db.internal:5432/payments"}` — sensitive dict
  keys replaced wholesale, plain values untouched, DSN password redacted
  inside a non-sensitive key's value.
- Audit details `token` key likewise `[redacted]`; the incident title
  `token=ghp_f04secretABC123…` did not survive verbatim (the token value
  was redacted by the pattern matcher).

## 5. Audit — the `audit.exported` row

Exporting audit-logs writes exactly one audit row with action
`audit.exported` and details `{"kind": "audit-logs", "format": "json",
"rows": <n>}`, committed after the rows are built. Observed: audit rows
7 → 8 across one audit-logs export, the single new row was
`audit.exported`, and its id was NOT among the export's own items. (The
snapshot in §3 held 5 audit rows; two audit-logs exports ran between the
snapshot and this check — one in the per-kind loop, one in the redaction
scan — each writing one row, hence 5 → 7 before the checked export.)

## 6. Authorization matrix (all over real HTTP)

| Caller | vulnerabilities | incidents | jobs | resources | releases | audit-logs |
|---|---|---|---|---|---|---|
| Unauthenticated | — | — | 401 | — | — | 401 |
| Collaborator | 200 | 200 | 200 | 200 | 200 | **403** |
| Owner | 200 | 200 | 200 | 200 | 200 | 200 |

Plus: unknown kind → 404; `format=xml` → 422; no `format` parameter → 200
(defaults to JSON). All exactly as specified.

## 7. Limits — tested genuinely, two-sided

### 7.1 Row limit (MAX_EXPORT_ROWS = 5000)

- Exactly 5,000 vulnerability rows (bulk insert, disposable DB):
  **200, count 5000, payload 1,448,994 bytes** — the boundary exports.
- 5,001 rows: **413**, body
  `{"detail":"Export refused: 5001 rows exceeds the 5000-row export
  limit; narrow the workspace data first"}`, payload 105 bytes — an error
  document, no items streamed.

### 7.2 Byte limit (MAX_EXPORT_BYTES = 10 MB = 10,485,760 bytes)

- 1,500 rows × 6,000-char summaries: **200, count 1500, payload
  9,432,494 bytes** (under the limit).
- 1,800 rows × 6,000-char summaries (same DB, 300 rows added):
  **413**, body `{"detail":"Export refused: the export exceeds the
  10 MB limit"}`, payload 63 bytes — refused before streaming, not
  truncated mid-body.

## 8. Concurrency

- **Parallel exports, per-thread login (leg D):** 10 simultaneous
  vulnerability exports: 9 × 200 with count 50; the tenth thread's *login*
  was answered 429 by the app's login rate limiter, so its export was 401
  ("Sign in to continue"). That is the rate limiter doing its job on 10
  simultaneous logins, not an export defect — every authenticated export
  agreed.
- **Parallel exports, shared session (leg D2):** one login, the session
  cookie shared across 10 threads: **10/10 × 200, count 50, payload
  14,542 bytes on all ten** — byte-identical responses.
- **Export during concurrent writes (leg D):** a writer thread inserting
  audit rows while 5 audit-logs exports ran: **5/5 × 200**, and in every
  response `count == len(items)` (32, 51, 72, 90, 111 — rising as rows were
  added). Each export is internally consistent; no torn or half-counted
  response was observed. No snapshot-consistency guarantee is claimed
  beyond that: a later export simply sees the later rows.

## 9. Existing tests

Full file `backend/tests/test_gaps_notify_search_exports.py`:
**16 passed, 0 failed in 24.68s**
(`TMPDIR=/var/tmp PYTHONDONTWRITEBYTECODE=1 python -m pytest
backend/tests/test_gaps_notify_search_exports.py -q -p no:cacheprovider`).
The file holds 16 test functions; the 4 export tests (§1) are included in
the 16 and all pass.

## 10. Failures, limitations, and observations

1. **No defect found.** Every check above passed on its first genuine run
   except the probe issues in (2) and (3), which were probe-side, not app
   behaviour.
2. **Probe bug 1 (fixed):** the first run timed out starting the server —
   httpx was routing localhost through the sandbox egress proxy from env
   vars. Fixed with `trust_env=False` on every httpx client; no app change.
3. **Probe bug 2 (fixed):** the ordering check assumed every item carries
   `created_at`; the resource view does not expose it. Fixed by comparing
   item-id order against the DB query order for all kinds.
4. **Orphaned probe server (cleaned up):** the timed-out startup poll in
   (2) raised out of the server constructor before `stop()` could run,
   leaving one uvicorn (PID 8051) and its temp dir behind. Killed by hand;
   verified afterwards: no `serve.py` processes, no `/var/tmp/f04-*` temp
   dirs remain. All other servers stopped cleanly via `stop()`.
5. **No frontend control for list exports (coverage limitation, not a
   defect):** no `api/exports` reference exists in `frontend/src/` — the
   download links in the UI belong to the analysis / evidence-review /
   recovery-execution export routes, not to these list endpoints. List
   exports are API-only as built; whether the UI should expose them is a
   product decision, not something F04 can verify into existence.
6. **CSV not tested** — F05's task. The 413/403/404/422 behaviours in §6–§7
   were verified for JSON only.
7. **SQLite only.** All legs ran against disposable SQLite app DBs. The
   export code is engine-agnostic (the same SQLAlchemy queries), but no
   Postgres leg was run, so Postgres parity is NOT verified here.
8. **Scope of the redaction claim:** §4 shows pattern-based redaction of
   the seeded secret forms and wholesale replacement of sensitive dict
   keys. A free-text value that matches no redaction pattern (e.g. a bare
   random token with no `token=`/`password=`/DSN context) would pass
   through verbatim — that is the redactor's design (allowlisted columns +
   pattern redaction), not a leak of a secret *column*; no secret-bearing
   column is ever selected for export.
9. **Exported-at freshness not asserted:** `exported_at` was verified to
   parse as an ISO timestamp, not compared against the request clock.

## 11. Changed files and verification

- **Changed files in any project tree: none.** The only file written by
  F04 is this report:
  `integrated/acceptance/task-f04-json-exports.md`.
- Scratch (disposable, for GPT 2's re-inspection, all under `/var/tmp/f04/`):
  `serve.py` (disposable server entry), `probe_f04.py` (driver),
  `evidence.json` (machine-readable step records for legs A, B, C, D, D2).
- Cleanup verified: no `serve.py` processes, no `/var/tmp/f04-*` temp
  dirs, no listeners left behind; no disposable Postgres roles or
  databases were created (SQLite legs only); no credentials recorded (all
  passwords/secrets were random per-run values and are not reproduced
  here). No Mac deployment, no shared runtime touched.

## 12. Acceptance

F04 is complete: all six JSON export kinds verified field-by-field against
direct database reads (0 mismatches), schema verified, authorization
matrix run, redaction checked with seeded secrets, row and byte limits
tested genuinely on both sides of each boundary, concurrency observed,
existing tests 16/16 green, report filed. No defect found, no step
simulated, no control weakened.

This is verification only — **no PASS/ACCEPT claim for any candidate**.
Only an independent qualification verdict can accept one.

— Task F04 worker (GOT 3), 2026-12-02 ~11:20 IST
