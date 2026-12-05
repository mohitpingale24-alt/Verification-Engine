# Task F05 — CSV Exports

**Task:** F05 (F-series, application functionality verification). **Hold:** GPT 2,
Addendum 108 (confirmed 2026-12-02 ~11:13 IST; gate met — integrated/ at
verified migration head 0022). **Worker:** MUSE 1. **Date:** 2026-12-02.
**Target:** `~/workspace/eri_data_collection/integrated/` only.
**Report:** this file, `integrated/acceptance/task-f05-csv-exports.md`
(the only file written by this task; no production source was modified).

## Verdict

**CSV exports work for real. 222/222 independent checks passed, 0 failed,
no defect found.**

- **Content:** all six kinds (`vulnerabilities`, `incidents`, `jobs`,
  `resources`, `releases`, `audit-logs`) export genuine records as CSV and
  JSON over the real HTTP API. Commas, quotes and embedded newlines round-trip
  exactly through an independent `csv.reader` parse; Unicode (Devanagari,
  CJK, emoji) round-trips byte-exact as strict UTF-8; CSV and JSON agree
  row-for-row.
- **Formula injection:** every dangerous cell is neutralised — `=`, `+`,
  `-`, `@`, tab- and CR-prefixed, including with leading spaces — by a `'`
  prefix that survives parsing; plain cells are untouched; no raw formula
  cell survives at any cell boundary.
- **Redaction:** every seeded secret (API key, password, JWT, AWS AKIA key)
  is absent from every export in both formats; `[redacted]` appears in the
  right rows and fields, including inside a `details` dict. No secret-named
  column appears in any header.
- **Authorization:** unauthenticated 401; collaborator may export the five
  open kinds but gets 403 on `audit-logs` (both formats); owner exports
  `audit-logs` and exactly one `audit.exported` row is written. Unknown kind
  404, bad format 422.
- **Limits:** exactly 5,000 rows exports (200, count 5000); 5,001 rows is
  refused 413 naming the 5,000-row limit (both formats); a single ~11 MB
  field is refused 413 naming the 10 MB limit (both formats). Nothing is
  streamed on refusal.
- **Empty exports:** five kinds return the single `(no rows)` CSV row and
  JSON count 0.
- **Frontend:** no control exists — the list exports are API-only (see §5).
  Recorded as a coverage limitation, not a defect: the API is the whole
  surface, and it was verified live.

Two limitations are recorded explicitly (§5): no UTF-8 BOM is emitted
(Excel on Windows will mis-decode non-ASCII cells), and the `audit-logs`
export is self-observing (each export writes one `audit.exported` row, so
a later export's count is one higher).

No qualification verdict is claimed. This is a local lab verification on
disposable resources; it says nothing about production or cloud behaviour.

## Environment and method

- **App:** `integrated/` at migration head **0022** (verified on each leg's
  disposable app DB: `alembic_version` = `0022`). Three fresh disposable
  app DBs, one per leg, under `~/workspace/f05-work/leg1|leg2|leg3/`; the
  only databases migrated are those three disposable SQLite files. No
  shared Postgres, no shared runtime, no dev/app-gaps/mseries/frozen writes.
- **Probe:** own script `~/workspace/f05-work/probe_f05.py` (run with
  `dev/.venv` python, `PYTHONPATH=integrated`,
  `TMPDIR=~/workspace/f05-work/tmp`, cwd `integrated/`). It drives the real
  HTTP API via `TestClient` (`worker_enabled=False`, the
  `gate_helpers.workspace` settings shape), seeds genuine records through
  the app's own models, and verifies with this script's own `csv`/`json`/
  UTF-8 code — never the app's serialisers. Full per-check results are in
  `~/workspace/f05-work/f05_results.json` (222 checks).
- **Exact command:** `cd ~/workspace/eri_data_collection/integrated &&
  TMPDIR=/home/hatch/workspace/f05-work/tmp
  PYTHONPATH=/home/hatch/workspace/eri_data_collection/integrated
  /home/hatch/workspace/eri_data_collection/dev/.venv/bin/python
  /home/hatch/workspace/f05-work/probe_f05.py`
  (final run: 222 checks, 222 passed, 0 failed, ~120 s wall).
- **Seeded content (leg 1):** 12 incidents (formula titles, an
  escaping title, a Unicode title, secret/JWT/AKIA messages), 3 jobs, 1
  vulnerability, 1 release, 1 resource, 1 audit row — all real rows in the
  disposable DB, created through the app's own ORM models. Secret values
  used (fake, probe-only): `SK-SECRET-VALUE-12345`, `hunter2!`,
  `JOB-SECRET-999`, `RELEASE-SECRET`, `RESOURCE-SECRET`,
  `AUDIT-SECRET-1`, `AKIAIOSFODNN7EXAMPLE`, and a fake JWT
  `eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123def456`.

## 1. Content — escaping, Unicode, CSV/JSON agreement

For each of the six kinds, both formats were fetched over real HTTP:

- CSV returns 200 with media type `text/csv`; JSON returns 200 with
  `application/json`; `Content-Disposition` is
  `attachment; filename="cloudsentinel-{kind}-20261202.{fmt}"`
  (today's UTC date, verified).
- CSV header is exactly the allowlisted columns for the kind (see
  `gaps_exports.py::_rows`); no header contains a secret-named column
  (`dsn`, `token`, `target`, `password`, `secret`, `config`, `params` —
  none present in any kind).
- JSON shape is `{kind, count, exported_at, items}`; JSON `count` equals
  the CSV data-row count for every kind except `audit-logs` (see §5 — the
  CSV export itself writes one audit row, so the JSON fetched after it
  counts one more).
- Ordering is newest first: the exported incident ids are exactly the
  seeded ids in reverse insertion order.
- **Escaping:** the message `comma, "quoted" and\nnewline` parses back
  byte-identical through `csv.reader` (the raw CSV quotes the cell and
  doubles the embedded quotes, as RFC 4180 requires).
- **Unicode:** the title `मोहित 日本語 🔒 ünïcödé` and message
  `emoji 🔒 and CJK 日本語` parse back exactly; the body decodes as
  strict UTF-8 for every kind.
- **CSV/JSON agreement:** the 3 job rows match the 3 JSON items exactly
  (same redacted values both ways).

## 2. Formula injection protection

Parsed cells (via `csv.reader`, not substring matching on raw text):

| Seeded title | Exported cell |
|---|---|
| `=2+5+cmd|'calc` | `'=2+5+cmd|'calc` |
| `@SUM(A1:A10)` | `'@SUM(A1:A10)` |
| `\t=HYPERLINK("http://evil.test")` | `'\t=HYPERLINK("http://evil.test")` |
| `+2+2` | `'+2+2` |
| `-2+3` | `'-2+3` |
| `  =spaced-formula` | `'  =spaced-formula` |
| `\r=cr-formula` | `'\r=cr-formula` |
| `plain title` | `plain title` (unchanged) |
| `मोहित 日本語 🔒 ünïcödé` | unchanged |

- The `'` prefix is part of the cell text and survives parsing; the
  leading spaces/tabs/CR are preserved after the quote (the guard strips
  them only to decide, then prefixes the original text — matching
  `_csv_cell` in `gaps_exports.py:50`).
- A scan of every parsed cell in the incidents export finds **no** cell
  whose first character is `=`, `+`, `-`, `@`, tab or CR — no raw formula
  survives at any cell boundary.
- The same `+2+2` neutralisation was verified in the jobs export
  (`'+2+2` in the job message cell).

## 3. Redaction

Every seeded secret value is absent from **all six** exports in **both**
formats (checked per kind, per secret, per format — 96 checks). The exact
redacted forms observed in the exports:

- `api_key=SK-SECRET-VALUE-12345 and password=hunter2!` →
  `api_key[redacted] and password[redacted]`
- `token eyJhbGciOi… here` → `token [redacted] here`
- `key AKIAIOSFODNN7EXAMPLE here` → `key [redacted] here`
- `api_key=JOB-SECRET-999` → `api_key[redacted]`
- Resource `details` dict `{"note": "password=RESOURCE-SECRET",
  "plain": "ok"}` → `{"note": "password[redacted]", "plain": "ok"}`
  (the dict is redacted field-by-field; the plain value survives).
- Audit `details` `{"note": "api_key=AUDIT-SECRET-1"}` → redacted the
  same way in the `audit-logs` export.

`[redacted]` appears in the incidents, jobs, resources, releases and
`audit-logs` CSVs — exactly the kinds/fields that carried secrets.

## 4. Authorization and limits

**Authorization (leg 1, same DB):**

- Unauthenticated `GET /api/exports/jobs` → **401**.
- Unknown kind `/api/exports/bogus` → **404**; `?format=xml` → **422**.
- Collaborator (added via `/api/team`, logged in as
  `collab@example.test`): `vulnerabilities`, `incidents`, `jobs`,
  `resources`, `releases` all **200**; `audit-logs` **403** in both JSON
  and CSV.
- Owner: `audit-logs` **200**; exactly one `audit.exported` row written
  for that export, details `{"kind": "audit-logs", "format": "json",
  "rows": 8}`.

**Limits (leg 2, fresh DB):**

- Exactly 5,000 audit rows (4,999 seeded + 1 from workspace setup) →
  **200**, JSON `count: 5000`.
- One more row (5,001) → **413** in both formats, body:
  `Export refused: 5001 rows exceeds the 5000-row export limit; narrow
  the workspace data first`.
- One job with an ~11 MB message (11,534,336 `x` characters; row count
  1, so the row check passes and the bytes check is isolated) → **413**
  in both formats, body names the 10 MB limit. The refusal carries no
  rows — nothing is streamed.

**Empty exports (leg 3, fresh DB):** `vulnerabilities`, `incidents`,
`jobs`, `resources`, `releases` each return the single CSV row
`["(no rows)"]` and JSON `{count: 0, items: []}`. `audit-logs` is
non-empty (the workspace-setup audit rows exist) — count ≥ 1, as
expected.

## 5. Frontend, scope, and limitations

- **Frontend:** no control calls this API. A search of `frontend/src`
  (`*.tsx`, `*.ts`) and the built `frontend/dist` (`.js`, `.html`) for
  `/api/exports` returns zero hits. The only `exports` hit in the
  frontend is `Inventory.tsx`, which is the import-inventory dialog
  (importing an inventory export file) — not this API. **The list
  exports are API-only.** This is a coverage limitation, not a defect:
  the API is the whole surface, and it was verified live. (For
  comparison, the F03 report records the search palette calling
  `/api/search` from `App.tsx` — no equivalent call exists for exports.)
- **No UTF-8 BOM:** the CSV payload is UTF-8 with no byte-order mark
  (verified: first bytes are not `EF BB BF`). Spreadsheet parsers that
  detect UTF-8 (LibreOffice, Python `csv`, Google Sheets) read it
  correctly; Excel on Windows without a BOM will mis-decode non-ASCII
  cells (the Devanagari/CJK/emoji titles). Recorded as a compatibility
  limitation; the module does not specify a BOM, and changing the
  payload is out of this task's scope.
- **Self-observing audit-logs export:** exporting `audit-logs` writes
  one `audit.exported` audit row (by design, `gaps_exports.py`), so a
  second export's count is one higher than the first's. The probe's
  JSON-vs-CSV count check accounts for exactly +1. This is observed
  behaviour, not a defect — but it means `audit-logs` exports are never
  exactly reproducible across consecutive calls.
- **Scope:** this task covers the six list-export kinds in
  `gaps_exports.py`. The per-record JSON exports (analysis, lab-run,
  evidence-review, certificate, policy recheck) are JSON-only by
  construction (e.g. `/api/analyses/{id}/export` returns `.json` with no
  format parameter) and belong to F04's JSON-export scope, not F05.
- **Probe corrections (not app defects):** the first run failed 3
  checks from the probe's own wrong assumptions — the collaborator login
  used the test file's local password (`Collab test passphrase 42`)
  instead of the `gate_helpers` helper's (`Colleague passphrase 42`);
  the ordering check compared UUIDs lexicographically instead of
  reverse insertion order; the audit-logs count check did not account
  for the self-observing +1. All three were corrected in the probe and
  re-run to green. A second run failed 2 limit checks because the
  workspace setup itself writes an audit row (5,000 seeded + 1 setup =
  5,001); the probe now tops up to exactly 5,000 from the measured
  count, and a job insert failed on a foreign key because it used a
  bogus `created_by` — both fixed in the probe, re-run to green.

## Files changed

Exactly one file: `integrated/acceptance/task-f05-csv-exports.md`
(this report). No production source was modified. Evidence: the probe
`~/workspace/f05-work/probe_f05.py` and its full results
`~/workspace/f05-work/f05_results.json` (222 checks, 222 passed,
0 failed); disposable app DBs under `~/workspace/f05-work/leg1|leg2|leg3/`.

YAYAYAY
