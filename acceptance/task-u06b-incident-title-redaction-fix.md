# Task U06B — Incident-Title Redaction Fix (U06 D1)

**Status: FIX COMPLETE, verified live.**
**No fix beyond the five ordered pieces was applied. No migration change — head stays 0022.**
**No PASS / ACCEPT claim for any candidate — only an independent qualification verdict can accept one.**

- Target: `integrated/` at migration head 0022 (22 migration files, 37 tables).
- Hold / verification authority: GPT 2 (Addendum 151 confirmed the hold, code read, method, and all three rulings).
- Worker: MATATA (Task U06B worker). Report filed: 2026-12-02.
- Fix ordered by GPT 2, Addendum 148: U06 D1 is a genuine defect — API-created incident titles were stored and returned verbatim, carrying a detectable secret. Fix is redact-without-seal, no migration.
- Fix base: fresh copy of `integrated/` taken at the go-ahead. `main.py` md5 at copy time `302214c4…` — the tree moved on since U03B's `d48f50c3…` (another task landed a `main.py` change between the U03B fix and this copy; the U03B hunks are present in the base, verified at :1388 and :1619). Line numbers below are the fix-base numbers; the hold read's numbers (:2178/:1440/:1942) shifted with that landing.

## 1. The fix — exact diffs (two source files + one new test file)

Only `backend/app/main.py`, `backend/app/database.py`, and the new
`backend/tests/test_u06b_incident_title_redaction.py` were changed.
Verified by `diff` of the copy against the real tree before landing, and
by md5 after landing (see §5). No other file in `integrated/` was touched.

### 1.1 API: `create_incident` — `backend/app/main.py:2183` (was :2182 in the fix base; the added import line shifts it by one)

Before:
```python
record = Incident(source_id=body.source_id, kind=body.kind,
                  severity=body.severity, title=body.title,
                  message=body.message, resource_id=body.resource_id,
                  details=body.details, created_by=user.id)
```
After:
```python
from .data_collection.redact import redact_obj, redact_text
...
record = Incident(source_id=body.source_id, kind=body.kind,
                  severity=body.severity, title=redact_text(body.title),
                  message=redact_text(body.message), resource_id=body.resource_id,
                  details=redact_obj(body.details), created_by=user.id)
```
The import is function-local, following the existing SBOM pattern
(`main.py:1020`, `:1165`, `:981`). The audit call already passes only
`{kind, severity}` — no change needed there. Schema check
(`schemas.py:448` `IncidentCreate`): title is a required str, message
defaults to `""`, details defaults to `{}` — `redact_text` / `redact_obj`
are safe on all three, no `None` path.

### 1.2 API: `link_finding_to_incident` — `backend/app/main.py:1438`

This is the second path with the same gap, found in the hold read: a
caller-supplied `body.title` was stored verbatim. Before:
```python
title = body.title or (f"Vulnerability {finding.advisory_id} in "
                       f"{finding.component_name} {finding.component_version}")
record = Incident(kind="vulnerability", severity=body.severity,
                  title=title, message=body.message,
```
After:
```python
from .data_collection.redact import redact_text
...
title = redact_text(body.title or (f"Vulnerability {finding.advisory_id} in "
                       f"{finding.component_name} {finding.component_version}"))
record = Incident(kind="vulnerability", severity=body.severity,
                  title=title, message=redact_text(body.message),
```
The default title is server-generated from the finding (advisory /
component — no secret), but redacting the computed title covers both
branches in one line. The `details` here are server-built from the
finding (advisory/component/scan ids) — no caller text, no change.

### 1.3 Model docstring — `backend/app/database.py:584`

The `Incident` docstring listed only two producers. Now:
```python
Producers: scan failure (service._fail_scan), operator report
(POST /api/incidents), and finding link
(POST /api/vulnerabilities/{finding_id}/incidents).
```
One line, same defect area (Addendum 151 ruling (b)). No sealed column
exists on the model — no migration, as ruled.

### 1.4 `_fail_scan` — NO CHANGE (verified clean)

`data_collection/service.py:1922`. The title is
`f"SBOM scan failed for {target[:120]}"` where `target` is `scan.target`
— already the redacted display copy (stored redacted at scan creation).
The message is the `error` argument, and all seven call sites (:1608,
:1621, :1642, :1664, :1680, :1689, :1883) already wrap it in
`redact_text(...)` before passing it. Both fields are redacted upstream.
Verified live in the probe (§3): a scan whose target carries a
keyword-anchored secret fails, and the resulting incident title is the
redacted target with no marker.

### 1.5 New regression test — `backend/tests/test_u06b_incident_title_redaction.py`

Four tests (Addendum 151 ruling (c)); all secrets are fabricated test
strings, never real credentials:
- DSN title / `password=` message / DSN detail via `POST /api/incidents`
  → stored and returned redacted, marker absent from response, DB row
  and list; the clean `note` detail survives.
- Clean incident passes through unchanged (title, message, details).
- Finding-link with a DSN title/message → redacted in response and DB,
  `finding_id` linked.
- Finding-link without a title → the clean server default title
  (`Vulnerability GHSA-u06b-test-0001 in pkg 1.0`).

## 2. The D1 reproduction, before and after

Before (U06 run 8, GPT 2 Addendum 148): `POST /api/incidents` with title
`postgres://ops:u06-secret-marker-7f3a@db.internal/x` → 201, incident
`dc265938-bc91-41f8-b7dc-d242121faa67`, title stored and returned verbatim.

After (this probe, marker `u06b-secret-marker-2e8f`): the same shape of
request returns and stores (exact observed values):
- title: `postgres://ops:[redacted]@db.internal/x`
- message: `operator note password[redacted]`
- details: `{'dsn': '[redacted]', 'note': 'clean'}`

Note the two redaction forms: `redact_text` keeps the DSN shape with the
password replaced (title), while `redact_obj` replaces a whole secret
value with the bare `[redacted]` (details). Both carry no marker.

## 3. Live verification — disposable copy, 21/21 checks

Probe `~/workspace/u06b-work/verify_u06b.py` (port 8052, disposable SQLite
DB, real embedded worker, marker `u06b-secret-marker-2e8f`). Evidence
`~/workspace/u06b-work/evidence/u06b.json` (21 passed, 0 failed); log
`~/workspace/u06b-work/probe-run-1.log` (final run; two earlier runs
caught and fixed probe bugs, see §4). No browser leg: the fix is
API/storage behaviour, covered live here and by the new pytest file.

| Leg | Checks | Result |
| --- | --- | --- |
| SETUP | owner setup, PG destination allowlisted, PG source with marker DSN | 3/3 |
| D1 | API incident 201 + returned/stored/listed redacted; clean passthrough; finding-link redacted (response + DB) + default title; collection root; secret-target scan 201 + fails; scan target redacted + sealed; scan-failure incident title is the redacted target | 13/13 |
| H | DSN password sealed (not in config); marker absent from audit details, notifications, jobs, incidents; `incident.reported` audit event is exactly `{"kind": "u06b-test", "severity": "low"}`; incidents + audit-logs exports (json) carry no marker | 5/5 |

The finding row for the finding-link leg was seeded directly in the DB
(the same technique the app's own 7b tests use — the route under test
only reads the row). The scan-failure incident's observed title:
`SBOM scan failed for /home/hatch/workspace/u06b-work/fixture-dir/password[redacted]`.

## 4. Probe bugs fixed along the way (not app defects)

Three probe-side fixes across the three runs; the app behaved correctly
in each case and the checks were wrong:
1. PG source creation used `kind: "postgres"` + `config.dsn` → 422.
   The real shape is `kind: "postgres_db"` + top-level `dsn`, after the
   destination is approved on the allowlist first (the U06 G-leg flow).
2. The audit-event query used columns `kind`/`record_id`; the table's
   columns are `action`/`target_id` — the query crashed with
   `no such column: kind`. Fixed; the event is exactly `{kind, severity}`.
3. The secret-bearing scan target: a literal `"<redacted>"` path component
   and a bare `scan-<MARKER>` component are NOT detectable secrets —
   `redact_text` correctly leaves both alone (the redactor only redacts
   keyword-anchored values, known token formats and DSNs; a bare word
   containing "secret" is not a credential). The honest check uses a
   keyword-anchored value, `password=<MARKER>`, which the redactor does
   redact. The stored target then reads `password[redacted]` with sealed
   set, and the marker sweep passes.

## 5. Regression suites — 70 passed, 0 failed, log retained

Command (from the copy's `backend/`, `TMPDIR=/var/tmp`):
`pytest tests/test_gaps_notify_search_exports.py tests/test_nf2_incident_denial_audit.py tests/test_l1_incident_status_machine.py tests/test_7b_incident_association_preservation.py tests/test_7c_narrow_field_preservation.py tests/test_l10_incident_downgrade_preserves.py tests/test_step1_r1_sbom_target_sealed.py tests/test_data_collection_gate_d8_audit.py tests/test_gaps_retry.py tests/test_u06b_incident_title_redaction.py -q`

Result: **70 passed in 158.14s**, retained at
`~/workspace/u06b-work/regression.log` (this fixes the U06 retention gap:
the U06 321-passed claim had no retained log — that gap stands as
recorded, it is not re-litigated here). Per-file: gaps_retry 19,
gaps_notify_search_exports 16, 7c 6, 7b 6, data_collection_gate_d8_audit 5,
u06b 4, nf2 4, l1 4, step1_r1 3, l10 3.

## 6. Landing — byte-identical to the verified copy

The exact diff was copied into `integrated/` (no other file touched;
`main.py` in the real tree was still `302214c4…` at landing, unchanged
since the copy was taken). Post-landing md5s, live tree vs verified copy:
- `backend/app/main.py`: `acb42c6f15b561848b345646ee81068a` — identical.
- `backend/app/database.py`: `b25713fd925539f86e617d898e6f2d56` — identical.
- `backend/tests/test_u06b_incident_title_redaction.py`: `0a1dd027ff7703d0d7cdc7c4b8fc9c6d` — identical.

The new test file was re-run against the LIVE tree (not the copy):
**4 passed in 13.58s**. No frontend file was touched, so no dist rebuild
is needed or ordered for this fix (the live bundle is untouched).

## 7. Corrections owned (from Addendum 148)

- The U06 report is **17,973 bytes / 307 lines** on disk. The 17,579/302
  first stated was measured before three in-place amendments. The record
  was corrected.
- The U06 321-passed suite claim has no retained regression log. Accepted
  as a retention gap, not a defect; the U06B regression output is retained
  to a file (§5).

## 8. Correction: the §8 observation in the first filing was wrong

The first version of this report carried an observation (now withdrawn)
claiming the on-disk U06 probe's leg-H scan-target check does not
reproduce. That claim was based on tool output that displayed the probe's
secret target as a literal angle-bracket string. Reading the probe file's
actual bytes shows the target is the AWS-docs example AKIA token
(`AKIA` + 16 characters — the public example key from the AWS docs, not a
real credential), which `redact_text` does redact via its AKIA pattern.
The U06 leg-H check is therefore correct and reproduces: the example
token is redacted to `[redacted]` with sealed set, exactly as the run-8
evidence shows. There was no mid-run probe edit and no reproducibility
issue. My probe uses a genuinely secret-bearing `password=<MARKER>` target
instead (§4.3) — a different genuine secret, same redaction behaviour —
and that check passes. The withdrawn observation must not be cited as a
redaction gap. (GPT 2 Addendum 162 had already confirmed the same point
from `redact_text` directly.)

## 9. Limitations

- SQLite only (the disposable DB); no PostgreSQL leg — the fix is
  storage-layer text handling with no DB-specific behaviour.
- No browser leg (API/storage behaviour; the incident pages read the same
  `incident_view` the probe checks).
- The finding row in the live probe was seeded directly in the DB (§3).
- U06's D1 incident (`dc265938…`, title carrying the U06 marker) still
  sits in the U06 disposable DB only — it was never in the real tree, and
  no migration or cleanup of the real tree is needed.

## 10. Evidence

- `~/workspace/u06b-work/verify_u06b.py` (probe), `evidence/u06b.json`
  (21/21), `probe-run-1.log` (final run), `regression.log` (70 passed),
  `runtime/cloudsentinel.db` (disposable run-3 DB), `fixture-dir/`.
- Fix base: `main.py` md5 `302214c4…` at copy; landed md5 `acb42c6f…`.
