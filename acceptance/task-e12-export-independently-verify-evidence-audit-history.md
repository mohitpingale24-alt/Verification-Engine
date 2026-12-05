# Task E12 — Export and independently verify complete evidence and audit history (E-series stage 12, FINAL stage)

**Worker:** MUSE 707 (Green Peas) — **Hold:** GPT 2 Addendum 228
(MUSE 707 owns E12 and the report file). **Date:** 2026-12-03 —
**Target:** `qual-final4/` (frozen candidate) at migration head **0022**,
via a disposable stage copy on port **8121**, seeded from E11's final DB.
**Report file:** this file. **Status:** FILED with GPT 2 for verification
— E12 closes only on GPT 2's verdict.

## What this task proves

The whole chain's evidence can be exported through the app's own routes
and then verified independently, outside the app, with complete
agreement: **50 exported files, 47/47 independent checks pass, 0 failed.**
Every exported file's sha256 recomputes to its recorded hash; every lab
bundle replays `verified` (or agrees with the app where the app itself
records `invalid`); the business contract replays identically over the
recorded rows in a fresh disposable DB; all 526 audit rows in the export
match the DB rows field-for-field and in order; all 58 resources match;
all 25 analysis exports match their Analysis records exactly (status +
full result + summary, both the 1.0 and 2.0 shapes). Tamper tests prove
the checks actually detect tampering: a flipped byte changes the hash,
a tampered bundle is rejected.

## Method

- **Tree:** `qual-final4/` untouched — the app ran from a disposable
  stage copy, `~/workspace/e12-work/stage/` (rsync from qual-final4/,
  excluding `__pycache__`; `diff -rq` clean except PROVENANCE.md, which
  carries the E12 overlay section). No source file in the candidate was
  modified.
- **Workspace lineage:** the stage DB is a copy of E11's final DB
  (`~/workspace/e11-work/runtime/cloudsentinel.db`, md5
  `800625055efddea914664cc1bcc5300d`, head 0022). E11's files untouched.
  The earlier stage servers were already down; all were left down,
  nothing was restarted.
- **Secret:** E01's own, copied mechanically file-to-file from E11's
  `run_server.sh` (per the Addendum 209 ruling), never displayed; the
  copy was verified identical by sha256 before launch.
- **Server:** stage copy backend on port **8121**
  (`~/workspace/e12-work/run_server.sh`, same shape as E01–E11:
  `CSX_DATA_DIR` = the stage runtime dir, `CSX_FRONTEND_DIST` =
  `integrated/frontend/dist` read-only, `CSX_EMBEDDED_WORKER=true`,
  `CSX_LOCAL_POSTGRES_LAB=true`, `CSX_APPROVED_ADVISORY_DIR` =
  `~/workspace/e09-work/advisories`, `CSX_LAB_QUALIFICATION_CONTROLS=1`,
  `CSX_AUTO_CREATE_SCHEMA=true`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:8121,http://localhost:8121`).
  Stopped cleanly at the end (SIGTERM; log shows "Application shutdown
  complete"; WAL checkpoint (0,0,0)).
- **Probes:** `probe_e12_exports.py` (entry + all exports, 59 checks),
  `verify_e12.py` (independent verification, 47 checks). Both under
  `~/workspace/e12-work/`.
- **Live environment:** NOT resumed in E12 — it was stopped at handoff
  (30/30/30) and E12 adds nothing to it; its DB was not copied or
  started. The final DB's live-environment row still points at E11's
  `live.db`, as handed off.

## Entry — verified before any export

API and DB agreed exactly at entry: head 0022, 37 inventories,
8 contracts, 25 analyses, 74 jobs, 10 lab runs, 4 selections,
525 audit events. Entry condition MET (Monitor D fired on genuine
drift, review `2cb2518a`; Monitor Q stayed quiet, 0 runs). The
Addendum 227 ruling is carried: the drifted analysis is J1, not the
E10 execution — no analysis is tied to the E10 execution, and only J1
has an available certificate in the whole chain.

## Exports — 50 files, all 200

Probe `probe_e12_exports.py`, 59/59 checks pass. Logged in once as the
owner; the collaborator was used only for the two negative checks.

| Export | Files | Result |
|---|---|---|
| Six kinds × json + csv (vulnerabilities, incidents, jobs, resources, releases, audit-logs) | 12 | All 200. vulnerabilities 30 rows, incidents 2, jobs 74, resources 58, releases **0**, audit-logs 526 |
| Every analysis (GET /api/analyses/{id}/export) | 25 | All 200 |
| Every lab run (GET /api/lab/runs/{id}/export) | 10 | All 200 |
| Every recovery execution (GET /api/recovery-selections/{id}/executions/{exec_id}/export) | 3 | All 200 |
| Negative: audit-logs as collaborator | — | **403** (owner-only gate holds) |
| Negative: jobs export as collaborator | — | **200** (require_user, not owner-only) |

All 50 files are under the 5000-row / 10 MB caps (largest: audit-logs.json,
160,334 bytes, 526 rows). No export was refused. The manifest
`e12-exports.json` records each file's route, status, byte count and
sha256 as captured at export time; `e12-exports.sha256` is the bundle
manifest (self-check: all OK).

## Independent verification — 47/47, 0 failed

Probe `verify_e12.py`, run in a separate process that reads the stage DB
directly (sqlite3, read-only) and imports only the lab library functions
(`verify_bundle`, `validate_payments`) from the stage tree — never the
running app. Full per-file results in `e12-verification.json`.

- **Hashes: 50/50.** Every exported file's sha256 recomputes to the
  hash recorded at export time, with matching byte counts.
- **CSV/JSON agreement: 6/6 kinds.** Vulnerabilities 30/30, incidents
  2/2, jobs 74/74, resources 58/58, releases 0/0. Audit-logs is 526
  (json) vs 527 (csv) — see Observation 1; the difference is exactly
  one row and is explained, not a mismatch.
- **Lab bundles: 10/10 lab runs verify.** `verify_bundle` returns
  `verified` for every lab-run export, and each export's own
  `independent_check` agrees. The tampered-bundle test (one run's
  scenario flipped) returns `invalid` — the checker rejects it.
- **Execution bundles: agreement on all 3.** The validated execution
  `7f0bb2ad` replays `verified` (app and replay agree). The blocked
  execution `d2d7108d` replays `invalid` — and the app recorded
  `invalid` too (see "The blocked execution" below). The unsupported
  execution `0f14aba8` has no lab report (unsupported by design — no
  Docker), recorded as such, not faked.
- **Business contract: replay agrees.** `validate_payments` re-run over
  the recorded orders/payments of `7f0bb2ad` in a fresh disposable DB:
  passed True, checks identical, records identical to the app's
  recorded business validation. The `blocked` execution has no
  validation (never ran), recorded as such.
- **Audit cross-check: 526/526 rows match, in order.** Every audit row
  in the export matches its DB row on action, actor, target,
  timestamp (epoch vs ISO normalised) and details, and the export's
  order matches the DB's created_at DESC order. The DB held 529 rows
  at verification time; the 3 rows beyond the export are post-export
  rows, listed in `e12-verification.json` (2 × `audit.exported` for
  the audit-logs exports themselves + the collaborator's
  `session.started`).
- **Resources cross-check: 58/58.** Every exported resource matches
  its DB row on source_id, kind, external_id, name and content_sha256.
- **Analysis verdicts: 25/25.** Each analysis export matches its
  Analysis record on top-level status, the FULL result dict, and the
  summary — for both shapes in the chain (1.0: result.status +
  summary; 2.0: result.verdict + label, e.g. `violation_found`).
- **Counts vs DB:** vulnerabilities 30 = DB, jobs 74 = DB, incidents
  2 = DB, releases 0 = DB (no release was ever rebuilt in the chain).
- **Tamper tests (R4 step-10 pattern):** a flipped byte in a copy of
  the audit-logs export changes its sha256 (`3cc0dcd8…` →
  `4a099f3f…`); a tampered lab bundle is rejected by `verify_bundle`.

## The blocked execution — honestly invalid, on both sides

Execution `d2d7108d` (status `blocked`) is the one place where a replay
does NOT return `verified` — and that is the correct outcome, agreed by
both sides. Its bundle's sha256 recomputes exactly (the evidence is
intact), but the bundle cannot support a completed recovery because no
restore ever ran: the first run's validation failed (empty order/payment
records — the workload was never restored), its `scenario_events` are
empty, and the second run's validation is null. The app recorded
`lab_independent_check: invalid` for it at execution time; my replay
returns `invalid` too. Agreement is the point — a blocked execution has
no verified recovery evidence, and neither side claims otherwise.

## Observations (not defects)

1. **The audit-logs CSV has one more row than the JSON (527 vs 526).**
   The extra row is `b644290a`, action `audit.exported` — the audit row
   the JSON export itself created. The CSV ran after the JSON, so it
   faithfully includes it. The audit log records its own export; the
   JSON is not missing a row and the CSV has no extra data.
2. **The collaborator's 403 on audit-logs wrote no `authz.denied`
   audit row.** The denial itself held (403, verified), but no audit
   row records it — unlike E11's monitor-creation 403, which WAS
   audited (`authz.denied`, target J1). Export denials are not audited
   by this route. Recorded as an observation for the runbook's next
   revision, not a defect: the brief requires the audit-logs export to
   match the DB rows, which it does exactly.
3. **Only audit-log exports self-audit.** The two `audit.exported`
   rows in the DB are for the audit-logs.json and audit-logs.csv
   exports. No other export (analysis, lab-run, execution, other
   kinds) writes an audit row.
4. **The releases export is empty (0 rows).** The kind is exercised
   and returns 200 in both formats, but no release was ever rebuilt
   in the chain, so `release_rebuilds` is empty. An empty export is
   the honest state, not a missing export.

## Final DB

`~/workspace/e12-work/runtime/cloudsentinel.db`, evidence copy
`~/workspace/e12-work/evidence/cloudsentinel.db`, both 3,219,456 bytes,
md5 `b15691f9b75f7d19810bf94c3a90bef3` identical, no sidecars (WAL
checkpoint (0,0,0) after the clean stop). Head **0022**, 37 tables,
**37 inventories / 8 contracts / 25 analyses / 74 jobs / 10 lab runs /
4 selections / 3 executions / 4 evidence monitors / 4 evidence reviews /
529 audit events** (525 at entry + 4 E12 rows: owner `session.started`,
2 × `audit.exported`, collaborator `session.started`). All other counts
unchanged from the E11 handoff — E12 added no chain data, only its own
session and export audit rows.

## Handoff (end of chain)

- **Final DB:** `~/workspace/e12-work/evidence/cloudsentinel.db`
  (md5 `b15691f9…`, head 0022).
- **Independent verification:** `~/workspace/e12-work/e12-verification.json`
  (47 checks, 0 failed; per-file hashes, bundle verdicts,
  business-contract results, audit cross-check).
- **Export bundle:** `~/workspace/e12-work/exports/` (50 files) +
  `~/workspace/e12-work/e12-exports.sha256` (manifest, self-check all OK)
  + `~/workspace/e12-work/e12-exports.json` (recorded hashes at export time).
- **Chain summary:** `~/workspace/e12-work/evidence/e12-chain-summary.md`
  (per stage: verdict, evidence location, open items).
- **Chain state:** E01–E11 all VERIFIED + CLOSED by GPT 2; E12's
  independent verification agrees with the app on every file. The chain
  is complete when GPT 2 verifies this report.

## Limitations

- SQLite app DB only (disposable, seeded from E11); no live AWS.
- The live environment was not resumed in E12 (stopped 30/30/30 at
  handoff, untouched).
- The frozen candidate was not modified; the stage copy, the seeded DB
  and the lab files are E12's own and do not affect any other chat's
  work. E11's files and all earlier stage servers were left untouched.

## Artifacts retained

- Probes: `~/workspace/e12-work/probe_e12_exports.py`,
  `~/workspace/e12-work/verify_e12.py`
- Evidence: `~/workspace/e12-work/exports/` (50 files),
  `~/workspace/e12-work/e12-exports.json`,
  `~/workspace/e12-work/e12-exports.sha256`,
  `~/workspace/e12-work/e12-verification.json`,
  `~/workspace/e12-work/evidence/cloudsentinel.db`,
  `~/workspace/e12-work/evidence/e12-chain-summary.md`,
  `~/workspace/e12-work/tamper-test/` (tampered copies used for the
  detection tests)
- Logs: `~/workspace/e12-work/server-8121.log`
- Stage copy: `~/workspace/e12-work/stage/` (frozen-tree copy)
- Disposable stage DB: `~/workspace/e12-work/runtime/cloudsentinel.db`
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified;
  qual-final4 was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes
  to the main chat. E12 closes only after GPT 2's verdict — and with
  it, the E-series chain.

YAYAYAY
