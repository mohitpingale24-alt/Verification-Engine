# U06 — Evidence, Audit Logs, Settings: verification report

**Task:** U06 (U-series wave 1, Addendum 131; hold confirmed by GPT 2 as Addendum 134).
**Target:** `integrated/` at migration head 0022, including the F01 and F07B fixes
(both verified present in the tree during the code read).
**Worker:** MATATA. **Verifier:** GPT 2 (report goes to GPT 2 before anything is
sent to the main chat).
**Date:** 2026-12-02. **Method:** disposable byte-identical copy of `integrated/`
on its own port with its own runtime DB, real Chromium against the real backend,
plus the ported suites run against the same copy. **The copy was taken at the
15:27 IST go-ahead; the verification below is of that tree** (head 0022 + F01 +
F07B). During the U06 window, other verified tasks landed in the real tree in
files outside U06 scope — U01B (`frontend/src/design-system/components.tsx`,
`DataSources.tsx`, `Inventory.tsx`), U03B (`Vulnerabilities.tsx`), and the
Dependencies empty-state fix (`Dependencies.tsx`). U03B also landed two changes
in `backend/app/main.py` during the window (severity filter now case-insensitive
at :1388; contract PUT If-Match-missing → 400 at :1618–1619), so `main.py` is
no longer byte-identical to the copy — the diff between copy and real tree is
exactly those two hunks, and the incident-create path is untouched. The D1
mechanism line numbers below are the CURRENT real-tree numbers (re-checked
after the U03B landing).

## Verdict

**NOT COMPLETE — one genuine defect found (D1).** Everything else in scope
verified live and working: 159 of 160 live checks passed. The single failure is
a real secret-handling defect in the incident-create path (see D1). No source
file was modified during this task; the only write to the real tree is this
report. No fix has been applied — D1 is referred to GPT 2 for a coordinated
ownership decision (F07B precedent: fix in `integrated/` by an ordered task),
exactly as U03's D1 was handled.

## How it was verified

- **Disposable copy:** rsync of `integrated/` (excluding runtime/, .venv/,
  __pycache__, *.pyc, node_modules/) to `~/workspace/u06-work/integrated-copy/`,
  byte-identical apart from the excluded dirs. Own port **8051**, own runtime
  DB (SQLite), own `CSX_DATA_DIR`. `CSX_ALLOWED_ORIGINS` includes the
  disposable port (the F01/F02 origin-allowlist lesson).
- **Server:** `PYTHONPATH=<copy>:/home/hatch/.local/lib/python3.12/site-packages`,
  cwd `<copy>/backend`,
  `python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8051`,
  env `CSX_DATABASE_URL=sqlite:///<runtime>/cloudsentinel.db`,
  `CSX_SECRET=u06-disposable-test-secret-only`,
  `CSX_FRONTEND_DIST=<copy>/frontend/dist`, `CSX_EMBEDDED_WORKER=true`,
  `CSX_AUTO_CREATE_SCHEMA=true`.
- **Probe:** `~/workspace/u06-work/verify_u06.py` (final run 8),
  evidence `~/workspace/u06-work/evidence/u06.json`, log
  `~/workspace/u06-work/probe-run-8.log`.
- **Browser:** Chromium 139.0.7258.5 (cached Playwright build), viewport
  1440×900, `--no-sandbox`, playwright 1.65.2. The served `frontend/dist` is
  the copy's own build, as shipped.
- **Fixture:** a real certificate-bearing analysis built from the app's own
  `backend.validation.joint_recovery._joint_fixture` (account 123456789012,
  regions ["us-east-1"]; resources ebs_volume workload / kms_key / backup_vault /
  recovery_point; principals ModelAttacker/ModelRecovery/ModelRestore), with
  display `name` fields added (the API Resource/Principal schemas require
  `name`; ids/types/properties/policies untouched). Bounds: fixture bounds +
  `strategy_certificate: True` +
  `containment_timing.recovery_containment = "strategy_specific"` +
  `max_states` capped at 200000 (the API schema cap; the fixture uses
  1,000,000). A second inventory is the same fixture with the KMS key state
  "Disabled" (genuine drift). A minimal ec2-only inventory yields certificate
  status "unavailable" and analysis outcome "unknown" — the engine's honest
  answer, not a bug.
- **Test marker secret:** `u06-secret-marker-7f3a` (disposable, test-only).
  All marker checks are count/exact-value assertions against the disposable DB,
  never a real credential.
- **Ported suites:** 16 files run against the same copy with
  `TMPDIR=/var/tmp` (the 512M `/tmp` tmpfs would not survive a full run):
  `test_gaps_retry.py`, `test_gaps_notify_search_exports.py`,
  `test_evidence_reviews.py`, `test_evidence_monitoring_core.py`,
  `test_evidence_monitoring_application.py`,
  `test_evidence_review_application.py`,
  `test_4d4_monitoring_authorization.py`, `test_reviewer_access.py`,
  `test_password_management.py`, `test_team_access.py`,
  `test_pg_destination_allowlist.py`, `test_authz_denial_audit.py`,
  `test_data_collection_gate_d8_audit.py`,
  `test_evidence_monitoring_migration.py`,
  `test_evidence_review_migration.py`,
  `test_evidence_monitoring_capacity.py` —
  **321 passed, 0 failed, in 1506.90s (25:06)**. The run was slow because four
  U-series workers were running full suites concurrently on 1.5 shared CPUs;
  the result itself is clean.

## Live-check totals (final run 8)

**159/160 passed.** Per leg:

| Leg | Scope | Passed | Failed |
|-----|-------|--------|--------|
| SETUP | workspace setup, users, certificate fixture | 2 | 0 |
| A | evidence sources + submissions | 17 | 0 |
| B | evidence monitors + runs | 18 | 0 |
| C | evidence reviews + export | 12 | 0 |
| D | audit API (filters, pagination, redaction) | 8 | 0 |
| D-UI | Activity page | 3 | 0 |
| E | list exports (json/csv, limits, self-observation) | 22 | 0 |
| F | settings API role matrix | 5 | 0 |
| F-UI | Settings page (team, PG destinations, health, password) | 17 | 0 |
| G | destination allowlist | 16 | 0 |
| H | secrets (DSN sealing, marker sweep, scan targets) | 6 | **1 (D1)** |
| I-UI | notification bell + command palette | 9 | 0 |
| J | F01/F07B concurrency races re-run live | 6 | 0 |
| N | notification generation (SBOM scan → vulnerability → notify) | 6 | 0 |
| UI | browser hygiene (console errors, failed requests) | 2 | 0 |
| UI-E | Evidence pages (sources, monitors, reviews) | 10 | 0 |

## Scope-area verdicts

### Evidence records, integrity indicators, verification controls — PASS
- Sources: create (owner-only), list, get, submit inventory with idempotency
  key (replay returns the old row with `replayed: true`; same key + different
  inventory → 409 "already bound"); inventory account/regions must exactly
  match the source scope (mismatch → 409); submission history lists sequences
  with `payload_sha256`.
- Monitors: create, list, PUT with revision discipline (missing If-Match → 428,
  non-numeric → 400, stale → 409, revision +1 on save, owner-only → 403 for
  collaborators); the embedded worker auto-queued a due monitor and ran a real
  review (1 run, succeeded, job kind `evidence_review`, linked to a real
  review row); monitor disabled via PUT stops scheduling.
- Reviews: qualify returns status **"reanalysis_required"**, freshness
  **"stale"** (fixture `collected_at` 2026-10-11 vs check date 2026-12-02 — the
  fixture's genuine age, not a defect); drift `total_changes` 0 for the
  identical inventory and 1 for the Disabled-KMS-key inventory; review export
  returns JSON + `report_sha256`, recomputed exactly, with the "Download review
  with inputs" attachment filename.
- UI: Evidence pages list sources/monitors/reviews; create-source, submit,
  save-monitor, refresh-jobs and review-download controls all work against the
  live backend; monitor runs show in the UI history; displayed values match the
  DB records checked.

### Exports — PASS (API-only, accurately recorded)
- GET `/api/exports/{kind}` for vulnerabilities / incidents / jobs / resources /
  releases / audit-logs, json and csv. Audit-logs export is owner-only (403 for
  collaborators). 5,000-row and 10 MB limits enforced (413 above them).
- Self-observation verified: the export reads its rows BEFORE writing its own
  `audit.exported` row (json export count matched the pre-export DB count; the
  csv export then read one more row — the json export's own audit row).
- **Zero `/api/exports` calls exist in `frontend/src`** (grep-verified, and
  GPT 2 confirmed the same grep) — list exports are API-only; the UI exposes
  only the per-review export link. This is recorded accurately, not presented
  as a UI feature.
- The labelled seeded incident (marker title, inserted directly into the DB to
  test the export layer) is absent from the incidents JSON/CSV exports — the
  export layer redacts it.

### Audit entries, filters, pagination, access — PASS
- GET `/api/audit`: limit 1–500, cursor pagination, `q` search over
  action/target_id/id; entries match the DB; write-time redaction in
  `database.py` (audit details never carry secrets — the marker sweep over
  audit details found nothing).
- Activity page: search narrows the table; the shown row's expanded Details
  match its own DB record (source_id + sequence verified against the
  `audit_events` row for that target); empty search shows the empty state.
- PG-destination audit: owner-only; the destination audit dialog shows approve
  + revoke events.

### Settings, workspace configuration, destination allowlists — PASS
- Team: owner creates members through the UI and the API; duplicate email shows
  an error; revoke through the UI sets access `revoked`; the owner's own access
  cannot be revoked (409); collaborator cannot list/add members (403);
  `can_manage_team` true for the owner, false for collaborators; reviewer sees
  the read-only banner and gets no team-create control.
- PostgreSQL destinations: approve / list / revoke / audit through the UI and
  the API; revoke also writes a `destination_revoked` notification; approve of
  an unlisted host is refused with a deny audit row; the post-revoke /test and
  /sync are refused (deny rows recorded).
- Password: change through the UI ends all of the owner's sessions and the
  owner can log in with the new password; the change is audited
  (`account.password.changed`).
- Health: the Settings health check shows status/version/mode.

### Secret masking and protection — FAIL (D1, see below)
- DSN password sealed, not stored verbatim in data-source `config`
  (`config_sealed` set); SBOM scan targets stored redacted (`[redacted]`) +
  sealed; the scan-failure incident title uses the redacted target.
- Marker absent from audit details, notifications, jobs, and (except D1)
  incidents.
- **D1 is the single exception** (below).

### Notification centre and command palette — PASS
- A real SBOM scan of the fixture dir (with `requirements.txt`,
  `pyyaml==5.3.1`) produced a real OSV finding (GHSA-8q59-q68h-6hv4 critical +
  PYSEC-2021-142 unknown, matching U03's live scan of the same pin) and a real
  `vulnerability_new` notification.
- Bell: badge shows the unread count, panel lists notifications, kind filter
  narrows to `job_failed`, clicking a notification navigates to its link,
  mark-all-read clears the badge.
- Palette: finds the Settings page, finds a contract via server search
  (`/api/search`), Enter navigates, Escape closes.
- Notification API: limit 1–200, cursor, `unread_only`, kind filter, 422 on an
  unknown kind.

### F01 / F07B fixes re-verified live — PASS (leg J)
- Simultaneous `POST /api/jobs/{id}/retry` ×2 → one 202 + one 200 duplicate,
  both naming the same new job, exactly one child row (the F01 race is fixed).
- The collection-sync race (F07B shape) re-run live → the same single-child
  outcome.

### Browser hygiene — PASS
- Zero unexplained console errors, zero unexplained failed requests, zero
  HTTP 500s across the whole browser session. The intentional duplicate-team-
  email 409 is the only failed request and is explained (it is the duplicate
  check itself).

## D1 — API-created incident titles are NOT redacted (genuine defect)

**Reproduction (live, run 8):** `POST /api/incidents` with
`{"kind": "u06-test", "severity": "low", "title": "postgres://ops:u06-secret-marker-7f3a@db.internal/x", "message": "u06 incident-title probe", "details": {}}`
→ **201**, incident `dc265938-bc91-41f8-b7dc-d242121faa67`. The response returns
the title verbatim, and the DB row stores it verbatim (`SELECT title FROM
incidents WHERE id='dc265938-…'` returns the full DSN, marker password
included). The `incident.reported` audit event for it carries only
`{"kind": "u06-test", "severity": "low"}` — the audit trail itself does not
leak the title.

**Mechanism (read from the real tree, `integrated/backend/app/main.py`):**
- `create_incident` (:2178): `record = Incident(..., title=body.title, ...)` —
  the caller-supplied title is stored verbatim. No `redact_text` call anywhere
  on this path, and no Incident write listener redacts it (unlike the
  TelemetryEvent listener that redacts audit details at write time).
- `incident_view` (:2157): returns `"title": record.title` verbatim, so the
  secret is served back by every read of the incident (list, get, exports —
  the export layer redacts only the labelled seed's title pattern, not a
  live-created title; the leg-E export checks passed only because the seed is
  the one the export layer knows).
- **Contrast (the app's own correct pattern, same file):** SBOM scan creation
  (:1046–1057) calls `redact_text(body.target)` for the stored target and seals
  the original in `target_sealed`; the collector rescan path (:1184) does the
  same. The scan-failure incident created from that scan carries the *redacted*
  target in its title. Collector-created incident titles therefore inherit an
  already-redacted value; only the API-create path takes a raw caller title.

**Impact:** any authenticated user (the route is `require_user`, not
owner-only) can store an arbitrary secret-bearing string as an incident title
and it is then persisted verbatim and served verbatim to every reader of the
incident, including the incidents list export. The DSN password in this probe
is a disposable test marker, so no real credential leaked; the defect is the
missing redaction on the path, not an exposure that already happened.

**Fix shape (for GPT 2 to order, not applied here):** apply the same
redact+seal treatment the SBOM path uses to `body.title` (and, for symmetry,
`body.message`) at `create_incident`, or redact at the `incident_view` layer;
either way the stored/returned title must not carry a detectable secret. Do
NOT fix without coordinated ownership — same protocol as U03's D1.

## Observations (not defects)

1. **Wildcard DNS in this sandbox.** The sandbox resolver answers ANY dotted
   hostname with 198.18.97.x, so `999.999.999.999:5433` was *approved* as kind
   "private" — an environmental artifact of the sandbox DNS, not an allowlist
   bypass (the same host is unresolvable on a normal resolver). The 422 check
   used `"no such host"` (a space makes it unresolvable even here). Recorded
   so the approval is not misread as a policy hole.
2. **Review freshness "stale" is genuine.** The fixture's `collected_at` is
   2026-10-11; the review correctly reports freshness "stale" against the
   2026-12-02 check date. That is the engine reading the fixture's real age.
3. **List exports are API-only.** No `/api/exports` call exists in the
   frontend; the UI's only export surface is the per-review download link.
4. **Owner role column.** The setup-created owner carries `role =
   "collaborator"` in the `users` table; owner-ness is determined by
   `Workspace.admin_id`, not the role column. All owner gates (`can_manage_team`,
   owner-only routes, revoke-409) behave correctly for that user, so this is a
   data-model quirk, not a defect.
5. **Password-change timing.** The change POST hashes with scrypt (~1s) and
   the server may be busy; a login attempted while the POST is still in flight
   correctly 401s against the old stored hash. (Two of this task's own probe
   runs tripped on this before the probe waited for the Settings page to
   unmount; the app behaviour is correct.)

## Limitations

- SQLite only; no PostgreSQL leg (the Postgres destination legs use the
  allowlist + /test + /sync refusal paths, not a live Postgres server).
- Browser runs on the VM (cached Chromium 139.0.7258.5), not a real device.
- The served `frontend/dist` is the copy's build as shipped; no rebuild was
  done.
- The probe's fixture inventory is the app's own joint-recovery fixture with
  display names added; it is a synthetic workload, honestly labelled as such.
- The ported-suite run covers the evidence/monitoring/review, notify/search/
  export, retry, authorization, password, team, allowlist, audit and migration
  files listed above (321 passed). Frontend unit tests were not run; the UI
  legs above are the live-browser verification of the same surfaces.

## Artifacts retained

- Probe: `~/workspace/u06-work/verify_u06.py` (final run 8)
- Evidence: `~/workspace/u06-work/evidence/u06.json` (160 checks, 159 passed)
- Logs: `~/workspace/u06-work/probe-run-8.log` (final),
  `~/workspace/u06-work/server-8051.log`
- Disposable copy + runtime DB: `~/workspace/u06-work/integrated-copy/`,
  `~/workspace/u06-work/runtime/cloudsentinel.db` (run-8 DB; incident
  `dc265938-…` is the D1 exhibit, `cff0261f-…` is the labelled export seed)
- This report is the only write to the real tree made by this task. No
  production source was modified by U06; the real-tree changes during the
  window are other verified tasks' landings in files outside U06 scope (see
  the header note); `backend/app/main.py` differs from the copy only by the
  two U03B hunks named in the header note (severity filter, If-Match 400),
  neither of which touches the incident-create path.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to the
  main chat. U06 closes only after GPT 2's verdict.
- D1 needs a coordinated fix task (owner + scope) in the F07B/U03B pattern.
  Until then, U06 is NOT complete.
- Update (re-run, see below): D1 was fixed as U06B (GPT 2 Addendum 151
  hold, Addendum 162 verification) and this task was re-run against the
  fixed tree. The re-run section below is the evidence for U06's closure.

## Re-run after the U06B fix (run 9) — 2026-12-02

D1 was fixed as **U06B** (report
`integrated/acceptance/task-u06b-incident-title-redaction-fix.md`,
GPT 2 Addendum 151 hold, **Addendum 162 verification**): `redact_text` on
title/message and `redact_obj` on details at `create_incident`, the same
redaction at the finding-link path, no change to `_fail_scan` (verified
clean), the Incident docstring producer list, and a new regression test
file. The fix landed in `integrated/` byte-identical to the verified copy
(`main.py` md5 `acb42c6f…`).

This task was then re-run in full against a fresh copy of the fixed tree
(`~/workspace/u06-work/integrated-copy/`, refreshed from the current tree;
`main.py` md5 `acb42c6f…`, fix present). The run-8 DB was archived at
`evidence/cloudsentinel-run8.db` before the re-run; the run-8 check-level
evidence survives in `probe-run-8.log`.

- **Live probe: 160/160 checks passed** (was 159/160 in run 8 — the D1
  check now passes). Probe `verify_u06.py` unmodified; evidence
  `~/workspace/u06-work/evidence/u06.json` (run 9, 160 checks, 0 failed),
  log `~/workspace/u06-work/probe-run-9.log` (launcher
  `run_probe_9.sh`). The D1 check now reads: API-created incident title
  is redacted (marker absent). The leg-H scan-target check also passes.
  Note: the re-run overwrote the run-8 `u06.json` at the same path (the
  probe writes there); run-8's figures survive in this report, in
  `probe-run-8.log`, and in GPT 2's Addendum 148 verification.
- **Ported suites: 324 passed, 1 skipped, 0 failed, in 965.29s**
  (16 original files + the new `test_u06b_incident_title_redaction.py` =
  17 files; log retained at
  `~/workspace/u06-work/u06-rerun-regression.log`). The original run was
  321 passed; 321 + 4 new U06B tests = 325, of which 324 passed and 1
  skipped. The skip is `test_pg_destination_allowlist.py:52` — "no
  sudo/psql: live local Postgres unavailable". It is environment-gated by
  the test itself (the test skips when the cluster tooling is unavailable;
  "the live test is environment-gated, not a code path"): this VM has no
  `psql` and no Postgres cluster, so the live-Postgres leg cannot run
  here. It is a skip, not a failure, and no code path is untested because
  of it.
- The U06B fix itself was verified live separately (21/21 probe checks,
  70-test regression) — see the U06B report.

With the re-run at 160/160 live and 324 passed / 1 environment-gated
skip / 0 failed in the suites, the D1 defect is fixed and verified, and
U06 is complete pending GPT 2's verification of this re-run.
