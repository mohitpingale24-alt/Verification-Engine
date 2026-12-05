# Task F02 — Notifications (verification report)

- **Task:** F02 Notifications — verify the notification system works for
  real (generate from actual events; dedupe, unread counts, read status;
  persistence, workspace isolation, secret redaction; bell + navigation).
- **Target:** completed `integrated/` at verified migration head **0022**.
- **Hold:** GPT 2, Addendum 107 (scope confirmed before any run; method
  accepted as proposed, with the two path corrections noted there).
- **Result: 141/141 independent checks passed, 0 failures, no defect
  found.** Breakdown: Leg A (real events) 40/40; Leg A-live1/live2/mon
  24/24; Leg B (API semantics) + Leg C (dedupe/concurrency/failure) +
  Leg D (redaction/truncation) + Leg E (persistence/isolation) 60/60;
  Leg F (frontend bell, headless Chromium) 17/17. Regression baseline:
  `test_gaps_notify_search_exports.py` 16/16 in the copy.
- **Coverage limitation (stated explicitly, §9):** 8 of the 10
  notification kinds were driven through real events. The two
  reassessment kinds (`reassessment_completed`, `reassessment_failed`)
  were NOT driven live — they need the full NF1 reassessment cycle
  (scan → flag stale → queue → drain → analysis completes/fails),
  which is F08's flow; no test in the copy pins them either.
- **Changed files:** this report only. No production source modified
  (diff `integrated/` vs the isolated copy, excluding `acceptance/`:
  only `PROVENANCE.md`, the copy's own provenance note).
- **No qualification verdict claimed.** Verification only, per the hold.

## 1. Method

Isolated copy `~/workspace/eri_data_collection/taskf02-scratch/`
(rsync from `integrated/`, same exclusions as the I03 build,
`PROVENANCE.md` written before any run). Byte-identity verified
before any run (`diff -rq`, identical); `alembic heads` → `0022
(head)`, 22 version files. All runs on disposable SQLite app DBs
under `/var/tmp/f02/` (never `dev/`, never a shared runtime, never
the Mac). Probes (all guarded under `def main()`):

- `/tmp/f02_probe.py` — Leg A (real events).
- `/tmp/f02_probe_live.py` — Legs A-live1 (storage cap), A-live2
  (tick failure), A-mon (collector_stale).
- `/tmp/f02_probe_bcd.py` — Legs B–E.
- `/var/tmp/f02/bell_pass.js` — Leg F (headless Chromium via CDP,
  reusing the I08 harness pattern; fresh Chrome profile
  `/var/tmp/f02-chrome-profile`).
- Disposable server for Leg F: `uvicorn backend.app.main:app` from
  the copy on 127.0.0.1:8020 with `CSX_DATA_DIR=/var/tmp/f02/a` and
  `CSX_DATABASE_URL=sqlite:////var/tmp/f02/a/workspace.db`.

Test invocation in the copy (works in this VM):
`PYTHONPATH=<copy>:<site-packages> python3 -m pytest <args> -q
-p no:cacheprovider` with `TMPDIR=/var/tmp`.

Every notification in Legs A/A-live/A-mon was produced by the app's
own event code (real API calls, real worker drains, the real monitor
loop, the real live-env tick/thread) — never by calling `notify()`
directly, except Legs C/D, which exercise `notify()`'s own contract
(dedupe, concurrency, failure handling, redaction, truncation) as
specified. Seeded rows use the suite's own seeding shapes
(inventory/contract/analysis); the two labelled setup mutations are
§7.5 (evidence tampering for the monitor) and §7.6 (read-flag reset
for the bell) — the notifications themselves are genuine in both.

## 2. System under test (verified from the files)

`backend/app/gaps_notify.py`: `Notification` model (migration 0020,
unique `uq_notifications_dedupe_key`); `notify()` — deduped by
`dedupe_key`, SAVEPOINT write, never raises, title/body through
`redact_text` (data_collection/redact.py) and truncated to 200/1000
chars; exactly 10 kinds. Routes (all `require_user`): GET
`/api/notifications` (limit 1–200, cursor, `unread_only`, kind
filter, 422 unknown kind), POST `/api/notifications/{id}/read`
(404 unknown), POST `/api/notifications/read-all` (returns
`marked_read`). The centre is shared by design: every authenticated
user sees the same workspace notifications (`user_id` NULL on
workspace-wide rows). Frontend bell (`frontend/src/App.tsx:263–267`):
polls `/notifications?limit=50` with the workspace refresh, badge =
unread count (99+ cap), kind filter dropdown, click marks read then
navigates to the notification's link, "Mark all read" button.

## 3. Leg A — real events (40/40, workspace `/var/tmp/f02/a`)

One workspace; owner `admin@example.test`, collaborator
`collab@example.test` added later (Leg B). App DB migrates to head
0022. Final notification table (8 rows, all read after Leg F):

| kind | title | link | dedupe_key |
|---|---|---|---|
| destination_revoked | PostgreSQL destination revoked: 127.0.0.1:5432 | #/settings | destination_revoked:3f554b0c-… |
| job_failed | Job failed (collection) | #/assessments?tab=jobs | job_failed:0c1d1bdb-… |
| analysis_invalidated | Assessment flagged stale — reassessment needed | #/assessments/2c64bf7c-… | analysis_invalidated:2c64bf7c-…:f02-probe |
| recovery_failed | Recovery failed in the resilience lab | #/lab | recovery_failed:961add46-… |
| vulnerability_new | New vulnerability: GHSA-8q59-q68h-6hv4 | #/vulnerabilities | vulnerability_new:GHSA-8q59-q68h-6hv4:pyyaml:5.3.1 |
| vulnerability_new | New vulnerability: PYSEC-2021-142 | #/vulnerabilities | vulnerability_new:PYSEC-2021-142:pyyaml:5.3.1 |
| scan_completed | SBOM scan completed | #/vulnerabilities | scan_completed:a27f7e0d-… |
| scan_completed | SBOM scan completed | #/vulnerabilities | scan_completed:37ff9839-… |

- **destination_revoked (A1):** owner POSTs `/api/pg-destinations`
  (127.0.0.1:5432, label lab) → 201, then POST `.../revoke` → 200.
  Exactly one notification (title names host:port, link `#/settings`,
  per-destination dedupe key, `record_id` = destination) + exactly
  one `pg_destination.revoked` audit row. Second revoke → 409, still
  one notification.
- **job_failed (A2):** `Job(kind="collection",
  params={"source_id": "missing-source"})` drained through the real
  `Worker.run_once` loop → job `failed`; exactly one notification
  (record_id = job, per-job dedupe key, link
  `#/assessments?tab=jobs`) + `job.failed` audit row.
- **analysis_invalidated (A3):** seeded inventory/contract/analysis,
  then the service's own `_mark_flagged_analyses_stale(db,
  [contract_id], "f02-probe", user_id)` → exactly one notification
  (link `#/assessments/<analysis_id>`, dedupe key
  `analysis_invalidated:<analysis_id>:f02-probe`) + one
  `analysis.marked_stale` audit row.
- **recovery_failed (A4):** real local_lab job via POST
  `/api/jobs/local-lab` (`authorize_disposable_failure: true`,
  `adapter: sqlite`, `scenario: wrong_business_data`) → 202, drained
  → job `succeeded`; the lab bundle's runs contain exactly
  `recovery_failed`; exactly one notification (per-job dedupe key,
  link `#/lab`) + one `job.local_lab.completed` audit row.
- **scan_completed + vulnerability_new (A5):** collection root
  approved for `/var/tmp/f02/scan-target` (201), then a real SBOM
  scan via POST `/api/sbom-scans` (offline: false) against the live
  OSV service (`https://api.osv.dev/v1/querybatch`). Target is a
  single-component `requirements.txt` (`pyyaml==5.3.1`, exactly 2 OSV
  advisories — see §7.1 for why). First attempt completed at once:
  scan `completed`, 1 component, 2 findings
  (GHSA-8q59-q68h-6hv4, PYSEC-2021-142). Exactly one
  `scan_completed` per scan run (per-scan dedupe key, link
  `#/vulnerabilities`) and 2 `vulnerability_new` rows (per
  advisory+component+version dedupe keys, ≤25 cap) + one
  `sbom_scan.completed` audit row. A re-scan of the same target:
  `vulnerability_new` count unchanged at 2 (deduped across
  re-scans), one more `scan_completed` (2 total).

## 4. Legs A-live1 / A-live2 / A-mon (24/24)

- **A-live1 — storage cap (8 checks):** workspace `a-live1`;
  `CSX_LIVE_MAX_TRANSACTIONS=0`, POST `/api/live-environment/start`
  → 200, then the real tick (`tick_now`) → exactly one
  `live_env_unhealthy` notification (dedupe key
  `live_env_storage_limit:<env_id>`, title "Live environment
  stopped: storage limit reached", link `#/data-sources`) + one
  `live_environment.storage_limit` audit row; env status `stopped`;
  a second tick adds no notification.
- **A-live2 — tick failure (6 checks):** workspace `a-live2`; live
  env started (runner thread ticks every 10 s), then `live.db`
  corrupted in place. The thread's next tick raised
  `sqlite3.DatabaseError: file is not a database` (real traceback
  in the daemon thread's log line) and its own except handler
  recorded exactly one `live_env_unhealthy` notification (dedupe key
  `live_env_tick_failed:2026-12-02`, title "Live environment tick
  failed") + one `live_environment.tick_failed` audit row, within
  the 45 s poll window.
- **A-mon — collector_stale (10 checks):** workspace `a-mon`;
  evidence source + submission + monitor all created via the API on
  seeded inventory/contract/analysis rows (the analysis result
  carries the strategy certificate the binding check requires:
  `result.strategy.timed_model.strategy_certificate =
  {"status": "available", "certificate": {"id": "f02-cert"}}`).
  Binding then broken by the labelled setup mutation (§7.5); the
  real `queue_due_monitors` loop raised the MonitoringError
  ("Submitted immutable inventory facts no longer match their
  accepted fingerprint") → exactly one `collector_stale`
  notification (dedupe key
  `collector_stale:<monitor_id>:2026-12-02`, link
  `#/assessments/<analysis_id>`, title "Evidence monitor blocked —
  evidence is stale") + one `evidence.monitor.blocked` audit row.
  Making the monitor due again and re-running the loop: still one
  notification (daily dedupe) but two blocked audit rows.

## 5. Leg B — API semantics (28 checks, workspace "a")

- List: 200, all 8 rows at the default limit 50; order is newest
  first (`created_at` desc, `id` desc), verified against a direct
  DB order query; response items carry all eight fields
  (id, kind, title, body, link, record_id, is_read, created_at).
- Pagination: `limit=3` walks 3 pages (3/3/2), no overlap, no
  duplicates, covers all 8 rows exactly once; last page has no
  next cursor.
- Bounds: `limit=0` → 422, `limit=201` → 422, `limit=200` → 200,
  invalid cursor → 422.
- Filters: `unread_only=true` returns only unread rows (8/8);
  `kind=job_failed` returns only that kind (1); `kind=bogus` → 422.
- Read one: POST → 200, `is_read: true`; re-read idempotent 200;
  unknown id → 404. Unread count drops by exactly one (8 → 7).
- Read-all: POST → `marked_read: 7`; no unread rows remain; second
  read-all → `marked_read: 0`.
- Auth: anonymous list / read-all / read-one → 401 each.
  Collaborator lists the shared centre (same 8 rows, 200) and can
  mark one read (200) — the documented shared-centre design, not a
  leak.

## 6. Leg C — dedupe, concurrency, failure handling (12 checks, workspace "c")

- Same dedupe key twice → first `True`, second `False`, one row;
  different key → `True`; unknown kind → `False`; empty dedupe_key
  → `False`; 161-char dedupe_key → `False`; 160-char dedupe_key →
  `True` (boundary). Exactly 3 rows after these.
- Concurrent duplicates: 8 threads, own session each, same key →
  exactly one `True` (`[True, False × 7]`) and exactly one row.
- DB-level constraint: a raw duplicate `dedupe_key` INSERT raises
  `IntegrityError` (unique index present in the persisted DB;
  `sqlite_autoindex_notifications_1/2` + `ix_notifications_kind` et
  al. in `sqlite_master`).
- `notify()` on a broken session (engine with no notifications
  table) returns `False` and does not raise.

## 7. Leg D — redaction + truncation (12 checks, workspace "d", direct DB read)

A notification whose title/body carry a password, an AKIA key, a
JWT, a DSN with password, an `sk-ant-` API key and an RSA private
key block is stored with `[redacted]` in place of every secret and
**none** of the fragments present anywhere in the stored title/body
(`hunter2-secret`, `AKIAIOSFODNN7EXAMPLE`, the JWT signature
segment `dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U`,
`s3cretpass`, `sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789`,
`MIIEowIBAAKCAQEA7`; no `eyJ` fragment remains — the JWT is
consumed whole). The link passes through unredacted
(`#/assessments/abc`, a hash route). Title of 250 chars is stored
at exactly 200; body of 1500 chars at exactly 1000.

### 7.1 Probe-side issues fixed during the run (not app defects)

1. **Scan target too large for the flaky egress proxy (first
   attempt):** a 4-package target (pillow 8.0.0 alone has 100+
   advisories) needs ~150 OSV detail fetches; any one failing
   fails the whole scan closed (`osv_query` raises
   `ConnectionError` → cache fallback → empty cache → status
   `unknown`, 0 findings). Both scans of the first attempt ended
   `unknown` with 0 findings — the app correctly reporting
   unknown rather than zero findings, per `osv_query`'s documented
   contract. Retried with a single-component target (PyYAML 5.3.1,
   2 advisories → 1 querybatch + 2 detail fetches); completed at
   once with 2 findings. The probe now retries a fresh scan up to
   3 times on proxy flakes.
2. **Import bug:** `Notification` lives in `gaps_notify.py`, not
   `database.py` (fixed in the probe).
3. **Monitor seed:** `validate_monitor_binding` requires a complete
   strategy certificate (`status: available`, `certificate` a
   dict); the seed gained one (same shape as the suite's
   `test_evidence_monitoring_core.py` seed).
4. **Raw duplicate INSERT:** SQLite checks UNIQUE at INSERT time,
   so the `execute` belongs inside the `try` (probe bug; the
   exit code was masked by a shell pipeline — probes now write
   logs to files so the exit code is the script's).
5. **Re-run hygiene:** the collaborator already existed on the
   second part-2 run (409 on re-add) — the probe now logs in
   first and creates only if the login fails; and Leg B resets all
   rows to unread at its start (labelled setup) so read-state
   transitions are deterministic on re-runs.

### 7.2 Setup artifact: the 8899 origin allowlist (Leg F, first attempt)

The first bell run (server on 127.0.0.1:8899) failed 4/17: the
read POST and read-all POST both returned 403, so the badge stayed
at 8 and Mark-all-read did nothing. Root cause is the probe's
choice of port, not the app: mutations run `check_origin`, and the
default `CSX_ALLOWED_ORIGINS` covers 8020/5173, not 8899 — the
browser's `Origin: http://127.0.0.1:8899` was refused before the
CSRF check. Re-running the identical flow on the app's default
port 8020 passed 17/17. (The click still navigated on 8899 — the
bell's designed failure tolerance: it navigates even when the
mark-read POST fails.)

### 7.3 Other labelled setup

- **§4 monitor tamper:** one direct `UPDATE inventories SET
  payload = ...` in the probe, simulating the evidence tampering
  the monitor's fingerprint check exists to catch. The
  notification and audit come from the real loop.
- **§5 Leg B reset:** one `UPDATE notifications SET is_read = 0`
  before the read-state checks (re-run determinism).
- **Leg F reset:** same reset before the server started, so the
  badge shows 8.

## 8. Leg E — persistence + workspace isolation (6 checks)

- Restart workspace "a" on the same DB file (new TestClient, owner
  login): GET returns the same 8 rows; unread count persists
  exactly (0 — Leg B had read them all); DB head still 0022.
- A second, separate workspace (fresh DB file) starts with zero
  notifications and is also head 0022.

## 9. Leg F — frontend bell (17/17, headless Chromium)

Disposable server from the copy on 127.0.0.1:8020 serving workspace
"a" (8 real notifications, all reset to unread); session cookie
obtained by a real login through the API; headless Chromium via
CDP with a fresh profile. All 17 checks passed, zero console
errors / failed requests / HTTP 500s:

badge shows 8 unread (`Notifications, 8 unread`); panel opens with
all 8 items, each carrying an unread dot; kind filter `job_failed`
shows exactly 1 item ("Dec 2, 2026, 5:49 AM · Job Failed"); filter
back to all shows 8; clicking the `destination_revoked` item
navigates to `#/settings` and closes the panel; badge drops to 7
after the 5 s poll; "Mark all read" clears the badge and the
aria-label drops the count.

## 10. Coverage limitation — the two reassessment kinds

`reassessment_completed` and `reassessment_failed`
(`worker.py:583/662`) were **not** driven live. They fire from the
worker's reassessment handler, which needs the full NF1 cycle: a
scan completing with findings → dependent analysis flagged stale →
`_propagate_refreshed_findings` queueing a reassessment → worker
draining the analysis job to success/failure. That chain is F08's
flow (Assessment Invalidation and Reassessment); driving it inside
F02 would duplicate F08's verification. No test in the copy pins
either kind (grep over `backend/tests/*.py` finds no
`reassessment_completed`/`reassessment_failed` notification
assertion), so this is a genuine coverage gap, not just a probe
gap. The other eight kinds are verified live as above.

## 11. Observations (not defects, no action taken)

- **Session payload shows the raw `user.role`.** The setup-created
  owner has `role = "collaborator"` in the `users` table; ownership
  is `Workspace.admin_id == user.id` (`auth.py:113–117`), not the
  role column. `/api/auth/session` and the login response return the
  raw role, so the owner appears as "Collaborator" in the account
  menu. No UI consequence in the current frontend: the only role
  gate in `App.tsx` is `user?.role === 'reviewer'`. Cosmetic only;
  recorded, not claimed as a defect, out of F02's scope.
- **`scan_completed` fires for `unknown` scans too.** The two
  proxy-flaked scans of §7.1 each produced a `scan_completed`
  notification whose body states the status (`finished (unknown)`).
  By design (the completion path notifies regardless of status);
  the body names the status, so nothing is misrepresented.
- **The centre is shared across roles by design.** Owner and
  collaborator see the same rows and either can mark a row read
  (Leg B). Consistent with the single-workspace design (users carry
  no `workspace_id`); F03 recorded the same for search.

## 12. Regression baseline

`test_gaps_notify_search_exports.py` in the copy, full file (the
`-k` filter matched the module name): **16 passed in 25.57 s**.
That file's notification tests (job-failure notification + audit,
no-notification-without-event, revocation, dedupe + unknown kind,
unread/read flow, auth required, lab recovery failure helper,
tick-failure daily dedupe, migration 0020) all pass, as do its
search and export tests.

## 13. Evidence

- Probes: `/tmp/f02_probe.py`, `/tmp/f02_probe_live.py`,
  `/tmp/f02_probe_bcd.py`, `/var/tmp/f02/bell_pass.js`.
- Disposable app DBs (head 0022, 37 tables): `/var/tmp/f02/a`
  (8 notifications), `a-live1` (1), `a-live2` (1), `a-mon` (1),
  `c` (4), `d` (2), `e` (0). Server logs:
  `/var/tmp/f02/server.log`, `server8020.log`; bell log:
  `/var/tmp/f02/bell.log`; part-2 log: `/var/tmp/f02/part2.log`.
- Isolated copy: `~/workspace/eri_data_collection/taskf02-scratch/`
  (`PROVENANCE.md`, Addendum 107).
- Cleanup verified: no uvicorn processes remain on 8899/8020, no
  `csx-exercise` temp dirs left, no stray PG databases or processes
  (PostgreSQL was never used in this task — all legs are SQLite).
  The stray empty `cloudsentinel.db` the first server created in
  workspace "a" (wrong default DB path, §7.2's sibling mistake) was
  deleted before the 8020 run.

## 14. Files changed

- `integrated/acceptance/task-f02-notifications.md` — this report
  (only file written).
- No production source modified; no test file modified; no frozen
  candidate touched; no Mac deployment.

YAYAYAY
