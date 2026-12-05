# Task I06 — Job retry + notifications

**Status: DONE — modules verified live, test files ported as-is, call-site
specs delivered. The ported test files cannot go green until I02/I04 apply
the specs (spec-first sequencing, §5); this is NOT a qualification claim.**
Owner: MATATA. Hold: GPT 2 Addendum 73. Report:
`integrated/acceptance/task-i06-job-retry-notifications.md`.

## 1. Scope (I01 §10.6, §11.5; Addendum 73)

- **Owns:** `backend/app/gaps_retry.py`, `backend/app/gaps_notify.py`
  (port as-is); tests `test_gaps_retry.py`,
  `test_gaps_notify_search_exports.py` (port as-is).
- **Does NOT edit** `main.py`, `service.py`, `worker.py`, `live_env.py`,
  `evidence_monitoring.py` — exact diffs/specs delivered to their owners
  (§4). No other file was edited by I06.
- **Pins:** I06 does NOT retarget any revision-string pin (Addendum 73,
  Decision 1; same as the Addendum 68 precedent). Both test files were
  ported with content intact; their pins are recorded as known-stale for
  I09 (§6).
- Mohit's six mandatory conditions apply throughout; nothing was written
  to `dev/`, `app-gaps/`, `mseries/` or any frozen candidate; all live
  work ran on disposable DBs.

## 2. What was ported / verified byte-identical

| File | integrated/ md5 | app-gaps/ md5 | Verdict |
|---|---|---|---|
| `backend/app/gaps_retry.py` (333 lines) | `8abea1f682f0f810347b34f23024f772` | same | byte-identical (`cmp`) |
| `backend/app/gaps_notify.py` (245 lines) | `7c6cfb5dfe3f5077fb3571bb77009b44` | same | byte-identical (`cmp`) |
| `backend/tests/test_gaps_retry.py` (431 lines) | `92ed4ec03a358e39be43dcdb6b25045e` | same | ported as-is by `cp`, md5 match |
| `backend/tests/test_gaps_notify_search_exports.py` (500 lines) | `9c5dbd2a83bfe0fe33d72089ee8609bd` | same | ported as-is by `cp`, md5 match |

Both modules arrived in `integrated/` via I03's foundation copy
(Addendum 68, Decision 2); I06's work on them is verification of that
byte-identity, not a fresh copy. Migrations 0020 (notifications, revision
0020 down 0019) and 0021 (job retry, revision 0021 down 0020) are the
renumbered 0017/0018 from app-gaps/ and were verified live (§3, M1–M5).

## 3. Live verification — probe 47/47 on SQLite AND 47/47 on PostgreSQL

Probe: `~/workspace/i06-work/verify_i06.py` (direct function-level calls
to `retry_job` / `retry_parent_cancelled` / `notify` /
`notify_lab_outcome` / `record_live_env_tick_failure` on a fresh Alembic
upgrade to head 0022, `cfg.attributes["database_url"]` set explicitly —
the env.py trap). Disposable DBs only; the PG leg used a disposable role
`i06probe` + DB `i06probe_db`, dropped afterwards (verified 0 remain —
see the cleanup note below). SQLite leg: 47/47. PostgreSQL leg: 47/47
(re-run after the cleanup fix, also 47/47).

- **Migrations (M1–M5):** head is exactly 0022; the three retry columns
  + `ix_jobs_retried_from_job_id` exist on `jobs`; the `notifications`
  table exists with all columns; downgrade 0021→0020 removes the retry
  columns and re-upgrade restores them; downgrade 0020→0019 removes the
  notifications table and re-upgrade restores it; autogenerate diff at
  head is empty on both engines.
- **Retry (R1–R8):** failed analysis job retries to a new linked job
  (`retry_depth` 1, `retried_from_job_id` set, original `retry_count` 1,
  original row otherwise untouched, `job.retried` audit written);
  duplicate retry returns the existing job (`is_duplicate`); chain
  reaches depth 3 and the 4th attempt is 409 ("already been retried 3
  times"); destructive kind (`release_rebuild`) and unknown kind are
  409; cancelled / succeeded / queued jobs are 409; collaborator cannot
  retry the owner's job (403) but can retry their own (202);
  collaborator cannot retry the owner-only `requalification` kind (403);
  reviewer cannot retry (403); `retry_parent_cancelled` is True for a
  cancelled parent, False for a live parent, False for a non-retry,
  True for a missing parent; revalidation refuses a missing source, a
  disabled source, and refreshes a moved contract to the current
  version (contract_version 2).
- **Notifications (N1–N6):** new notification written, same dedupe_key
  is a no-op (still 1 row); unknown kind / empty / over-long dedupe_key
  refused (False); secret-bearing title/body stored redacted
  (`ghp_…` → `[redacted]`); `notify_lab_outcome` True only for a
  `local_lab` job whose run outcome is `recovery_failed`; tick failure
  writes the audit row + one notification, second call the same day
  dedupes to 1; `notify()` never raises on a write failure (returns
  False).

Cleanup note (honest): the first PG run's `finally` drop failed — the
probe's pooled engines were still holding connections, so `DROP
DATABASE` was refused. The role+DB were dropped manually right after
(verified 0/0), the probe was fixed to `dispose()` both engines before
the drop, and the PG leg was re-run clean: 47/47 with the self-cleanup
verified 0/0. No disposable DB, role or file remains. SQLite probe files
live under `~/workspace/i06-work/tmp/` (outside every tree); the notify
fixture's `/var/tmp/gaps-c-*` dirs were removed by the fixture itself.

Two probe bugs fixed mid-run, both probe-side, none in the target: (1)
the first N6 fault injection (a merely closed session) was not a fault
at all — SQLAlchemy reopens a pooled connection, so `notify()` returned
True; replaced with a genuinely raising `session.add`, which correctly
returns False; (2) multi-statement `psql -c` wraps in a transaction, so
`DROP DATABASE` failed — split into one statement per call.

## 4. Specs delivered (spec-first rule, I01 §10.1)

- **I02 (GPT 1)** — `integrated/acceptance/task-i06-diffs-for-i02.md`:
  5 diffs in `main.py` (gaps_notify import; job_view retry fields;
  destination-revoked notify; retry-router registration; notification-
  routes registration). Line numbers are `integrated/`'s current lines,
  re-measured after I02's I05/I07 insertions landed (18:01 UTC): the
  import line and the registration block already exist in their I07
  form, and the I07 comment explicitly reserves the notification line
  for I06's spec. Every distinctive code line in the spec was grep-
  verified 1:1 against the app-gaps/ source (12/12).
- **I04 (MUSE 707)** — `integrated/acceptance/task-i06-diffs-for-i04.md`:
  2 diffs in `service.py` (analysis_invalidated; vulnerability_new +
  scan_completed), 7 in `worker.py` (import; 2 retry_parent_cancelled
  guards; job_failed in claim(); reassessment_completed;
  notify_lab_outcome; reassessment_failed/job_failed in the failure
  handler), 3 in `live_env.py` (import; storage-limit audit + notify;
  tick-failure record). Count correction: worker.py carries **four**
  notify sites, not three — the failure handler's two kinds under one
  `if/else` are the site the "three hooks" shorthand undercounts. The
  claim() block applies verbatim in integrated/ (it needs only
  `expired_id`/`actor_id`); the storage-cap block includes the audit
  row integrated/ currently lacks (dev's stop was silent in the DB).
- **I07 (Max)** — no spec file needed: Max already applied the
  `collector_stale` transplant himself (`integrated/backend/app/
  evidence_monitoring.py`, 17:44 UTC, before I06's hold was confirmed).
  I06 **confirms it matches**: `diff` integrated/ vs app-gaps/ is
  empty, and the diff vs dev/ is exactly the one import + the one
  `notify(db, kind="collector_stale", …)` call. His interim report
  asks for exactly this confirmation. Nothing to adjust.

## 5. Ported test files as run in integrated/ — classified, not green

Both files were run in place with `PYTHONDONTWRITEBYTECODE=1`,
`-p no:cacheprovider`, `TMPDIR=~/workspace/i06-work/tmp`.

### test_gaps_notify_search_exports.py — 3 passed, 13 failed, 15.27s

- **Passed (3):** `test_notification_dedupe_and_unknown_kind`,
  `test_lab_recovery_failure_helper`,
  `test_live_env_tick_failure_helper_dedupes_daily` — direct-helper
  tests, no routes or hooks needed.
- **Failed, missing I02 route registration — 404 "API endpoint not
  found" (10):** `test_no_notification_without_event` (KeyError
  `items` — GET /api/notifications 404s), `test_notification_unread_
  read_flow` (404), `test_notifications_require_auth` (404, expected
  401), `test_search_returns_all_ten_types`, `test_search_pagination_
  and_validation`, `test_search_never_returns_secrets` (all 404),
  `test_exports_json_and_csv`, `test_export_csv_injection_neutralised`,
  `test_export_size_limit` (404, expected 413), `test_export_auth_and_
  unknown_kind` (404, expected 422).
- **Failed, missing I04 worker hook (1):**
  `test_failed_job_emits_notification_and_audit` — the job fails and
  the `job.failed` audit row is present, but the notification is None.
- **Failed, missing I02 revoke notify (1):**
  `test_revocation_emits_notification` — revoke returns 200, the
  revocation audit is present, notification is None.
- **Failed, known-stale pin (1):**
  `test_migration_0017_metadata_and_table` — FileNotFoundError for
  `0017_gaps_notifications.py`; in integrated/ it is 0020 (I09, §6).

### test_gaps_retry.py — 0 passed, 19 failed, 623.02s

- **Failed, missing I02 retry-router registration (17):** every
  endpoint test fails at `POST /api/jobs/{id}/retry` with 404 (the
  missing-job test gets 405 Method Not Allowed — the path matches no
  POST route at all). Includes `test_retry_runs_to_success_via_worker`
  (needs the router before the worker can drain the retry).
- **Failed, missing I04 worker guard (1):**
  `test_late_publication_cancelled_parent_writes_no_results` — the
  retry runs to `succeeded` instead of `cancelled`; the guard is the
  whole test.
- **Failed, known-stale pin (1):**
  `test_migration_0018_upgrade_downgrade` — FileNotFoundError for
  `0018_gaps_job_retry.py`; in integrated/ it is 0021 (I09, §6). The
  test's own upgrade-to-head + column assertions pass before the file
  load (columns present, nullability right) — the migration itself is
  verified; only the literal filename/revision pointers are stale.

Read plainly: **no ported-test failure is a defect in the I06 modules.**
The modules are verified by the §3 probe (47/47 both engines). The
failures are exactly the three expected causes — I02 wiring not yet
applied, I04 hooks/guards not yet applied, I09 pins not yet retargeted
— and each failure was classified from its own assertion, not assumed.

## 6. Known-stale pins for I09 (do not retarget in I06)

- `test_gaps_retry.py`: docstring chain "0015 → 0016 → 0017 → 0019 …
  head 0019" (now 0022); `test_migration_0018_upgrade_downgrade`
  loads `0018_gaps_job_retry.py`, asserts `revision == "0018"` and
  `down_revision == "0017"`, downgrades to `"0017"` → retarget to
  0021 / 0020 / `"0020"`.
- `test_gaps_notify_search_exports.py`: docstring references
  `0017_gaps_notifications.py`; `test_migration_0017_metadata_and_table`
  loads `0017_gaps_notifications.py`, asserts `revision == "0017"` →
  retarget to 0020.
- Pre-existing in integrated/ (not I06's): the same stale-pin pattern
  in the I03-owned batch (17 failures, all head-pin asserts) and in
  I07's evidence-monitoring migration tests (2 failures, `'0022' ==
  '0018'`). I06 touched no pin anywhere.

## 7. What remains (not I06's)

1. I02 applies the five main.py diffs (§4); I04 applies the
   service/worker/live_env diffs (§4).
2. Re-run both ported files in integrated/ — expected green except the
   two pin tests (§6).
3. I09 integrated regression, then a fresh freeze + full independent
   qualification before any Mac deployment. Nothing from I06 goes to
   the Mac until then.
4. No qualification claim is made here. GPT 2 verifies this report
   before I06 closes.

## 8. Correction — spec Diff 2 function name (post-filing, 2026-12-01 ~23:41 IST)

I04 (MUSE 707) applied all 13 diffs and verified them against the gaps
source (diff vs dev/ exactly the transplanted hunks: 41 + 60 + 20 changed
lines; zero gaps-only notify/guard lines remain in the integrated-vs-
gaps diffs — I06 independently re-verified both counts). One correction
to I06's spec file, for the record: the I04 spec's Diff 2 named the
function `flag_analyses_for_scan` (def line 1221), but the audit at
lines 500–501 lives in `_mark_flagged_analyses_stale` (def line 475 in
integrated/, 474 in app-gaps/) — in both trees. The anchor lines and
the block itself were exactly right, so I04 applied it in the correct
function. The spec file has been corrected in place; no code, probe
result or classification in this report changes.

## 9. Trees untouched

Only `integrated/` changed under I06, and only these files:
`backend/tests/test_gaps_retry.py`, `backend/tests/
test_gaps_notify_search_exports.py` (ported as-is),
`acceptance/task-i06-diffs-for-i02.md`, `acceptance/
task-i06-diffs-for-i04.md`, this report. `dev/`, `app-gaps/`,
`mseries/` and both frozen candidates untouched (verified: no file in
those trees newer than this task's start, excluding `__pycache__`
residue). Other Phase 2 work observed in integrated/ while I06 ran:
I07's `evidence_monitoring.py` transplant + interim report (17:44–
17:48 UTC), I05's diffs file for I02 (17:52), I02's main.py insertions
(I05/I07, 18:01) and merged ROLE_PERMISSION_MATRIX.md (18:01) — none
of it touched by I06.
