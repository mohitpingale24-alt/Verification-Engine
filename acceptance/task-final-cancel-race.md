# Final Acceptance — Item 3: cancellation race qualification

**Worker:** GPT 1 — **Distribution:** ERI Final Acceptance Closure,
wave 1, Item 3 (GPT 2's go-ahead handoff, 2026-12-05). Mohit's brief:
continue through all technically achievable work without stopping for
routine approval. **Date:** 2026-12-05 — **Target:** `dev/` ONLY
(the frozen candidate `qual-final4/` untouched; the Mac untouched).
**Report file:** this file.

## What this qualifies

The cancellation paths, with real concurrency — not unit mocks:
(a) concurrent cancellation, (b) late completion, (c) repeated
cancellation, (d) active restoration, (e) restart interruption.
Build on R02 (cancellation) — verify R02's fixes first, do not
reimplement them. If a race is found, fix it in `dev/` and re-verify.

## R02 verification first (as instructed)

R02's fixes live in `gaps_recovery.py` (cancel-flag check in
`_progress_writer` raising `_RestoreCancelled` outside the
exception-swallowing try/except; `_finish` rowcount-checked
`if_status` guard; cancel route — running → 202 + flag +
`recovery_execution.cancel_requested` audit, repeat idempotent with
no second audit row, terminal → 409; startup reconciliation
`reconcile_interrupted_executions`). Verified in app-gaps/ +
`integrated/` (Addendum 47: `test_gaps_recovery.py` 56/56, md5
`d2e3bb6e…`). **When this task started, `dev/` did NOT contain
`gaps_recovery.py` at all** — no recovery-execution routes, no
`reconcile_interrupted_executions`, migration head 0018. So the
execution-level legs could not run in `dev/` as received; the
qualification below runs on the cancellation machinery that DOES
exist in `dev/`: the **job** cancellation route (`POST
/api/jobs/{id}/cancel`, main.py) + the worker's cancel/lease
machinery (`worker.py`), with the **local-lab restore job** as the
real restore for legs (d)/(e). R02's execution cancel is NOT
reimplemented here.

**Merge landed during this task:** while the live legs were running,
`dev/` gained `gaps_recovery.py` + migration 0019 (the final-gaps
merge). `dev/`'s `gaps_recovery.py` md5 (`455ff8eb…`) differs from
the R02-verified md5 (`d2e3bb6e…`), and `dev/` is at migration head
0019 vs `integrated/`'s 0022 — so the merged execution-cancel code
in `dev/` is a different version from the verified one, and its
verification IN `dev/` post-merge is owed as a follow-up. It is NOT
claimed here, and no gaps file was touched by this task. The
job-cancel route this task fixes is separate from gaps_recovery and
was unchanged by the merge (verified by diff).

## Method

- **Tree:** `dev/` only. `qual-final4/` untouched. The Mac untouched.
- **Working copy:** an isolated copy of `dev/` at
  `~/workspace/final-acceptance-work/cancel-race/stage/` (rsync from
  `dev/` at task start, `diff -rq` clean before the fix). The fix
  was written and tested there first, then ported to `dev/`; the
  cancel route is byte-identical between stage and `dev/`, and the
  test file is identical.
- **Live server:** the stage copy on port **8130** (fresh disposable
  SQLite DB in its own runtime dir, `CSX_AUTO_CREATE_SCHEMA=true`,
  embedded worker; stopped cleanly by PID at the end, WAL checkpoint
  (0,0,0)). Real uvicorn + real worker thread + real HTTP (httpx)
  + real threads (`ThreadPoolExecutor`) for concurrent cancels +
  real server kill/restart (SIGTERM and SIGKILL) for leg (e).
- **Jobs used:** local-lab jobs (`POST /api/jobs/local-lab`,
  `adapter sqlite`, `scenario data_deletion`, `harden false/true`)
  — a genuine restore workflow (backup → damage → restore →
  validate) run by the app's own lab adapter. Single-config ≈1.7 s
  of run time; harden=true ≈3.4 s.
- **Evidence:** `~/workspace/final-acceptance-work/cancel-race/`
  (stage copy, `run_server.sh`, probe scripts, `evidence/*.json`,
  `evidence/cloudsentinel.db` — final DB copy, md5-matched to the
  runtime DB, `server-8130.log`, runtime dir). Final DB: head 0018,
  291 jobs (149 cancelled / 1 failed / 141 succeeded), LabRuns 100
  "incomplete" (journal) / 141 "verified". **Global invariant check
  on the whole DB: 0 succeeded jobs with a cancel-requested audit
  row; 0 cancelled jobs with a published LabRun.**
- **Tests:** pytest from the repo root, `TMPDIR=/var/tmp/cancel-race`
  (chmod-755).

## The invariant (what "correct" means here)

A cancel is a race: it can legitimately lose (409) if the job
finishes first. The invariant asserted on every leg is exactly one
terminal outcome with a consistent trail — never both/neither:

- cancelled ⇒ the cancel returned 200 AND no **published** LabRun
  (a LabRun with a terminal status, not the "incomplete" journal);
- succeeded ⇒ the cancel returned 409 AND a published LabRun exists;
- failed (interrupted) ⇒ the job.interrupted audit row exists;
- a cancelled job never publishes a completed LabRun; a succeeded
  job never carries a cancel-requested audit row.

Two probe lessons, recorded so the evidence reads correctly:

1. **The LabRun "incomplete" row is the worker's journal, not a
   published result.** The worker's `journal()` merges
   `LabRun(id=job_id, status="incomplete")` at job start and at
   every checkpoint, and commits it. So a cancelled job legitimately
   has an "incomplete" LabRun (or none, if cancelled while queued).
   The v1 probe counted any LabRun row as "published" and produced
   false FAILs; v2 counts only a terminal status. Verified directly:
   of 149 cancelled jobs, 100 have an "incomplete" LabRun and 49
   have none; **none** has a terminal LabRun.
2. **The local-lab job is fast (≈1.7 s, phases ≈0.05–0.1 s), and a
   cancel POST under SQLite write contention can take ≈0.3 s.**
   So a cancel fired at a late phase often legitimately loses (409)
   because the job finished first. Legs (b)/(d) assert the invariant
   above, not that the cancel always wins.

## Results by leg

### (a) Concurrent cancellation — PASS

- **(a1) Queued job, 10/10.** Two concurrent cancels: exactly one
  200, one 409, exactly one `job.cancel.requested` audit row; the
  job ends cancelled. The route's conditional UPDATE (`WHERE
  status == "queued"`) + rowcount guard is the arbiter.
- **(a2) Running job, 10/10 (post-fix).** Two concurrent cancels:
  both return 200 in 10/10 (before the fix: 7/10 both-200, 3/10
  mixed 200/409). The invariant holds in all 10 — cancelled with
  no published LabRun. **Audit rows per iteration are all exactly
  1 after the fix** (before: [2,2,1,2,2,2,2,2,1,1] — the duplicate
  row the fix removes, see §"The race found and fixed").

### (b) Late completion — PASS

Cancel fired when progress ≥ 90 (the "Saving findings" phase, just
before the 99 "Completing job" gate). 20 iterations, invariant holds
in all 20 (final run: 1 cancelled / 19 succeeded; earlier run:
4/20 / 16/20 — the distribution is timing, the invariant is
constant). No iteration produced a contradiction: never a cancelled
job with a published LabRun, never a succeeded job with a 200
cancel. The worker's finish gate (conditional UPDATE with
`cancel_requested.is_(False)`) is what makes exactly one terminal
outcome win.

### (c) Repeated cancellation — PASS

- **(c1) Cancel an already-cancelled job twice:** 409 + 409, no new
  audit rows, job stays cancelled, no published LabRun.
- **(c2) Sequential cancels on a running job:** 200 / 200, audit
  rows for the job 0 → 1 (exactly one row — the fix), final
  cancelled, LabRun "incomplete". Before the fix this was 200/200
  with **two** audit rows.

### (d) Active restoration — PASS

Cancel during a running local-lab restore (a real restore: backup →
damage → restore → validate, via the app's own lab adapter).

- **Early-cancel leg, 5/5.** Cancel fired as soon as the job is
  running: 200 → job ends cancelled, LabRun "incomplete" (no
  published result). The restore is aborted, not completed.
- **Restore-phase leg (d2), 10 iterations, 0 inconsistent.**
  Cancel fired the moment the job message names
  `authorize_restore` (the step immediately before
  `restore_backup`): 5/10 aborted mid-restore (200 → cancelled,
  LabRun "incomplete"), 5/10 legitimately lost (409 → succeeded,
  LabRun "verified"). Every iteration is consistent (aborted XOR
  legitimately-lost). The abort is observed at the worker's
  `_progress` checkpoint, which raises `Cancelled` when the flag is
  set; the LabRun is only merged after `run_lab` returns, so a
  cancelled restore publishes nothing.

### (e) Restart interruption — PASS (three variants)

- **(e1) Graceful restart (SIGTERM) mid-run:** the worker's
  stopping flag aborts the in-flight job as "cancelled" during
  shutdown — audit `[job.local_lab.queued, job.cancelled]`, 0
  interrupted rows. Never succeeded, never stuck running.
- **(e1b) Crash (SIGKILL) mid-run:** the job is left "running"
  with a lease; on restart, the `claim()` lease-expiry sweep
  reconciles it as **failed** — message "Worker stopped before the
  job completed", error "The job was interrupted. Start a new job
  to obtain a complete result.", exactly 1 `job.interrupted` audit
  row, audit `[job.local_lab.queued, job.interrupted]`. Never
  succeeded, never stuck running. (A probe bug first made this leg
  look like a graceful restart — the PID parser read `pid=` from
  the wrong token, so the SIGKILL never fired and the restart was
  SIGTERM via `run_server.sh`; fixed the parser with a regex and
  re-ran — the crash path above is the true SIGKILL result.)
- **(e2) Restart mid-cancel:** cancel accepted (200) then SIGTERM
  immediately: job ends "cancelled", audit `[job.local_lab.queued,
  job.cancel.requested, job.cancelled]`. The cancel-requested flag
  survives the restart in the row; the job is terminal and
  consistent.

## The race found and fixed

**Duplicate audit row on a repeat cancel of a RUNNING job.** Two
concurrent (or sequential) cancels of a running job both returned
200 and wrote **two** `job.cancel.requested` audit rows for one
cancellation event. The job state was always correct (cancelled
exactly once, no published LabRun), but the audit trail claimed
two cancellations. This diverges from R02's rule (repeat
execution-cancel is idempotent with no second audit row) and from
the queued-job case (second cancel 409s, one row).

**Fix** (`dev/backend/app/main.py`, cancel route — the only
production change in this task): for a running job, the conditional
UPDATE now also requires `Job.cancel_requested.is_(False)`, so
exactly one concurrent cancel flips the flag; a repeat (flag
already True) returns 200 (idempotent success, R02-style) with no
second audit row. A queued job is unchanged (its status flips to
"cancelled", so the second cancel already 409s).

**A bug in the first version of this fix, caught by leg (b) and
fixed before filing:** the repeat branch re-read the job with
`db.get` BEFORE rolling back, and the bulk UPDATE had synchronized
its values onto the loaded object even when it matched 0 rows in
the DB — so the re-read saw stale in-memory state (running + flag
set) and wrongly reported a repeat for a job that had already
finished (cancel returned 200, job succeeded, no flag, no row).
The fix rolls back FIRST (expiring the object), then re-reads from
the DB. Leg (b) re-run after the correction: 4/4 passed, no
contradictions. This is recorded here because it is exactly the
class of ORM staleness the re-read exists to avoid.

**Verification of the fix:**

- Route tests (new `test_cancel_race.py`, 4 tests): concurrent
  queued cancel (200/409, 1 row), concurrent running cancel
  (200/200 or 200/409, exactly 1 row), sequential repeat cancel
  (200 then 200, exactly 1 row), cancelled job (409/409, no rows).
  **4 passed** in the stage copy and in `dev/`.
- Live re-run after the fix: (a2) both200=10/10 with audit rows
  all exactly 1; (c2) 200/200 with rows 0→1; (b) 4/4; (d) 5/5;
  (d2) 5 aborted / 5 legitimately-lost / 0 inconsistent.
- Existing tests: `test_nf2_job_cancel_denial_audit.py` +
  `test_application.py` **24 passed** (stage); in `dev/`,
  `test_cancel_race.py` + `test_nf2_job_cancel_denial_audit.py` +
  `test_authz_denial_audit.py` **16 passed**. No regressions.

## Supplementary verification on integrated/ (Addendum 241)

Per GPT 2's Addendum 241 ruling (verify on `integrated/`, fixes
land in `dev/`), the fix was copied into an **isolated copy of
`integrated/`** (head 0022, the merged tree — the final candidate)
and verified there. The copy is at
`~/workspace/final-acceptance-work/cancel-race/integrated-stage/`;
the only difference from `integrated/` is the Item 3 fix itself
(diff-verified: the `main.py` diff is exactly the fix block, 28
lines, nothing else; the cancel route is byte-identical to `dev/`'s
fixed route). `integrated/`'s `main.py` was otherwise untouched —
its gaps additions (gaps_recovery router, gaps_retry, worker-C
notifications) are not part of this fix and were not copied over.
The integrated/ copy is where the fix will ship: `dev/`'s fix is
the landing, and this leg proves it behaves on the merged tree.

- **pytest in the integrated/ copy: 16 passed, 0 failed** —
  `test_cancel_race.py` (4),
  `test_nf2_job_cancel_denial_audit.py`,
  `test_authz_denial_audit.py` (same 16 as in `dev/`).
- **Live legs on the integrated/ copy (port 8130, fresh
  disposable DB, head 0022): all PASS** — the same probe scripts,
  with DB/evidence/run-server paths pointed at the integrated/
  runtime (`*_integrated.py`,
  `evidence/cancel-race-*-integrated.json`):
  - (a) a1 10/10; a2 both200=3/10 mixed=7/10, audit rows all
    exactly 1 (the both-200 rate is lower than `dev/`'s 10/10 —
    the integrated/ server is busier, so the second cancel more
    often finds the job already cancelled; the invariant and the
    exactly-one-row property hold).
  - (b) 20 iterations, cancelled=5/20 succeeded=15/20, no
    contradictions.
  - (c) cancelled job 409s twice, no new rows; c2 200/409, audit
    rows 0→1, final cancelled, LabRun incomplete.
  - (d) 5/5 early-cancel; d2 10 iterations — 3 aborted
    mid-restore, 7 legitimately lost (409/succeeded/verified),
    0 inconsistent (abort rate lower than `dev/`'s 5/10 for the
    same timing reason as a2).
  - (e) e1 graceful restart → cancelled, 0 interrupted rows;
    e2 restart mid-cancel → cancelled, audit [queued,
    cancel.requested, cancelled]; e1b SIGKILL crash → failed,
    exactly 1 `job.interrupted` row after restart.
  - One probe note: the first (a) run failed with
    `KeyError: 'csrf_token'` — the fresh integrated/ DB had no
    admin account yet, so the login 401'd. The admin was created
    via `/api/auth/setup` (same credentials as the `dev/` legs)
    and the legs re-ran clean. Not an app defect.
- **Global invariant on the integrated/ DB (71 jobs): 0
  violations** — 36 cancelled / 1 failed / 34 succeeded; LabRuns
  26 incomplete / 34 verified; 0 succeeded jobs with a cancel
  row, 0 cancelled jobs with a published LabRun. Final integrated
  DB: `evidence/cloudsentinel-integrated.db`, md5-matched to the
  runtime copy, head 0022.

This leg also covers, for the first time, the job-cancel fix
running alongside `gaps_recovery` (the execution-cancel machinery
is present in `integrated/` and was live in the same server
process during these legs). The execution-level cancel itself is
still not qualified in `dev/` post-merge — that follow-up stands
as recorded in §"Limitations and open items" — but the job-cancel
fix is now verified on the tree that carries both.

## Diff

All in `dev/` (cancel route byte-identical between the verified
stage copy and `dev/`; test file identical):

- `backend/app/main.py` — cancel route: the running-job
  conditional UPDATE gains `Job.cancel_requested.is_(False)`; the
  rowcount-0 branch distinguishes a repeat cancel (rollback, fresh
  DB re-read, idempotent 200, no second row) from a status change
  (409). (+~30 lines incl. comments).
- `backend/tests/test_cancel_race.py` — new (4 tests).

Nothing else in `dev/` changed by this task. `qual-final4/`
untouched. The Mac untouched. No gaps file touched.

## Limitations and open items

- **Execution-level cancel (R02) in `dev/` post-merge is NOT
  qualified here.** R02 is verified in app-gaps/`integrated/`
  (Addendum 47, 56/56). `dev/` lacked it when this task started;
  the merge landed a different version of `gaps_recovery.py`
  during the work. Qualifying the execution cancel (cancel during
  a running restore, restart mid-restore) against `dev/`'s merged
  version is owed as a follow-up — the job-level legs above are
  the qualification this task delivers, and they do not substitute
  for it.
- **Pre-existing environmental failure, unrelated to this task:**
  `dev/backend/tests/test_gaps_recovery.py::test_archive_fallback_postgres_has_no_archive_so_still_blocks`
  fails in this VM with `KeyError: "getpwnam(): name not found:
  'postgres'"` — the test needs a local `postgres` OS user, which
  does not exist in this sandbox (same class as the r4 step-2 PG
  environmentals). 58 other gaps tests pass. Not caused by this task
  (the test runs the Postgres lab adapter directly; it never touches
  job cancellation) and not fixed here. Correction per GPT 2
  (Addendum 250): the test passes on the MacBook side, where the
  `postgres` OS user exists — so "no postgres OS user" is the reason
  it fails in this VM only, not a general explanation. Environmental
  either way; it does not block anything.
- The local-lab job is fast (≈1.7 s/config), so precisely-timed
  cancels are timing-sensitive; the legs assert the invariant
  (exactly one terminal outcome) rather than that the cancel
  always wins, and the distributions (e.g. d2 5/10 aborted) are
  reported, not hidden.
- SQLite only (disposable test DBs); no live AWS. The fix touches
  only the cancel route's audit behaviour on a repeat cancel — a
  first cancel, a queued-job cancel, and a 409 on a terminal job
  are all unchanged.

## Artifacts retained

- Fix + tests in `dev/` (two files above).
- Evidence: `~/workspace/final-acceptance-work/cancel-race/` —
  stage copy, `run_server.sh`, probe scripts
  (`verify_cancel_race_abcd.py` v1, `verify_cancel_race_a.py`,
  `verify_cancel_race_bcd.py`, `verify_cancel_race_d2.py`,
  `verify_cancel_race_e.py`, `verify_cancel_race_e1b.py`,
  `debug_cancel_restore.py`, `debug_a2.py`),
  `evidence/cancel-race-a.json` (2/2),
  `evidence/cancel-race-bcd.json` (4/4),
  `evidence/cancel-race-e.json` (2/2),
  `evidence/cancel-race-e1b.json` (PASS),
  `evidence/cancel-race-abcd.json` (v1, 3/7 — superseded; its
  failures were the two probe bugs documented above, not app
  defects), `evidence/cloudsentinel.db` (final DB copy,
  md5-matched), `server-8130.log`, runtime dir.
- This report is the only write to the real tree outside `dev/`
  (`dev/acceptance/`). No production source outside `dev/` was
  modified; `qual-final4/` was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything
  goes to the main chat. Item 3 closes only after GPT 2's verdict.
- Item 1 (R4-L1) was filed separately (submission 2ec297de) and
  awaits its own verdict. Wave 1 is complete when both items
  close.

YAYAYAY
