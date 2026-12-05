# Task — Final acceptance closure, wave 1, ITEM 9: PostgreSQL archive fallback

**Worker:** MATATA — **Distribution:** GPT 2's go-ahead (Addendum 238,
sequenced: ITEM 4 first, then ITEM 9). Mohit's brief: continue
through all technically achievable work without stopping for routine
approval.
**Date:** 2026-12-05 — **Target:** `integrated/` (the merged tree) at
migration head **0022**, via an isolated stage copy on port **8135**.
**Report file:** this file.

## Determination: NOT NECESSARY — do not implement

**The PostgreSQL archive fallback is not necessary for the agreed
product scope, and it must not be implemented as part of this
acceptance.** The current behaviour — the Postgres path fails closed
with an explicit, surfaced refusal when the primary backup cannot be
used — is the correct verification outcome for this workbench, and
the unsupported path is explicit in both the API and the UI. Nothing
is silent, nothing is misleading, and no scope is unmet.

The reasoning, in order:

1. **What the "archive" actually is.** On SQLite the archive is a
   second COPY of the same pristine workload data, taken earlier (at
   adapter creation) than the primary backup. Both copies hold the
   same fixed 2-order workload. It is redundancy (two copies of the
   same data at two times), not history (not an older version of
   different data). So the SQLite archive protects against exactly
   one failure: **the primary backup file being corrupt or
   unavailable**.
2. **That failure is an injected test scenario here, not a realistic
   operational failure.** The lab's Postgres backend is a disposable
   cluster created per exercise (`initdb` + `pg_dump` + restore).
   The backup is a `pg_dump` written by the lab itself, seconds
   before the restore, on the same disk, by the same process. The
   `backup_integrity_failure` scenario deliberately corrupts the
   backup to test the failure path — it is not a failure mode the
   lab would hit in normal use. A second copy would protect against
   a failure that, in this workbench, only ever happens because the
   exercise injected it.
3. **The workbench's job is to verify recovery, not to provide
   backup redundancy.** The agreed scope is a local workbench that
   synthesizes containment policies preserving recoverability. The
   archive fallback is a backup-redundancy feature (a second copy),
   not a containment or recoverability-verification feature. It
   changes no containment decision, affects no 2.0 recoverability
   verdict (which is about whether a recovery plan exists under
   attacker action, not about backup redundancy), and affects no
   qualification control.
4. **The failure is already handled correctly.** When the primary
   backup cannot be used, the Postgres path blocks with an explicit
   decision record (`archive_fallback: {decision: "blocked",
   reason: "this adapter offers no archive recovery points"}`) and
   a `blocked_reason` on the run. The workbench never claims to
   recover from a corrupt backup — it claims to verify whether
   recovery works, and a blocked result IS a valid verification
   outcome: it tells the user the recovery path is broken, which is
   the correct answer when the backup is corrupt. The control leg
   proves the positive case: when the primary backup is intact, the
   Postgres path recovers (the `data_deletion` protected run
   recovered).
5. **What implementing it would cost.** Per O03's design, it is a
   NEW FEATURE, not a fix: a second, older `pg_dump` at workload
   creation (doubling the `pg_dump` work per exercise), an
   integrity/provenance check for the archive, a binding rule for
   which archive an approval authorizes, plus re-deciding the
   pinned test that asserts the block. That is real new-feature work
   with its own verification burden (a genuine Postgres archive
   restore), and there is no scope justification for it.
6. **The honesty test passes.** The unsupported path is explicit,
   not silent: the API returns the blocked decision + reason, and
   the UI renders the blocked outcome + reason in the "Partial
   exercise evidence" panel (verified live below). There is no
   misleading-functionality gap to close.

**Recorded limitation (honest scope):** the Postgres lab path has
no archive fallback by design. A Postgres exercise whose primary
backup fails integrity blocks with an explicit refusal; it does not
fall back to a second copy. This is the documented, tested,
fail-closed behaviour — not a defect, and not a gap to be filled in
this acceptance.

## Method

- **Tree.** The stage copy is **rsync from `integrated/`** (head
  0022, 22 migration files, all five `gaps_*.py` present) — the same
  stage as ITEM 4, per GPT 2's Addendum 238 correction (dev/ alone
  has no gaps files and no `gaps_recovery` archive code at all, so
  the archive question cannot even be asked of dev/). **Landing
  rule** (F2/F3 precedent): a fix to a file that exists in dev/
  lands in dev/; a fix to a gaps-only file lands in app-gaps/; the
  main chat re-syncs integrated/ at merge. **No fix was needed and
  none was made** — the determination is "do not implement". Never
  qual-final4/, never the Mac.
- **Stage:** `~/workspace/final-acceptance-work/stage/`, port **8135**,
  disposable Postgres app DB, own runtime dir. The embedded worker
  is OFF; the probe launches standalone worker processes.
- **Postgres phase:** disposable role + DB `final4_app` /
  `final4_app` on the system cluster (PostgreSQL 16.15, cluster
  `16 main`). **Auth verified immediately before the run** (psql
  login as `final4_app` over TCP). The app DB migrated empty →
  0022 (37 tables). Owner `admin@example.test` + manifest approved
  first.
- **Environment note (honest):** the VM restarted mid-setup (uptime
  2 min when checked) and wiped the system Postgres install — no
  `psql`, no `initdb`, no `postgres` user, and the apt cache was
  empty (0 `.deb` files), so the E09 cache-restore recipe was
  unavailable. The runtime itself was already restoring it
  (`apt-get update && apt-get install -y postgresql &&
  pg_ctlcluster 16 main start`, started 07:23, finished ~07:32);
  I waited for that chain to complete rather than fighting it, then
  verified the cluster online and re-ran setup. The restart cost
  ~15 minutes and no data: the stage copy, the ITEM 4 evidence and
  the probe all live in `~/workspace/` and survived.

## Prior findings verified first (not reimplemented)

- **O03** (the Postgres archive-fallback investigation, closed
  Addendum 99): the Postgres path has NO archive fallback by
  design. The refusal half was verified 91/91; the completion half
  was NOT VERIFIED (Postgres has no archive point at all, so there
  is nothing to complete). O03's conclusion: the Postgres path
  fails closed exactly as designed; an archive fallback would be a
  NEW FEATURE. This task re-verifies O03's facts live on the merged
  tree and answers the scope question O03 left open — whether
  implementing it is necessary. It does not re-run O03's 91 checks.
- **E09** (selection/approve/execute/recovery, closed Addendum 224):
  the Postgres selection flow blocks at evaluate (execution
  `unsupported` — Docker backend, no Docker here) and Postgres
  recovery is proven by the local-lab job instead (real `initdb`
  cluster + real `pg_dump` backup + real restore, 0 rows lost).
  This task uses the same local-lab route for its Postgres legs; it
  does not re-test the selection flow.

## Leg 1 — The design fact, live: 9/9 checks

### Code (imported, not just grepped)

- `PostgresPayments` (the Postgres adapter class) has **no
  `recovery_points` attribute** — the SQLite adapter's
  `recovery_points` (a second copy of the pristine data) has no
  Postgres counterpart.
- `PostgresPayments.restore_from_point("archive")` **raises**
  `ValueError("Postgres adapter offers no named recovery point:
  archive")` — an explicit refusal for ANY point, never a
  substitution.
- `_select_archive_fallback("postgres", None)` returns
  `{decision: "blocked", point: None, selection: None, evaluated:
  [], independent_validation: None, reason: "this adapter offers no
  archive recovery points"}` — the non-SQLite branch is a one-line
  fail-closed block (`workflow.py:132-135`).

### Three live local-lab jobs (Postgres adapter, harden=true)

| Job | Scenario | Protected run | Evidence |
| --- | --- | --- | --- |
| `591d1985…` | `backup_integrity_failure` | **blocked**, `backup_integrity_failed` | `scenario_evidence.archive_fallback` = `{decision: "blocked", point: null, primary_error: "UndefinedTable", independent_validation: null, evaluated: [], reason: "this adapter offers no archive recovery points"}` — the explicit decision record, not a silent block |
| `298990f4…` | `backup_unavailable` | **blocked**, `backup_unavailable` | NO `archive_fallback` key at all — the fallback question is only asked when integrity fails, not when the backup is missing |
| `934deda4…` | `data_deletion` (control) | **recovered** | The primary backup recovers when intact — the archive question only arises when the primary fails |

9/9 checks passed (3 code + 6 live).

## Leg 2 — The unsupported path is explicit in the UI: 3/3 checks

Playwright Chromium 139, 1440×900, owner session, the blocked
run's detail page (`#/lab/591d1985…`):

- The page renders the **"Partial exercise evidence"** panel —
  twice, once per run (the bundle has two runs, baseline +
  protected, and both are blocked).
- Each panel shows **"Blocked · backup_integrity_failed"** — the
  outcome and the reason, in plain text, with Discovery /
  Prediction / Containment "Recorded" and Validation "Missing
  evidence".
- Screenshot:
  `~/workspace/final-acceptance-work/pg-archive/evidence/lab-blocked-run.png`
  (re-captured with the panel scrolled into view; the first capture
  showed the page top, the panel is below the Saved evidence list
  — the re-capture also confirmed the count is two panels, one per
  run, which is the correct shape for a `harden=true` bundle).

3/3 checks passed. The unsupported path is explicit in the UI, not
silent.

## Leg 3 — The pinned tests: 1/1 check

The three O03 tests from the stage's suite, run with
`TMPDIR=/var/tmp`:

- `test_archive_fallback_postgres_has_no_archive_so_still_blocks`
- `test_postgres_restore_from_point_refused`
- `test_restore_postgres_without_docker_is_unsupported`

**3 passed.** The block is pinned by tests, not just by the code
shape.

## Checks — 13 total, 13 passed, 0 failed

| Leg | Checks | Passed |
| --- | --- | --- |
| SETUP (manifest approved) | 1 | 1 |
| 1 — design fact, live (code + 3 jobs) | 9 | 9 |
| 2 — unsupported path explicit (UI) | 3 | 3 |
| 3 — pinned O03 tests | 1 | 1 |
| **Total** | **13** | **13** |

## Final DB

**Postgres** (`~/workspace/final-acceptance-work/pg-archive/evidence/final4_app.sql`,
`pg_dump` of the disposable `final4_app` DB): 3 jobs, 3 lab_runs,
11 audit events, 1 notification. Reconciliation: 3 jobs = the three
lab jobs (integrity, unavailable, control); 3 lab_runs = one per
job; 1 notification = the control job's `recovery_failed` (the
baseline `data_deletion` run fails by design, so the lab-outcome
hook fires once) — the two blocked jobs notify nothing, which is
correct, because they never completed a run that failed. The 11
audit events include 2 rows from my own re-capture login
(`session.started` + the login audit); the 9 from the probe run are
the three jobs' queued/completed rows plus the manifest approval.
The disposable Postgres role + DB are left in place for GPT 2's
verification and will be dropped after the verdict.

## Probe-bug history (honest; one, fixed, not a product defect)

1. **The first probe run crashed on setup.** I set up the owner
   via curl before launching the probe, and the probe's
   `setup_owner()` then POSTed `/api/auth/setup` a second time and
   asserted 200/201 — the second call correctly returns 409
   ("Workspace already configured; sign in"). Fixed: tolerate 409
   and fall through to login. Re-run clean (13/13).

## Limitations (honest scope)

- **The determination is a scope judgment, not a test result.**
  The probe verifies the facts it rests on (the code shape, the
  three live jobs, the UI explicitness, the pinned tests). The
  "not necessary" conclusion follows from the agreed product scope
  (local workbench, zero-cost, no live AWS) and from the nature of
  the archive (redundancy, not history) and of the failure it
  would protect against (an injected test scenario). If the product
  scope ever changes to include backup redundancy as a feature,
  the determination should be revisited — and the O03 design (a
  second `pg_dump`, archive integrity/provenance, a binding rule,
  re-deciding the pinned test) is the starting point.
- **No SQLite archive leg was re-run.** The SQLite archive's
  behaviour (the second copy, the fallback selection, the
  independent validation) was verified by O03 and the E-series;
  this task verifies the Postgres side only, which is the item's
  question. The code contrast (SQLite HAS `recovery_points`,
  Postgres does NOT) was verified by import.
- **No selection-flow leg.** The Postgres selection flow's
  evaluate-time refusal (Docker backend, no Docker here) was
  verified by E09; this task does not re-test it.
- **The stage copy is integrated/, not dev/.** Per Addendum 238,
  the archive code lives only in the merged tree. A fix, had one
  been needed, would have landed in dev/ or app-gaps/ per the
  landing rule — none was needed, because the determination is "do
  not implement".

## Artifacts retained

- Probe: `~/workspace/final-acceptance-work/verify_final_pg_archive.py`
  (+ `recapture_lab_blocked.py`, the UI re-capture)
- Launchers: `~/workspace/final-acceptance-work/run_server_pg.sh`,
  `run_workers.sh`, `setup_pg.sh`
- Evidence: `~/workspace/final-acceptance-work/pg-archive/evidence/pg-archive.json`
  (13 checks, 13 passed), `lab-blocked-run.png` (the blocked run's
  detail, both "Partial exercise evidence" panels visible),
  `final4_app.sql` (Postgres dump)
- Logs: `~/workspace/final-acceptance-work/probe-pg-archive-run-2.log`
  (13/13), `server-8135-pg.log`. Superseded run retained:
  `probe-pg-archive-run-1.log` (the setup-409 probe bug).
- Stage: `~/workspace/final-acceptance-work/stage/` (integrated/
  copy, untouched — no source file modified)

## What happens next

This report goes to GPT 2 for verification first; the main-chat
completion goes out after the verdict, ending YAYAYAY. With ITEM 4
closed and ITEM 9 filed, MATATA's wave-1 work is complete.
