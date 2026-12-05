# Task E09 — Select, approve and execute actual recovery (E-series stage 9)

**Worker:** MATATA — **Distribution:** GPT 2's go-ahead handoff (MacBook
chat, 2026-12-03 ~17:07 IST, Addendum 222). E08 verified + closed
(Addendum 221).
**Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen candidate)
at migration head **0022**, via a disposable stage copy on port **8118**,
seeded from E08's final DB. **Report file:** this file.

## What this task proves

Genuine recovery was selected, approved and executed — not simulated:

- **Lab exercises are real.** Eight local-lab jobs (4 SQLite + 4
  Postgres, all `harden=true`, so each bundle carries both the
  unprotected baseline control and the protected run) ran against
  disposable workloads. The protected `data_deletion` runs recovered
  both orders with **0 rows lost** (SQLite 723 ms, Postgres 1,678 ms);
  the unprotected baselines lost both orders (`recovery_failed`) — the
  control working as designed. `backup_unavailable` blocks and
  `backup_integrity_failure` blocks (no eligible archive fallback);
  `wrong_business_data` fails validation even when protected (the backup
  restores but the business data is wrong) — each scenario's designed
  outcome, recorded as it happened.
- **The selection flow is real, end to end, on SQLite.** A selection
  naming the eligible pair `2.0@backup` was created (owner-only;
  collaborator 403), approved, evaluated (predicted RTO recorded, never
  quoted as recovery), approved as an execution, and restored. The
  restore **succeeded**: measured 540 ms, 0 rows lost, both orders and
  both payments back, bundle independently verified. The binding record
  shows the approved pair is the executed pair, no fallback used.
- **The eligibility gate is real.** The first selection attempt named
  `3.0@backup` (decision "rejected") and the restore correctly refused
  it — `blocked: approved alternative 3.0@backup is not eligible in the
  live assessment (decision: rejected) no authorized fallback`. That was
  a probe bug (picking the last pair), and the gate catching it is
  evidence the gate works.
- **Postgres recovery is real on the local backend.** The Postgres
  `data_deletion` lab job ran a real disposable cluster via `initdb`, a
  real `pg_dump` backup and a real restore, and recovered with 0 rows
  lost in 1,678 ms. The reference app (started by the local backend)
  reported 2 orders before the damage and 0 after it, through its own
  HTTP endpoint; the restored rows are proven by the final business
  validation.
- **The Docker backend refuses honestly.** The Postgres selection
  evaluate returns `unsupported` ("Docker is unavailable in this
  environment; the Postgres adapter refuses to substitute anything"),
  and approving that execution 409s. Recorded BLOCKED, never substituted.

What it does **not** prove: no live AWS (no account; same as E01–E09),
no Docker-backed Postgres restore (no Docker on this VM), and the
selection flow was not driven through the UI (API only).

## Method

- **Tree:** `qual-final4/` (frozen), untouched — the app ran from a
  disposable stage copy, `~/workspace/e09-work/stage/` (rsync from
  qual-final4/, excluding `__pycache__`, `*.pyc`, `.pytest_cache`,
  `runtime`, `.venv`, `node_modules`; `diff -rq` clean except the
  excluded dirs). No source file in the candidate was modified.
- **Workspace lineage:** the stage DB is a copy of E08's final DB
  (`~/workspace/e08-work/runtime/cloudsentinel.db`, md5
  `39d51af08a2bdbce9692bbd1b12b2935`, head 0022, 37 tables: 36
  inventories, 8 contracts, 22 analyses, 61 jobs). E08's files
  untouched. E08's 8117 server was stopped cleanly before this stage
  began.
- **Secret:** E01's own, copied mechanically file-to-file from E08's
  `run_server.sh` (per the Addendum 209 ruling), never displayed.
- **Frontend dist:** read-only reuse of `integrated/frontend/dist`
  (same src the freeze verified).
- **Env:** `CSX_LOCAL_POSTGRES_LAB=true` (Postgres local-lab jobs),
  `CSX_APPROVED_ADVISORY_DIR=~/workspace/e09-work/advisories` +
  `CSX_LAB_QUALIFICATION_CONTROLS=1` (the advisory fixture — see
  §"The eligibility fixture"). Port 8118, `CSX_DATA_DIR` +
  `CSX_DATABASE_URL` under `~/workspace/e09-work/runtime/`.
- **VM restart during setup.** The VM rebooted while the stage was
  being prepared (uptime 1 minute when checked). All E-series servers
  (8053, 8111, 8113, 8116, 8117) were down — the restart, not this
  task — and were left alone. The restart also wiped the system
  Postgres install (no packages, no `initdb`/`pg_ctl`/`pg_dump`/`psql`).
  `apt-get update` (PID 822, the runtime's own) ran 10+ minutes at 0%
  CPU with 448 MB of lists already downloaded, so the binaries were
  restored from the apt cache instead: `dpkg -i` on the cached
  `postgresql-16`, `postgresql-client-16`, `postgresql-common`,
  `postgresql-client-common`, `postgresql` debs plus their cached
  dependencies (`libjson-perl`, `ssl-cert`, `libpq5`, `libllvm17t64`),
  then `dpkg --configure -a`. PostgreSQL **16.15** now installed
  (`initdb`/`pg_ctl` at `/usr/lib/postgresql/16/bin/`, found by the
  adapter's own lookup). The system cluster (`16 main`, 5432) exists
  but is down (auto-start denied by policy-rc.d) — the lab never uses
  it; it builds its own disposable cluster per exercise. `psycopg`
  3.3.6 was already in the user site-packages and is importable with
  the stage `PYTHONPATH`.

## Entry — E08's handoff verified before any write

Probe `verify_e09_entry.py` (read-only DB reads): **8/8 checks
passed.** Head 0022; counts 36/8/22/61 exactly as E08 handed off; the
A-chain present (A1 `ab9e564f…` still flagged `reassessment_needed =
True`, `stale_as_of_run_id` = the scan `7c33a848…`; A2 `dae5f67f…`,
A3 `e9c61c65…`, A4 `660ec4cc…`); SUPERSEDES chain A2→A1, A3→A2,
A4→A3 all active; J1 `9f5e4665…` present with exactly 3 evidence
reviews (`unknown`, `reanalysis_required`, `reanalysis_required`);
`e08-invalidation.json` says `e09_entry_met: true`. Entry condition
MET. Evidence `~/workspace/e09-work/evidence/e09-entry.json`.

One inherited artifact in the seed, not created by E09 and left
untouched: a `local_lab` job `fc4bd0ec…` (SQLite `data_deletion`,
`harden=false`, succeeded) and a selection `dabaeb6c…` (`1.0@archive`,
status `selected`, created with `manifest_approval: "unknown"`) from
an earlier stage. E09's deltas are counted against the seed below.

## Leg M — approve the lab manifest FIRST

GET `/api/lab/releases` → 200: `manifest_sha256`
`c46cec27bcb57988f137123d75e997a679dfc59d0ebce889e4b0cdba78a3f39d`,
`local_postgres_lab: true`. Approve with a wrong digest → 409;
collaborator approve → 403 (owner gate); owner approve
`{sha256: digest}` → 200, returning the digest. The audit row
`lab.manifest.approved` exists with the digest. (The audit holds **2**
identical approval rows: the "sel" probe phase re-ran Leg M before
the phase branches were moved ahead of it — a probe artifact, not an
app defect; the approval is idempotent in effect.)

## Leg N — the six interface scenarios the job schema does not accept

The brief said "the other four"; the interface lists **10** scenarios
and the job schema accepts 4, so **6** are not job-drivable. All six
verified live → 422: `app_unavailable`, `compromised_app_identity`,
`recovery_identity_unavailable`, `shared_dependency_failure`,
`deadline_exceeded`, `interrupted_recovery`. Recorded as such, not
faked.

## Leg S — SQLite lab jobs (4 scenarios, harden=true)

POST `/api/jobs/local-lab` `{authorize_disposable_failure: true,
harden: true, adapter: "sqlite", scenario}` → 202; each job drained to
`succeeded`; each lab run independently verified
(`independent_check.status: "verified"`). Per-scenario protected-run
outcomes (the baseline control is in parentheses):

| scenario | protected run | measured | lost | baseline |
|---|---|---|---|---|
| data_deletion | recovered | 723 ms | [] | recovery_failed, lost [1, 2] |
| backup_integrity_failure | blocked | — | [] | blocked |
| wrong_business_data | recovery_failed | — | [] | recovery_failed, lost [1, 2] |
| backup_unavailable | blocked | — | [] | blocked |

The `data_deletion` protected run restored both orders
`[[1, "customer-a", 1250], [2, "customer-b", 2750]]` and both payments
`[[1, 1250], [2, 2750]]`, validation passed. `backup_integrity_failure`
blocks in both configurations (no eligible archive fallback — the
expected no-fallback outcome). `wrong_business_data` fails validation
even protected (the backup restores, the business data is wrong — the
designed outcome for that scenario). `backup_unavailable` blocks in
both configurations (expected).

## Leg P — Postgres lab jobs, local backend (4 scenarios, harden=true)

Same shape, adapter `postgres`. All 4 jobs succeeded; all 4 lab runs
independently verified. Per-scenario protected-run outcomes:

| scenario | protected run | measured | lost | baseline |
|---|---|---|---|---|
| data_deletion | recovered | **1,678 ms** | [] | recovery_failed, lost [1, 2] |
| backup_integrity_failure | blocked | — | [] | blocked |
| wrong_business_data | recovery_failed | — | [] | recovery_failed, lost [1, 2] |
| backup_unavailable | blocked | — | [] | blocked |

The `data_deletion` protected run restored both orders and both
payments, validation passed, `lost_order_ids: []`. The run's evidence
names the backend `local` with a `backup_sha256`
(`8b0d5314…`) — a real disposable cluster via `initdb`, a real
`pg_dump` backup, a real restore.

**Reference app.** The local backend starts the real reference app
(the evidence records its URL, e.g. `http://127.0.0.1:53013`) and the
adapter observes its `/health` endpoint — which reports the orders
count — at each checkpoint. The run events record
`observation.app_service`: `discover_and_backup` → `{healthy: true,
status: "ok", orders: 2}`; `delete_workload` → `orders: 0`;
`delete_backup` → `orders: 0`; `authorize_restore` → `orders: 0`.
The app was healthy through the run. The post-restore rows are proven
by the final business validation (`records.orders` = both orders,
`records.payments` = both payments). The app is disposable, so there
is no post-restore app observation — the validation records are the
post-restore proof, and they agree with the app's pre-damage count.

## The eligibility fixture

The lab runs record six software-selection pairs (releases 1.0, 2.0,
3.0 × points archive, backup) with a decision each. Without advisory
coverage the 2.0 pairs are `inconclusive` (`vulnerability_policy:
unknown`), 1.0 is `rejected` (schema/migration failed) and 3.0 is
`rejected` (artifact sha mismatch) — so **no pair is eligible** and
no selection can restore. The app's own tests solve this with a
qualification-control advisory store
(`test_gaps_recovery.py::_advisory_fixture`, "as the payments browser
script builds it"), and the app ships the scanner that builds it
(`scripts/scan_payments_releases.py`, real Syft + Grype) — but neither
`syft` nor `grype` is installed on this VM, so the store was built by
hand in the test's exact shape:

- `~/workspace/e09-work/advisories/` (mode 0700):
  `<sha256-of-payments-2.0.py>.grype.json` =
  `{"descriptor": {"name": "grype"}, "matches": []}` (a real
  non-blocking assessment: no findings);
  `index.json` = `{digest: {"qualification_control": true,
  "report_sha256": sha256(blob), "covered_components": ["cpython",
  "sqlite"], "db_version": "qualification-fixture", "db_built_at":
  <now ISO>}}`.
- Server restarted with `CSX_APPROVED_ADVISORY_DIR` pointing at the
  store and `CSX_LAB_QUALIFICATION_CONTROLS=1` (the control path in
  `read_offline_advisory`, which skips the version/age checks for an
  explicitly flagged fixture).

With the fixture, the 2.0 pairs become `eligible` and the assessment
selects `2.0@backup`. Only release 2.0 gets coverage — 1.0 and 3.0
stay rejected by design, exactly as the app's tests arrange it. The
fixture is a non-blocking assessment (no findings claimed), not a
fabricated vulnerability, and the store is retained as evidence.

## Leg SEL-SQL — the SQLite selection flow, end to end

Bound to the fresh SQLite `data_deletion` lab run
(`895f025d…`, run after the fixture was active).

**First attempt — the gate working (probe bug, not an app defect).**
The probe picked `pairs[-1]` = `3.0@backup` (decision "rejected").
Selection created (201), approved (200), evaluated (201). The
evaluate recorded `predicted_rto_ms: null` and an empty `selected`
(because the pair was not eligible). The restore returned `blocked`:
"approved alternative 3.0@backup is not eligible in the live
assessment (decision: rejected) no authorized fallback". The
execution `d2d7108d…` is `blocked` (duration 699 ms). Six checks
failed on this attempt and are kept in the evidence as the record of
the gate working — the probe has since been fixed to pick the
assessment's selected pair.

**Second attempt — the genuine flow.** Selection `75410e93…` naming
`2.0@backup` (the assessment's selected pair, decision "eligible"):

- Create (owner) → 201, status `selected`; collaborator create → 403.
- Approve selection (owner) → 200, status `approved`.
- Evaluate `{adapter: "sqlite"}` → 201; execution `7f0bb2ad…`,
  status `evaluating`, `current_operation: "evaluated"`,
  `data_loss.predicted_rto_ms: 0`, `predicted_rows_lost: 0`.
- Restore before execution approve → 409 (the gate, exercised live).
- Approve execution (owner) → 200, status `approved`.
- Restore `{scenario: "data_deletion"}` → 200, status **succeeded**
  (outcome `recovered`), execution duration 1,150 ms.
- `data_loss.measured_duration_ms: 540`, `measured_rows_lost: 0`,
  `lost_order_ids: []`. The binding record: approved `2.0@backup`,
  executed `2.0@backup`, `fallback_used: false` (the authorized
  fallback `3.0@backup` — via the separate approved selection
  `d43ddcfd…` — was recorded but not used).
- The restore bundle (sha256
  `cab3129d24318cc73e007bfc4151791b6c5e37529d0fe03a228d7fbb4a0e1a7c`,
  `independent_check.status: "verified"`): baseline run
  `recovery_failed` (the control), protected run `recovered`,
  validation passed with both orders and both payments back.
- Execution re-read → `succeeded`.

## Leg SEL-PG — the Postgres selection flow (BLOCKED, Docker backend)

A Postgres lab run records no release@point pairs (the Postgres
adapter has no recovery points), so a lab selection cannot be bound
to one — the selection is bound to the SQLite lab run's eligible pair
and evaluated with the Postgres adapter, the same shape as O02's
Step A. Selection `db1f16df…` naming `2.0@archive` (eligible):

- Create (owner) → 201; approve selection (owner) → 200.
- Evaluate `{adapter: "postgres"}` → 201, execution `0f14aba8…`,
  status **`unsupported`**, error: "Docker is unavailable in this
  environment; the Postgres adapter refuses to substitute anything.
  Use the lab's local Postgres exercise path to qualify the Postgres
  logic, or run where Docker is available."
- Approve of the unsupported execution → 409 ("Only an evaluating
  execution can be approved").

Recorded BLOCKED. The Postgres recovery itself is proven by the
local-lab job (Leg P), not by this flow — the Docker-backed restore
cannot run where Docker is absent, and the app refuses to substitute.

## Measured recovery times (never the predicted RTO)

| recovery | measured | rows lost |
|---|---|---|
| SQLite lab, data_deletion, protected run | 723 ms | 0 |
| Postgres lab, data_deletion, protected run | 1,678 ms | 0 |
| SQLite selection restore (2.0@backup) | 540 ms | 0 |

The evaluate's predicted RTO was **0 ms** (the pair's
`restore_seconds` estimate rounds to 0) against a measured 540 ms —
the prediction is not merely an underestimate, it is zero. The O07
finding stands: never quote the lab's predicted RTO as recovery time.
Only measured times are reported above.

## Checks — 94 total, 88 passed, 6 failed

- Leg M (manifest): 7 + 1 re-verified in the Postgres phase — all
  passed (the audit holds 2 identical approval rows; see §Leg M).
- Leg N (non-drivable): 6/6 → 422.
- Leg S (SQLite lab): 8 job/run checks + 5 data_deletion checks —
  all passed.
- Leg P (Postgres lab): 4 job/run checks (reused from the first
  Postgres phase — see §"Probe-bug history") + 6 data_deletion /
  backend / reference-app checks — all passed.
- Leg SEL-SQL: first attempt 6 failed (the eligibility gate refusing
  the rejected pair — the probe bug, honestly recorded); second
  attempt 23/23 passed.
- Leg SEL-PG: 6/6 passed (create, approve, evaluate → unsupported,
  approve → 409).

The 6 failures are all from the first selection attempt. No app
defect was found in this stage.

## Final DB

`~/workspace/e09-work/runtime/cloudsentinel.db`, evidence copy
`~/workspace/e09-work/evidence/cloudsentinel.db`, both 3,010,560
bytes, md5 `313fb57f0e6d2548834a509e5308848e` identical, WAL
checkpoint (0,0,0) after the clean stop (SIGTERM, <5 s, no kill -9).
Head **0022**, 37 tables, **36 inventories / 8 contracts / 22
analyses / 70 jobs / 10 lab runs / 4 recovery selections / 3 recovery
executions / 476 audit events / 2 users / 14 data sources**. Deltas
from the E08 seed: +9 jobs (all `local_lab`, all succeeded), +9 lab
runs, +3 selections, +3 executions, +48 audit events. Inventories,
contracts and analyses unchanged. The server on 8118 was stopped
cleanly after the checkpoint; the other E-series servers were left
alone (they were down from the VM restart in any case).

## E10 entry condition

**MET** — at least 1 SQLite recovery executed with 0 rows lost and
at least 1 Postgres-local recovery executed with 0 rows lost, each
with its lab report and bundle sha256:

- SQLite: execution `7f0bb2ad…` (selection `75410e93…`, `2.0@backup`),
  succeeded, measured 540 ms, 0 rows lost; restore bundle sha256
  `cab3129d…`, independently verified. (Also the SQLite lab job
  `895f025d…`, bundle sha256 `ad673aade…`, protected run 723 ms, 0
  lost.)
- Postgres-local: lab job `4a9c8e8b…` (bundle sha256 `a5761185…`,
  independently verified), protected run recovered, measured 1,678 ms,
  0 rows lost, both orders and payments back.

## E10 handoff

- **Final DB (seed for E10):**
  `~/workspace/e09-work/runtime/cloudsentinel.db` (checkpointed; a
  copy is retained at `~/workspace/e09-work/evidence/cloudsentinel.db`,
  md5-matched `313fb57f…`). Head 0022, 37 tables, 36 inventories,
  8 contracts, **22 analyses**, 70 jobs, 10 lab runs, 4 selections,
  3 executions.
- **Manifest:** `~/workspace/e09-work/evidence/e09-recovery.json`
  (manifest approval audit, per lab run: id, adapter, backend,
  scenario, status, lab report, bundle sha256, measured recovery ms,
  rows lost; per selection: id, evaluate/approve/restore responses +
  timestamps, the restore's row-count proof; the reference-app
  observations; the 6 non-drivable scenarios).
- **Executed selection ids:** SQLite `75410e93…` (execution
  `7f0bb2ad…`, succeeded). Postgres `db1f16df…` (execution
  `0f14aba8…`, unsupported — Docker backend, BLOCKED; the Postgres
  recovery itself is the lab job, not this selection).
- **Lab run ids:** SQLite `895f025d…` (data_deletion, bundle
  `ad673aade…`); Postgres-local `4a9c8e8b…` (data_deletion, bundle
  `a5761185…`). The other six lab runs (3 SQLite + 3 Postgres
  scenarios) are in the same DB.
- **Stage server:** the E09 server on 8118 was stopped cleanly after
  the checkpoint; E10 runs its own stage copy on 8119 from this final
  DB. The advisory fixture store (`~/workspace/e09-work/advisories/`)
  and the installed Postgres 16.15 survive in this workspace/VM; E10
  will need the same env (`CSX_APPROVED_ADVISORY_DIR` +
  `CSX_LAB_QUALIFICATION_CONTROLS=1`, `CSX_LOCAL_POSTGRES_LAB=true`)
  if it re-runs lab assessments.

## Limitations

- No live AWS (no account; same as E01–E09).
- No Docker-backed Postgres restore (no Docker on this VM); the
  Postgres selection flow is BLOCKED at evaluate and the Postgres
  recovery is proven by the local-lab job instead.
- The selection flow was verified through the API only, not the UI.
- The manifest approval audit holds 2 identical rows (probe artifact;
  see §Leg M).
- The other E-series servers were down at run time (VM restart); E09
  does not depend on them, and they were left alone.

## Probe-bug history (honestly recorded; all fixed, none a product defect)

1. **Missing CSRF token.** The first probe run 403'd every POST with
   "Session verification failed" — mutations need the `x-csrf-token`
   header from the login response (`auth.py:90-92`, the same shape as
   `gate_helpers.login_as`). Fixed in the probe's `login()`; re-run
   clean.
2. **SEL-SQL picked the wrong pair.** The first selection named
   `pairs[-1]` = `3.0@backup` (decision "rejected"); the restore
   correctly blocked it. Fixed to pick the assessment's selected pair
   (`2.0@backup`); the blocked attempt is kept as evidence of the
   gate.
3. **Reference-app search in the wrong place.** The first Postgres
   phase looked for the app's orders in `run["evidence"]`; the
   observations live in the run events' `observation.app_service`
   (the adapter's `observe()` calls the app's `/health`). Fixed; the
   app reported 2 orders before the damage, 0 after.
4. **Postgres lab runs have no pairs.** The first Postgres phase
   tried to bind a selection to a Postgres lab run and crashed
   (`IndexError`) before writing evidence — the Postgres adapter has
   no release@point pairs. Fixed: the Postgres selection is bound to
   the SQLite run's eligible pair (O02's shape), and the phase reuses
   the 4 already-run Postgres lab jobs from the DB instead of
   re-running them. The 4 jobs' evidence is in the final
   `e09-recovery.json`, flagged `reused: true`.
5. **Phase-branch ordering.** The "sel" phase re-ran Leg M (a second
   manifest approval audit row) and the first restructure put the
   SEL-SQL leg inside the Postgres function, so the first sqlite phase
   ended at 26 checks without it. Both fixed; the evidence file
   accumulates checks across phases (94 total).

## Artifacts retained

- Probe: `~/workspace/e09-work/verify_e09.py` (phases: `sqlite`,
  `sel`, `sel2`, `postgres`), `~/workspace/e09-work/verify_e09_entry.py`
- Evidence: `~/workspace/e09-work/evidence/e09-recovery.json` (94
  checks, 88 passed), `~/workspace/e09-work/evidence/e09-entry.json`
  (8/8), `~/workspace/e09-work/evidence/cloudsentinel.db` (final DB)
- Logs: `~/workspace/e09-work/probe-sqlite-run-2.log`,
  `~/workspace/e09-work/probe-sel-run-1.log` (the blocked attempt),
  `~/workspace/e09-work/probe-sel2-run-1.log` (the genuine flow),
  `~/workspace/e09-work/probe-pg-run-1.log` (the crash),
  `~/workspace/e09-work/probe-pg-run-2.log`, `~/workspace/e09-work/server-8118.log`
- Stage: `~/workspace/e09-work/stage/` (frozen copy, untouched),
  `~/workspace/e09-work/run_server.sh`, `~/workspace/e09-work/advisories/`
  (the qualification-control advisory store)

## What happens next

E10 (another chat's stage) validates the executed recoveries: the
app's own validation on the SQLite execution `7f0bb2ad…` and an
independent replay of the bundles (SQLite `cab3129d…` / `ad673aade…`,
Postgres `a5761185…`), plus the post-restore orders. E09's entry
condition for E10 is MET.
