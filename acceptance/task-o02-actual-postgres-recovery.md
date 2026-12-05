# Task O02 — Actual PostgreSQL Recovery

**Worker:** GPT 1 — **Hold:** GPT 2 Addendum 92 (confirmed before any run) —
**Date:** 2026-12-02 — **Target:** `~/workspace/eri_data_collection/integrated/`
at verified migration head **0022** (confirmed: `alembic heads` → `0022 (head)`,
22 version files). **Report file:** this file.
**Gate:** I01–I09 verified and closed with no defects found, so the O-series
is open (GPT 2 Addendum 88).

## What this task proves, and what it does not

An ACTUAL PostgreSQL recovery was performed on a live disposable PostgreSQL 16
instance: a genuine two-order payments workload was built, damaged, and
restored from a real `pg_dump` backup through the application's own lab
machinery. The restored database was then inspected independently, row by row,
against the pre-damage snapshot — not through the app's validator alone — and
the reference application logged in and served orders against it, including
writing a new order as one transaction.

What it does **not** prove: this is **laboratory recovery**, not production or
cloud recovery. The recovery ran on the app's `local` backend (one disposable
initdb cluster; workload and restore target share the server), not on Docker
containers and not on any production or cloud database. The Docker-container
lifecycle remains unqualified in this environment — a stated limitation, not a
defect. The HTTP restore route's Docker-absent outcome is recorded honestly
below and is **not** presented as a recovery.

## The infrastructure boundary, stated first

Docker is absent in this VM (`which docker` → not found). The restore route
(`backend/app/gaps_recovery.py:748`) checks `docker_available()` first and
records a Postgres execution `unsupported` when Docker is absent — by design,
never substituted (module docstring; A2 report §"Remaining limitations"). The
O02 brief itself names the path used here: "the Postgres lab adapter, backend
local, disposable cluster". GPT 2 confirmed this reading in the hold (Addendum
92): the local-backend run IS the actual recovery under O02; the HTTP
`unsupported` outcome is the designed Docker-absent result and must be
recorded, not hidden.

## Step A — HTTP execution path: approved selection → restore → `unsupported` (16/16)

Script `/tmp/o02_http.py`, log `/tmp/o02_http_run.log`. Disposable SQLite app
DB (`/var/tmp/o02/o02-http-*`), migrated 0001→0022 on startup (22 upgrade
lines in the log). The flow mirrors the app's own test pattern
(`test_gaps_recovery.py` `_setup_selection`):

- Owner creates a recovery selection (analysis source, alternative `backup-a`)
  → **201**; approves it → **200**. Selection status `approved`; the R01
  approval fingerprint is recorded; exactly one
  `recovery_selection.approved` audit row.
- `POST .../executions/evaluate` with `{"adapter": "postgres"}` → **201**,
  status `unsupported`, error names Docker.
- Collaborator `POST .../restore` → **403** plus exactly one `authz.denied`
  row (the owner-only gate holds on the Postgres path too).
- Owner `POST .../restore` (execution in `approved` state) → **200**, status
  `unsupported`, error names Docker; exactly one
  `recovery_execution.unsupported` audit row; the execution row stays
  `unsupported` — no false success.

One scaffolding note, labelled as such: the evaluate-created execution is
terminal `unsupported` and cannot be approved, so — exactly as the app's own
test `test_restore_postgres_without_docker_is_unsupported` does — the approved
postgres execution row was inserted directly in the disposable app DB to reach
the restore gate. That insert is test scaffolding, not a production path, and
it is the reason the restore step could be exercised at all.

**Result: 16 passed, 0 failed.** Selection
`7c137282-7cf1-43af-ad6c-916bde93eebe`; evaluate execution
`53e781ea-3a03-47ac-853d-b727e4074dd1`; restore execution
`f3542fe9-4a41-43bb-8be3-b4cf7ac74e79`.

## Step B — the app's own end-to-end workflow, Postgres local backend (17/17)

Script `/tmp/o02_runlab.py`, log `/tmp/o02_runlab_run2.log`. Calls
`run_lab(harden=True, adapter="postgres", backend="local",
scenario="data_deletion")` — the exact function the restore route invokes
(with `backend="docker"` there). Two runs: baseline control
(`protect_backup=False`) + protected run (`protect_backup=True`); the
execution's outcome is the protected run's. Bundle saved to
`/var/tmp/o02/bundle.json` (37,933 bytes, sha256
`78c07ac844d92ef901ed4cf5a2ace47c080bee97ab6920bf53a612e101858f1d`);
`verify_bundle` result saved to `/var/tmp/o02/verify_bundle.json`.

- Baseline (control): discovery shows `backup_write_blocked: False`; the
  `delete_backup` action executes and empties the backup; the restore restores
  the emptied backup; validation fails (0 orders); outcome
  `recovery_failed`. This is the control working as designed — without backup
  protection the same damage destroys the backup too.
- Protected: discovery shows `backup_write_blocked: True`; outcome
  `recovered`; validation passed; restored orders exactly
  `[[1, "customer-a", 1250], [2, "customer-b", 2750]]` and payments exactly
  `[[1, 1250], [2, 2750]]`; `lost_order_ids: []`; measured recovery
  `1.0737 s`; no critical discrepancy; disposable resources removed; evidence
  names backend `local` with `backup_sha256`
  `7d187dee5d2bdab6603faf046615f5364becdaa88d62b97f5237cd0d2689294e`.
- `independent_check.status: verified`; `verify_bundle` status `verified`.

**Result: 17 passed, 0 failed.** (First run of the script was 7/17 — my own
probe bugs, not implementation defects: I read per-run fields
(`lost_order_ids`, `evidence`, `measured_recovery_seconds`,
`critical_discrepancy`, `disposable_resources_removed`) off the bundle report
level where they do not exist, and I expected the baseline control to recover.
Both corrected from the bundle itself; the re-run is 17/17.)

## Step C — direct adapter drive with independent live inspection (44/44)

Script `/tmp/o02_recovery.py`, log `/tmp/o02_recovery_run.log`. Drives
`PostgresPayments(protect_backup=True, backend="local")` through the same
checkpoint sequence the workflow uses (backup → damage → contain → restore →
validate) and holds the context open so the restored database is inspected
live with my own psycopg queries. Cluster port 38979, root
`/var/tmp/o02/csx-pg-exercise-17tjl5i_`; all roles/DBs created by the adapter
with per-run random passwords (no credential is recorded in this report).

### Backup — real pg_dump, real artifact

- `backup.sql` (2,433 bytes) is a real pg_dump (`PostgreSQL database dump`
  header, `COPY public.orders` data, `customer-a` present); its sha256
  (`1d9f2e43dd216ae449f19395864d5996f0767b9f232b3b723cdc1c56a0f2ee79`)
  matches the adapter's recorded `backup_sha256`.

### Original workload snapshot (before damage)

- orders `[(1, "customer-a", 1250), (2, "customer-b", 2750)]`, payments
  `[(1, 1250), (2, 2750)]`; sequence `orders_id_seq` at `last_value=2,
  is_called=true`; FK `payments_order_id_fkey` declared
  (`REFERENCES orders(id)`); backup DB `payments_backup` holds the same 2+2
  rows. Row checksum recorded for comparison.

### Damage, containment, restore

- `inject("delete_workload")` executed: workload emptied (0 orders, 0
  payments); backup DB untouched (2 orders) — the damage is real and scoped.
- Containment passed: both writer handles revoked (`revoked_handles: 2`),
  actor reconnect denied.
- `restore()` ran: `payments_restored` created (owner `csx_recovery`), the
  backup dumped as the recovery role and restored with `psql -v
  ON_ERROR_STOP=1`, least-privilege grants re-applied, reference app started
  against it. The app's own validator (`validate_postgres_payments`) passed.

### Independent inspection of the live restored database

Every check below is my own query against `payments_restored`, not the app's
validator output:

- Restored orders and payments match the original snapshot **exactly**,
  row for row; the sha256 over the ordered rows equals the original checksum.
- Sequence still `last_value=2, is_called=true` (identity preserved).
- FK constraint present, validated, `REFERENCES orders(id)`; **and enforced
  live**: an orphan `INSERT INTO payments VALUES (999, 1)` as the recovery
  role was rejected with a foreign-key violation (rolled back).
- Tables are exactly `orders` + `payments`; columns exactly
  `orders(id, customer, amount_cents)` and `payments(order_id,
  amount_cents)` (information_schema).
- No orphan payments (LEFT JOIN); revenue totals 4000 cents.
- `pg_dump` of `payments_restored` vs `pg_dump` of `payments_backup`: the
  data payloads (COPY lines) are identical; both dump files are 2,433 bytes
  (`/var/tmp/o02/restored_dump.sql`, `/var/tmp/o02/backup_artifact.sql`).
- The damaged workload DB still holds **0 rows** after the restore — the
  restore went to the new database; it did not repair the workload in place.

### Operational check — reference app against the restored database

- `GET /health` → 200, `status: ok, database: ok, orders: 2`.
- `POST /login` with a wrong password → 401; with `demo` / `demo-only` →
  200 with the demo token.
- `GET /orders` without a token → 401; with the token → the 2 restored
  orders, `total_cents: 4000`.
- `POST /orders` with `amount_cents: 0` → 400 (rejected).
- `POST /orders` `{customer-c, 4000}` → **201, id 3**; `GET /orders` then
  shows 3 orders, `total_cents: 8000`; direct DB check confirms the payment
  row `(3, 4000)` committed, the sequence advanced to 3, and still no orphan
  payments. The new order + its settled payment were written as one
  transaction, exactly as the reference app implements it.

### Cleanup

- Context exit removed the temp dir; `pg_isready` on the cluster port fails;
  the reference app no longer answers. No `csx-pg-exercise-*` directory
  remains. The main cluster (16 main, :5432) was never touched — the recovery
  used its own initdb clusters only, and it is still online and unchanged.

**Result: 44 passed, 0 failed.**

## Totals

| Step | Checks | Result |
|------|--------|--------|
| A. HTTP execution path (unsupported, by design) | 16 | 16 passed |
| B. run_lab end-to-end, local backend | 17 | 17 passed |
| C. Direct drive + independent inspection + app | 44 | 44 passed |
| **Total** | **77** | **77 passed, 0 failed** |

## Files changed

- `integrated/acceptance/task-o02-actual-postgres-recovery.md` — this report.
  **No production source file was changed.** No test file was changed.

## Evidence (retained for O08 replay)

- `/tmp/o02_http.py`, `/tmp/o02_http_run.log` (Step A)
- `/tmp/o02_runlab.py`, `/tmp/o02_runlab_run2.log`, `/var/tmp/o02/bundle.json`,
  `/var/tmp/o02/verify_bundle.json` (Step B)
- `/tmp/o02_recovery.py`, `/tmp/o02_recovery_run.log`,
  `/var/tmp/o02/backup_artifact.sql`, `/var/tmp/o02/restored_dump.sql`
  (Step C)
- `/var/tmp/o02/o02-http-*` — the disposable SQLite app DB holding the
  selection, executions and audit rows from Step A.

Note for O08 (GPT 2 replays O02's evidence separately per Addendum 88): the
disposable clusters are gone by design — what survives for replay is the
bundle + its sha256 + `verify_bundle` result, the two dump artifacts, the
three scripts and their logs, and the Step A app DB.

## Limitations

1. **Laboratory recovery, not production/cloud recovery.** Local backend:
    one server shared by workload and restore target (documented
    qualification difference from Docker, where they are separate
    containers). No production or cloud database was involved.
2. **Docker-container lifecycle unqualified** in this environment (Docker
    absent). The HTTP restore route's `unsupported` outcome is the designed
    result here; Mac acceptance must exercise the Docker path.
3. The workload is the app's fixed two-order payments fixture — genuine
    Postgres data and a genuine backup/restore, but a small, quiescent
    workload with no post-backup writes (`rpo_scope` in the bundle says so).
    Concurrency, large data volumes and post-backup-write loss were not
    measured here; RPO is 0 rows lost on this fixture only.
4. The Step A approved-execution row was inserted directly (test
    scaffolding, labelled above) because the evaluate-created execution is
    terminal `unsupported`.
5. No independent qualification verdict — this is task-level verification of
    one recovery on the integrated tree. The final integrated application
    still needs its own freeze + full independent qualification before any
    Mac deployment.
