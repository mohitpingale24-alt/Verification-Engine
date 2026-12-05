# Task O06 — Business Transaction Validation

**Task:** O06 (O-series, operational recovery). **Hold:** GPT 2, Addendum 98
(confirmed 2026-12-02 ~10:52 IST; gate met — O01 and O02 verified and
closed, Addenda 96 and 94; target `integrated/` at verified migration head
0022). **Worker:** MUSE 707. **Date:** 2026-12-02.
**Target:** `~/workspace/eri_data_collection/integrated/` only.
**Report:** this file, `integrated/acceptance/task-o06-business-transaction-validation.md`
(the only file written by this task in any project tree; no production
source was modified).

## Verdict

**A recovered workload is genuinely operational on both engines — 81/81
independent checks passed, 0 failed.**

- **Leg S (SQLite, 30/30):** recovered through the app's own
  recovery-execution path (approved selection → evaluate → approve →
  restore → validate, A2B binding 2.0@backup, execution `succeeded`),
  then genuine transactions against the restored database: two new
  orders with their settled payments committed as single transactions
  (2 → 4 orders, 4,000 → 9,500 cents), a failing multi-statement
  transaction rolled back entirely (no partial row), reads, persistence
  across close/reopen, invalid input rejected, foreign-key enforcement
  live. The recovered records are byte-for-byte unchanged by the new
  transactions.
- **Leg P (PostgreSQL, 51/51):** recovered on a live disposable
  PostgreSQL 16 cluster through the app's own lab machinery (real
  pg_dump backup, real damage, containment, restore to
  `payments_restored`), then genuine transactions through the real
  reference app running against the restored database: login, reads,
  two new orders as single transactions (2 → 4 orders, 4,000 → 9,500
  cents), four classes of invalid order rejected with nothing written,
  persistence across a full app restart, live FK enforcement, and the
  app role's INSERT-only privilege boundary (UPDATE and DELETE denied).
  Every write was verified by direct database reads, not only by the
  app's responses. The recovered records are unchanged.

No qualification verdict is claimed. This is a local lab validation on
disposable resources; it says nothing about production or cloud recovery.

## Environment and method

- **App:** `integrated/` at migration head **0022** (verified on the Leg S
  disposable app DB: `alembic_version` = `0022`, 37 tables). The only
  database migrated is that one disposable SQLite file. No shared
  Postgres, no dev/app-gaps/mseries/frozen writes.
- **Probe:** own script `~/workspace/o06-work/probe_o06.py` (904 lines,
  run with `dev/.venv` python, `PYTHONPATH=integrated`,
  `TMPDIR=/var/tmp/o06`, cwd `integrated/`; full output
  `~/workspace/o06-work/run1.log`, machine-readable results
  `~/workspace/o06-work/o06_results.json`). Exact command:
  `cd ~/workspace/eri_data_collection/integrated &&
  TMPDIR=/var/tmp/o06 PYTHONPATH=/home/hatch/workspace/eri_data_collection/integrated
  PYTHONDONTWRITEBYTECODE=1
  ~/workspace/eri_data_collection/dev/.venv/bin/python
  /home/hatch/workspace/o06-work/probe_o06.py`
  (single run: 81 checks, 81 passed, 0 failed, ~42 s wall).
- **Recoveries are my own, not replays of O01/O02's files.** O01's and
  O02's recovered workloads are gone by design (disposable temp dirs
  removed on cleanup), so each leg recovers fresh first — Leg S following
  O01 Leg A's verified pattern, Leg P following O02 Step C's — and the
  restored state is re-verified (rows exact, integrity ok) BEFORE the
  transaction phase begins. The recovery steps are re-proven here, not
  assumed from the predecessor reports.
- **Independent inspection:** every transaction is verified by the
  probe's own `sqlite3`/`psycopg` reads (row dumps, sums, orphan LEFT
  JOINs, `PRAGMA integrity_check` / `foreign_key_check`, sequence
  values, `information_schema`) — never the app's validators alone.
- **The pristine oracle is not the validator here, by design.** The
  lab's `validate_payments` / `validate_postgres_payments`
  (`backend/app/lab/validation.py`) assert the EXACT seeded rows
  (orders 1/customer-a/1250, 2/customer-b/2750; payments 1/1250, 2/2750)
  and revenue exactly 4,000. After any genuine transaction that oracle
  fails by design (O04 §2.5 recorded this). It is therefore run before
  transactions (sanity: it passes on the pristine restored state) and
  after (recorded as the designed outcome, not a defect). All
  transaction validation uses the independent checks listed above.
- **Leg S preserved-copy note, stated plainly.** The app's restored
  SQLite file is ephemeral: the adapter's `csx-exercise-*` temp dir is
  removed when the exercise context exits. Read-only hooks (O01's
  SnapHooks pattern, extended by one behaviour) copied the restored
  file's bytes to `~/workspace/o06-work/legS/restored.db` at the
  `restore_done` stage. The copy's SHA-256 was verified equal to the
  `restore_done` snapshot hash (`6e78a7d16279…`) BEFORE any transaction
  ran, so Leg S transacts against a byte-identical preserved copy of
  the restored database, not the ephemeral original. The transactions
  themselves are genuine SQLite writes against that copy.
- **The workload:** the lab's reference payments workload in both legs —
  orders `(1, 'customer-a', 1250), (2, 'customer-b', 2750)` and payments
  `(1, 1250), (2, 2750)` — 2 orders, 4,000 cents settled. It is the
  fixed two-order shape the lab defines, not hand-crafted fixture data
  pasted into the probe.

## Leg S — SQLite: recovery through the app, then transactions (30/30)

Disposable app DB `~/workspace/o06-work/legS/workspace.db` (head 0022,
37 tables). Selection `663bd2aa-6d39-4393-afa1-140235917c3e`, execution
`4d85c3a7-6aa3-4dac-8b6b-69248e8e1e57`.

- Approved selection (lab source, alternative `2.0@backup`; approval
  fingerprint recorded). Evaluate → 201, execution approved, restore
  POST `{scenario: data_deletion}` → **200 in 1.274 s wall**, execution
  status **`succeeded`**, lab_report published with validation passed,
  binding executed pair `{"release": "2.0", "point": "backup"}` — the
  approved pair, no fallback used. No `csx-exercise-*` temp dir left
  behind after the restore.
- Preserved copy `legS/restored.db` (12,288 bytes): SHA-256
  `6e78a7d16279ab9c4037106ffa5ab65971eca365f6a282c41fd7e6c4ee1a9668` —
  identical to O01's restored-file hash, as expected for the same
  deterministic fixture content through the same SQLite online-backup
  copy; this corroborates, rather than assumes, the fixture. Rows are
  the original 2+2, `integrity_check` = `ok`, zero FK violations,
  `user_version` 2. Pristine oracle passes on the copy before any
  transaction.

### Transactions (all against the preserved copy, verified by re-read)

| # | Transaction | Result |
|---|---|---|
| TX1 | One business transaction: `BEGIN IMMEDIATE`, INSERT order (customer-c, 4000) → id 3, INSERT payment (3, 4000), `COMMIT` | Committed; re-read shows 3 orders, 3 payments, total 8,000, no orphans |
| TX2 | Same shape: (customer-d, 1500) → id 4 | Committed; 4 orders, 4 payments, total 9,500, no orphans |
| TX3 | Atomicity: `BEGIN`, INSERT order (customer-e, 999) → id 5, INSERT payment (9999, 999) with `foreign_keys=ON` | Payment insert raised `IntegrityError`; `ROLLBACK`; **no id-5 order**, still 4+4, 9,500 — the failed transaction left nothing |
| FK | Orphan INSERT payments(999, 1) with `foreign_keys=ON` | Rejected (`IntegrityError`) — FK enforced live |
| INV | INSERT order (NULL, 100) | Rejected (NOT NULL), rolled back, no row written |
| SCHEMA | Empty-string customer; negative amount — probed inside savepoints, rolled back | Both ACCEPTED by this schema (no CHECK constraint) — recorded as a schema property, not a failure; counts unchanged afterwards |
| READ | SELECT orders/payments + SUM | 4 orders, 4 payments, 9,500 cents |
| PERSIST | Close connection, reopen read-only, re-read | Rows identical; file hash unchanged by the read-only reopen (`96a4e8d9…` after transactions — the hash changed only by the transactions themselves, as it must) |

- **Recovered records unchanged:** original orders
  `[[1, customer-a, 1250], [2, customer-b, 2750]]` and payments
  `[[1, 1250], [2, 2750]]` are exactly present after all transactions.
- **Every payment matches its order's amount** (all four pairs).
- **Pristine oracle after transactions:** `passed: false` —
  `expected_orders: false`, `settled_payments: false`,
  `revenue_cents: false`, `no_orphan_payments: true`,
  `database_integrity: true`. Exactly the designed behaviour (O04
  §2.5): the oracle asserts the pristine two-order state, which genuine
  transactions have legitimately left behind.
- **Fixture property, recorded plainly:** the SQLite adapter opens its
  connections WITHOUT `PRAGMA foreign_keys=ON` (verified: no such
  string in `adapter.py`), so its own connections do not enforce the
  declared FK. The FK itself is declared, `foreign_key_check` reports
  zero violations, and enforcement was proven live with a pragma-on
  connection (TX3, FK above). The non-enforcement is a property of the
  lab fixture, not a defect in the recovered data.

Final Leg S state: orders
`[[1, customer-a, 1250], [2, customer-b, 2750], [3, customer-c, 4000],
[4, customer-d, 1500]]`, payments
`[[1, 1250], [2, 2750], [3, 4000], [4, 1500]]`, total 9,500 cents.

## Leg P — PostgreSQL: recovery, then HTTP transactions (51/51)

Fresh disposable cluster, port **46855**, root
`/var/tmp/o06/csx-pg-exercise-qpy93ndq` (removed on exit).
`PostgresPayments(protect_backup=True, backend="local")`, held open so
the restored database is inspected live.

### Recovery (re-proven, O02 Step C pattern)

- `backup()`: real `pg_dump` — `backup.sql`, 2,433 bytes, header
  `PostgreSQL database dump`, `COPY public.orders` data, `customer-a`
  present; SHA-256
  `533bec2f82e30a82f3f2bc3c35eb05ac1b2060ae27f1fa407dbdd0d5bde7352e`
  matches the adapter's recorded `backup_sha256`.
- Original snapshot: orders/payments the 2-order fixture; sequence
  `orders_id_seq` at `last_value=2, is_called=true`; FK
  `payments_order_id_fkey` declared (`REFERENCES orders(id)`); backup
  DB `payments_backup` holds the same 2+2 rows.
- `inject("delete_workload")` executed: workload emptied (0 orders,
  0 payments); backup DB untouched (2 orders) — the damage is real and
  scoped.
- Containment passed: both writer handles revoked, actor reconnect
  denied. `restore()` ran: `payments_restored` created (owner
  `csx_recovery`), backup dumped as the recovery role and restored with
  `psql -v ON_ERROR_STOP=1`, least-privilege grants re-applied,
  reference app started against it. The app's own validator passed.
- Independent inspection: restored rows match the original exactly
  (row checksum equal); sequence still `(2, True)`; FK present,
  validated, `REFERENCES orders(id)`; revenue 4,000 cents; no orphans;
  the damaged workload DB still holds 0 rows after the restore.

### Transactions (real HTTP against the reference app on the restored DB)

| # | Transaction | Result |
|---|---|---|
| AUTH | GET /health; POST /login wrong password; POST /login demo/demo-only; GET /orders without token | 200 `ok, database ok, orders 2`; 401; 200 with the demo token (matches `adapter.demo_token`); 401 |
| READ | GET /orders (token) | 200, the 2 restored orders, `total_cents: 4000` |
| TX1 | POST /orders `{customer-c, 4000}` | **201, id 3**; GET /orders shows 3 orders, total 8,000; direct DB: payment row `(3, 4000)` committed, sequence advanced to 3, no orphans |
| TX2 | POST /orders `{customer-d, 1500}` | **201, id 4**; direct DB: 4 orders, 4 payments, total 9,500, sequence 4, no orphans |
| INV | POST /orders: amount 0; empty customer; negative amount; missing customer; no token | All rejected: 400 `invalid_order` × 4, 401 no-token; direct DB afterwards still 4 orders, 4 payments, 9,500, sequence 4 — **the invalid orders wrote nothing** |
| PERSIST | `stop_app()` → health no longer answers; `_start_app("restore", "payments_restored")` → new URL `http://127.0.0.1:38445` (was 40743); login again; GET /orders | Login 200 after restart; app shows all 4 orders, total 9,500 — the transactions survive a full app restart |
| FK | Orphan INSERT payments(999, 1) as `csx_recovery` after the transactions | Rejected (foreign-key violation, rolled back) — FK enforced live |
| PRIV | UPDATE orders / DELETE FROM orders as `csx_app` | Both denied (`InsufficientPrivilege` / 42501) — the app role is INSERT-only, as the grants state; rows unchanged afterwards |

- **Recovered records unchanged:** original orders
  `[[1, customer-a, 1250], [2, customer-b, 2750]]` and payments
  `[[1, 1250], [2, 2750]]` are exactly present after all transactions.
- **Every payment matches its order's amount** (all four pairs).
- **Pristine oracle after transactions:** `passed: false` —
  `expected_orders: false`, `settled_payments: false`,
  `revenue_cents: false`, `no_orphan_payments: true`,
  `database_integrity: true`. The designed behaviour (O04 §2.5).
- **Backup after the transactions:** `verify_backup_integrity()` still
  passes (restore succeeded, tables present, row counts orders 2,
  payments 2); the backup DB still holds the pre-transaction 2 orders —
  the new transactions did not touch the backup.

Final Leg P state: orders
`[[1, customer-a, 1250], [2, customer-b, 2750], [3, customer-c, 4000],
[4, customer-d, 1500]]`, payments
`[[1, 1250], [2, 2750], [3, 4000], [4, 1500]]`, total 9,500 cents.
Restored dump after the transactions:
`~/workspace/o06-work/legP/restored_after_tx.sql`, SHA-256
`9cb9e639c3e7cb283691a9cacca15024222459e974eb33ce9a1fb54d0dfd3526`.

### Cleanup

- Context exit removed the temp dir; `pg_isready` on the cluster port
  fails; the reference app no longer answers. No
  `csx-pg-exercise-*` directory remains under `/var/tmp/o06`.
- The shared cluster (16 main, :5432) was never touched — the recovery
  used its own initdb cluster only — and is still online and unchanged.

## Totals

| Leg | Checks | Result |
|-----|--------|--------|
| S. SQLite recovery through the app + transactions on the preserved restored copy | 30 | 30 passed |
| P. Postgres recovery + live HTTP transactions on the restored DB | 51 | 51 passed |
| **Total** | **81** | **81 passed, 0 failed** |

Transactions attempted: Leg S 2 successful writes + 1 failed-atomicity
write + 1 invalid write + 2 schema probes (rolled back) = 6 write
attempts, 2 committed; Leg P 2 successful writes + 5 invalid writes =
7 write attempts, 2 committed. Reads: Leg S 6 re-reads (after each
write attempt, including 1 after close/reopen); Leg P 4 order reads
(3 authenticated + 1 unauthenticated) and 3 logins (1 wrong-password,
2 successful, 1 after restart). Every committed write
was verified by direct database reads.

## Limitations

1. **Laboratory validation, not production/cloud recovery.** Local
   backend: one disposable initdb cluster; the workload and restore
   target share the server. No production or cloud database was
   involved.
2. **Docker-container lifecycle unqualified** in this environment
   (Docker absent). The HTTP restore route's `unsupported` outcome for
   Postgres was already recorded by O02 Step A; O06's Postgres leg
   uses the local backend, as O02 did.
3. The workload is the lab's fixed two-order payments fixture —
   genuine data and genuine transactions, but a small, quiescent
   workload. Concurrency (two writers racing the same order id),
   large data volumes and post-backup-write loss were not measured
   here.
4. Leg S transactions ran against a byte-identical preserved copy of
   the restored database (hash verified before transacting), not the
   ephemeral original file — see the method note above. Leg P
   transacted against the live restored database itself.
5. The SQLite schema accepts empty-string customers and negative
   amounts (no CHECK constraint); the app layer rejects them (400),
   the raw schema does not. Recorded as a schema property.
6. No independent qualification verdict — this is task-level
   verification of transaction behaviour after recovery on the
   integrated tree. The final integrated application still needs its
   own freeze + full independent qualification before any Mac
   deployment.

## Files changed

- `integrated/acceptance/task-o06-business-transaction-validation.md` —
  this report. **No production source file was changed.** No test file
  was changed. A `find` over `integrated/` confirms no file there was
  modified by this run (all mtimes predate it); the only new file is
  this report.

## Evidence (retained for O08 replay)

- `~/workspace/o06-work/probe_o06.py` (904 lines, the driver)
- `~/workspace/o06-work/run1.log` (full observed output, 81 PASS / 0 FAIL)
- `~/workspace/o06-work/o06_results.json` (all 81 checks + snapshots,
  hashes, selection/execution ids, final row states)
- `~/workspace/o06-work/legS/restored.db` (the preserved restored copy
  AFTER the transactions, sha256
  `96a4e8d9aeb7aa1721da890665dadbb1a2a461cb406e161687f72669249451ba`;
  pre-transaction hash `6e78a7d16279…`)
- `~/workspace/o06-work/legS/workspace.db` (disposable app DB: head
  0022, selection + execution + audit rows from the Leg S recovery)
- `~/workspace/o06-work/legP/backup.sql` (2,433 bytes, sha256
  `533bec2f…`) and `~/workspace/o06-work/legP/restored_after_tx.sql`
  (restored dump after the transactions, sha256 `9cb9e639…`)

YAYAYAY
