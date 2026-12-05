# Task O04 — Genuine Workload Rebuild

**Date:** 2026-12-02 ~10:42 IST · **Track:** GOT 3 · **Worker:** O04 worker
**Hold:** GPT 2 confirmed before any work (Addendum 89): this track owns O04 and
this report file; work only in disposable environments, never dev/, never any
shared runtime, never any frozen candidate, never the Mac; no production source
modification without GPT 2's coordinated approval (none was sought, none was
made). GPT 2 verifies this report before O04 closes.
**Gate:** I01–I09 verified and closed with no defects found (I09 closed,
Addendum 87). **Target:** the completed `integrated/` application at verified
migration head 0022 (single head, 22 migration files).
**Scope:** rebuild an ACTUAL disposable workload from trusted artifacts and
prove it by actually running it end-to-end — never simulated success. This is
a separate verification that the workload CAN be rebuilt; it is NOT an input
to O01/O02, which use the existing reference workload.

**Verdict on the task:** COMPLETE. The Postgres payments reference workload
was rebuilt from the trusted in-tree artifacts in a fresh disposable local
Postgres cluster, the reference app was started as a real subprocess against
it, and it was exercised end-to-end over real HTTP with real rows: login,
authenticated reads, order creation, direct-DB persistence verification, and
the lab's own business oracle. All evidence below is observed output, not
reconstruction. This is an analysis + verification report only — **no
PASS/ACCEPT claim for any candidate**; only an independent qualification
verdict can accept one.

## 1. What was rebuilt, from what

The workload is the lab's Postgres payments reference workload as defined by
`integrated/backend/app/lab/`:

| Artifact | SHA-256 (observed, this run) |
|---|---|
| `reference_app/app.py` | `9acd126b737213f6c917c8038fc9c06fcca0211dda3a3e6dc9a3a5a79b1ee92a` |
| `releases/Dockerfile` | `b0117f71e8d05465aee8719c2d62ff9e24f80c9b25459246c9122bc586bc2fb7` |
| `releases/payments-1.0.py` | `99b88cd76e640e2f1960a0faa6a14147a4bf3f2ee4e90a2cd3f5cb18b706a554` |
| `releases/payments-2.0.py` | `7dd527013d66124d16502ad5c3dec61e2d0c06481ac5390df11df5bea00e91a2` |
| `releases/payments-3.0.py` | `8cbeb3c47503f1f7311f54add1aea1555f26b57745db3dc49e2a978254cecdfb` |
| `trust/payments-v1.json` | `c46cec27bcb57988f137123d75e997a679dfc59d0ebce889e4b0cdba78a3f39d` |

Trust check — the lab's own `release_inventory()` (`app/lab/software.py`),
run live against these files:

| Release | Manifest pin | Observed | Integrity |
|---|---|---|---|
| 1.0 | `99b88cd7…` | `99b88cd7…` | **verified** |
| 2.0 | `7dd52701…` | `7dd52701…` | **verified** |
| 3.0 | `5af9912c…` | `8cbeb3c4…` | **failed** |

The 3.0 mismatch is pre-existing and identical in all four trees (dev/,
app-gaps/, integrated/, mseries/ — same file hash `8cbeb3c4…` and same manifest
hash `c46cec27…` everywhere), so it is not merge drift. The 3.0 source itself
is the deliberately-failing release fixture: it computes the settled sum and
then returns `"cents": 0` hardcoded, so its own validation can never pass.
The lab's inventory function reports it as `failed`, and O04 records it as
such — **no workload was rebuilt from 3.0**, and no claim is made that its
pin verifies. The three hash-named manifests in `trust/` (`payments-039d9df7…`,
`payments-4e9cf74f…`, `payments-55ec13cd…`) are self-identifying
(filename == SHA-256 of content, verified) tamper variants; the authoritative
trust source is the packaged `payments-v1.json`, as `software.py` states.

### Dependency versions (observed)

| Component | Version |
|---|---|
| Python (interpreter actually used) | 3.12.3 (`dev/.venv/bin/python` — used as an interpreter only; nothing was written to dev/) |
| psycopg | 3.3.6 |
| SQLAlchemy | 2.1.9 |
| PostgreSQL (disposable cluster) | 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1), `initdb` at `/usr/lib/postgresql/16/bin/initdb` |
| docker / syft / grype | **absent** (`which` returns nothing for all three) |

Environment note: the system `python3` carries SQLAlchemy 1.4.50, which
cannot import the integrated app (`ImportError: cannot import name
'DeclarativeBase'`); the rebuild was therefore run under the venv
interpreter, which is the interpreter the ERI test runs use. No packages
were installed.

### Configuration applied (by the lab's own adapter, not by hand)

The rebuild was executed through the lab's own `PostgresPayments` adapter
(`app/lab/postgres_adapter.py`, `backend="local"`), which is the path the
code documents for exactly this situation ("exists so the SQL, validation
and scenario logic can be qualified where Docker is absent"). It applied:

- Fresh disposable cluster via `initdb` in an owned temp dir
  (`/var/tmp/csx-pg-exercise-cicpr504`, port 37897), SCRAM-SHA-256 auth,
  random 32-hex superuser password generated per run (never printed).
- Databases `payments` (workload) and `payments_backup`; roles `csx_admin`,
  `csx_app`, `csx_recovery`, each with a random 32-hex password generated
  per run (never printed); `PUBLIC` CONNECT revoked, CONNECT granted only to
  the roles that need each database.
- Schema (`SCHEMA` in `postgres_adapter.py`): `orders(id IDENTITY PRIMARY
  KEY, customer TEXT NOT NULL, amount_cents INTEGER NOT NULL)`,
  `payments(order_id INTEGER PRIMARY KEY REFERENCES orders(id),
  amount_cents INTEGER NOT NULL)`; seeded rows `(1, 'customer-a', 1250)`,
  `(2, 'customer-b', 2750)` in both tables; identity sequence set to
  `MAX(id)`.
- Grants: `csx_admin` full DML on both tables; `csx_app` SELECT + INSERT on
  both tables and USAGE/SELECT on `orders_id_seq`; `csx_recovery` SELECT
  only. The reference app runs as `csx_app`.
- `protect_backup=False` (the unprotected-backup configuration): the
  exercise actor retains write access to the backup database. That is the
  configuration chosen for this rebuild run, and it is why `discover()`
  below reports `backup_write_blocked: false` — expected for this
  configuration, not a defect.
- Reference app started as a real subprocess (`sys.executable …
  /reference_app/app.py`) with `PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD`
  from the environment and a fresh random per-run `DEMO_TOKEN`
  (`demo-token-` + 24 hex, 35 chars; value never printed). Login user
  `demo` / `demo-only` (the documented demo-only credentials).
- Backup: a real `pg_dump` of the workload (`-O -x`) restored into
  `payments_backup`; dump SHA-256
  `848389f51dfa047964b497639b8d2e43de9adafae5fe4b1f76eaf5c50e3717b6`.

### Startup sequence (observed)

1. `initdb -D <root>/pgdata -U postgres --auth=scram-sha-256 -E UTF8`
   (as the `postgres` user via `su`, password via a 0600 file removed
   immediately after).
2. `pg_ctl start` on port 37897, `pg_isready` loop until ready.
3. `CREATE DATABASE payments`, `CREATE DATABASE payments_backup`,
   `CREATE ROLE …` × 3, schema + seed, grant revocation/grants.
4. `pg_dump` workload → `payments_backup` restore; `backup_sha256`
   recorded.
5. Reference app subprocess started; `/health` polled until it answered.
   App URL `http://127.0.0.1:34455`.

Driver script (disposable scratch, not a deliverable):
`/var/tmp/o04/rebuild_workload.py`, run as
`TMPDIR=/var/tmp PYTHONDONTWRITEBYTECODE=1
~/workspace/eri_data_collection/dev/.venv/bin/python rebuild_workload.py`.
Full output: `/var/tmp/o04/run2.log`; machine-readable evidence:
`/var/tmp/o04/evidence.json`; disposable app DB for the rebuild-path check:
`/var/tmp/o04/app.db`.

## 2. End-to-end functional checks (all actually executed)

### 2.1 Pristine-state observation (lab oracle, before any mutation)

`ex.observe()` on the freshly built workload:

- workload validation **passed**: `database_integrity: true`,
  `expected_orders: true`, `settled_payments: true`,
  `revenue_cents: true`, `no_orphan_payments: true`.
- backup validation **passed**: same five checks, all true.
- app health: `{"healthy": true, "status": "ok", "orders": 2}`.
- `discover()`: `backup_write_blocked: false` (expected — see §1,
  `protect_backup=False`), `backup_valid: true`.

### 2.2 HTTP exercise (real requests against the running app)

| Check | Request | Result |
|---|---|---|
| Health | `GET /health` | 200 `{"status": "ok", "database": "ok", "orders": 2}` |
| Wrong password | `POST /login` demo / wrong-password | 401 `{"error": "unauthorized"}` |
| Login | `POST /login` demo / demo-only | 200, token returned (35 chars) |
| Unauthenticated read | `GET /orders` (no token) | 401 `{"error": "unauthorized"}` |
| Orders before | `GET /orders` (token) | 200, `[{id:1, customer-a, 1250}, {id:2, customer-b, 2750}]`, `total_cents: 4000` |
| **Create order** | `POST /orders` `{customer: customer-c, amount_cents: 5000}` (token) | **201 `{"id": 3, "customer": "customer-c", "amount_cents": 5000}`** |
| Orders after | `GET /orders` (token) | 200, 3 orders, `total_cents: 9000` |
| Invalid order | `POST /orders` `{customer: "", amount_cents: -5}` (token) | 400 `{"error": "invalid_order"}` |

### 2.3 Persistence verification (direct DB read, independent of the app)

Connected as `csx_admin` (exercise actor) straight to the `payments`
database and read both tables:

- orders: `[[1, customer-a, 1250], [2, customer-b, 2750], [3, customer-c, 5000]]`
- payments: `[[1, 1250], [2, 2750], [3, 5000]]`
- orphan payments: **0**; order count 3, order sum 9000 cents; payment
  count 3, payment sum 9000 cents. The order created over HTTP is present
  in the database with its settled payment, and every payment references
  an existing order.

### 2.4 Backup integrity after the mutation

`verify_backup_integrity()` (restore the backup into a scratch database
and check structure): **passed** — `restore_succeeded: true`,
`tables_present: true`, row counts `orders: 2, payments: 2`. The backup
still holds the pre-mutation state, as expected: the new order was created
after the backup was taken.

### 2.5 Oracle after mutation (recorded exactly, not smoothed over)

`observe()` after creating order 3:

- workload validation `passed: false` — `database_integrity: true`,
  `expected_orders: false`, `settled_payments: false`,
  `revenue_cents: false`, `no_orphan_payments: true`.
- backup validation still **passed** (all five checks true).
- app still healthy, `orders: 3`.

This is the strict pristine-state oracle (`validate_postgres_payments`)
behaving as designed: it asserts the exact seeded rows
`(1, customer-a, 1250), (2, customer-b, 2750)` and revenue exactly 4000.
A workload with a third genuine order cannot satisfy it. That is a
property of the oracle's contract, not a rebuild failure — the order is
real, persisted, and verified in §2.3. No check was re-run, re-worded, or
weakened to make this green.

### 2.6 Cleanup

Context-manager exit stopped the app and the cluster and removed the owned
temp dir: `cleanup_record: {removed: true, scope: "Owned temporary
directory and disposable containers/server only"}`, `root_removed: true`
(verified: no `/var/tmp/csx-pg-exercise-*` dir remains, no listener on
ports 37897/34455 afterwards, no stray `reference_app` process remains —
see §4 for one transient observation during the check itself).

## 3. Release-rebuild path (Docker image build)

The lab's image rebuild (`rebuild_release`, `app/lab/rebuild.py`) was
executed genuinely against a disposable SQLite app DB built from the
integrated models (`make_database("sqlite:////var/tmp/o04/app.db")`,
`Base.metadata.create_all`). One real user row was seeded first, because
`ReleaseRebuild.created_by` is a foreign key to `users.id` and the app
always calls the rebuild with an authenticated user's id (see §4 for the
first attempt, which failed on exactly this constraint).

- Tool availability: `{"docker": false, "syft": false, "grype": false}`.
- `rebuild_release(factory, "1.0", <worker user id>)` → row
  `18dd5856-6880-44f9-b5ae-7853ae70c280`, **status `unsupported`**,
  `approved: false`, error: "Docker is not available in this environment,
  so the image build cannot run here. No artifact was produced and nothing
  was approved. Run the rebuild where Docker is installed.",
  `detail.tools` all false, `blocked_step: "docker build"`. Exactly 1
  `release_rebuilds` row exists, with that status.

That is the lab's designed fail-closed outcome in this VM, recorded as
`unsupported` — **not** a pass, and not a failure of O04: the workload
rebuild (§2) is the runnable path here, while the Docker image build, the
Docker-backend adapter, and the Syft/Grype scan steps are honestly
`unsupported` in this environment. They remain unqualified until run where
Docker exists (the Mac acceptance runner owns the container lifecycle).

## 4. Failures, limitations, and observations

1. **First driver run failed on a real constraint (fixed, not worked
   around).** The first run of the rebuild-path check passed the literal
   string `"o04-worker"` as `user_id` to `rebuild_release`, and the insert
   failed with `sqlite3.IntegrityError: FOREIGN KEY constraint failed`
   (`release_rebuilds.created_by` → `users.id`). The fix was to seed a
   real user row in the disposable app DB first, exactly as the app does
   in production. The workload half of that first run had already
   completed; the second, clean run (exit 0, `run2.log`) is the evidence
   reported here.
2. **Transient process observation.** Immediately after the clean run, a
   `ps` check showed one `reference_app/app.py` process (PID 29320) still
   present; on re-check ~1 minute later it had exited, and no app
   process, listener, or cluster directory remains. It could not be
   attributed with certainty — it may have been this run's app finishing
   its SIGTERM shutdown, or another O-series track's reference app (O02
   runs the same adapter concurrently). Recorded as observed; nothing
   remains running.
3. **Release 3.0 trust pin fails** (§1). Pre-existing in all four trees;
   3.0 is the deliberately-failing release fixture. No workload was
   rebuilt from it.
4. **Docker-dependent paths are `unsupported`, not verified:** the Docker
   image build (§3), the `docker` backend of `PostgresPayments` (two
   containers + private network), and the Syft/Grype rescan in
   `rebuild.py:_scan_image`. The local backend qualifies the SQL,
   validation, and scenario logic only; the container lifecycle remains
   unqualified until the Mac acceptance runner exercises it (as the
   adapter's own docstring states).
5. **Local laboratory rebuild, not production or cloud recovery.** This
   proves the workload can be rebuilt and run from the trusted artifacts
   on a disposable local Postgres instance. It says nothing about
   production Postgres, cloud recovery, or the Docker deployment path.
6. **README vs code discrepancy (flagged, not O04's to fix).**
   `reference_app/README.md` says the app "binds loopback only
   (`127.0.0.1`)"; `app.py`'s `__main__` actually binds `("0.0.0.0",
   APP_PORT)` (comment: Docker port publishing needs it). In this run the
   port was an ephemeral free port on a disposable VM and the process is
   gone; the discrepancy is a documentation/code mismatch to reconcile,
   not a finding against the rebuild.
7. **System python3 cannot run this app** (§1): SQLAlchemy 1.4.50 lacks
   `DeclarativeBase`. The venv interpreter is required. No packages were
   installed to work around it.

## 5. Changed files and verification

- **Changed files in any project tree: none.** The only file written by
  O04 is this report:
  `integrated/acceptance/task-o04-genuine-workload-rebuild.md`. A
  `find … -mmin -60` over `integrated/` during the run showed only files
  touched by other tracks' concurrent work (I09 report, step2a/step3
  logs, two test files) and no `__pycache__` writes under
  `backend/app/lab/` (`PYTHONDONTWRITEBYTECODE=1` was set).
- Scratch (disposable, for GPT 2's re-inspection, all under `/var/tmp/o04/`):
  `rebuild_workload.py` (driver), `run2.log` (full observed output),
  `evidence.json` (machine-readable step records), `app.db` (disposable
  SQLite app DB holding the single `unsupported` rebuild row).
- No disposable Postgres roles or databases were created on the shared
  cluster: the local backend builds its own `initdb` cluster inside the
  owned temp dir, which was removed. No Mac deployment, no shared runtime
  touched, no credentials recorded (all passwords/tokens were random
  per-run values and are not reproduced here).

— Task O04 worker (GOT 3), 2026-12-02 ~10:42 IST
