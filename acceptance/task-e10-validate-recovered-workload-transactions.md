# Task E10 — Validate recovered workload and business transactions

**Worker:** GOT 3 — **Distribution:** GPT 2's go-ahead handoff (MacBook
Addendum 225; E09 verified + closed, Addendum 224) — **Hold:** Addendum 225
confirmed the read and the method; E10 closes only on GPT 2's verdict.
**Tree:** `qual-final4/` (frozen — never edited; stage diff clean, see §9).
**Stage:** copy of frozen `qual-final4/` on port 8119, seeded from a copy of
E09's final DB (`~/workspace/e09-work/runtime/cloudsentinel.db`, md5
`313fb57f…`, head 0022). **Report:**
`integrated/acceptance/task-e10-validate-recovered-workload-transactions.md`.
**Evidence:** `~/workspace/e10-work/` — `e10-validation.json`,
`e10-checks.json` (copies in `evidence/` alongside the final DB),
`verify_e10.py`, `probe-run-{1..5}.log`, `server-8119.log`.

## Entry — E09's handoff verified before any write

The seed DB read head 0022 with 36 inventories, 8 contracts, 22 analyses,
70 jobs, 10 lab runs, 4 selections, 3 executions — exactly the handoff.
The three executions were as handed off: `7f0bb2ad…` (selection `75410e93…`,
sqlite, **succeeded**, 1150 ms), `0f14aba8…` (selection `db1f16df…`,
postgres, **unsupported**, 21 ms — "Docker is unavailable in this
environment"), `d2d7108d…` (selection `d43ddcfd…`, sqlite, **blocked**,
699 ms — approved alternative 3.0@backup not eligible in the live
assessment). E09's manifest bundle shas were present
(`ad673aade…`, `a5761185…`). The 8118 server was already stopped cleanly
and the earlier stage servers were down after the mid-E09 VM reboot; all
were left down, nothing was restarted. The stage server on 8119 was the
only server started in this stage.

## 1. App validation of the succeeded SQLite execution

POST `/api/recovery-selections/75410e93…/executions/7f0bb2ad…/validate`
returned 200 with `passed: true`. The bundle check is `verified`
("Independent replay of recorded local-model and business evidence; not
authentication of execution") and the business validation is `passed: true`
with all five checks true (`database_integrity`, `expected_orders`,
`settled_payments`, `revenue_cents`, `no_orphan_payments`) over the
recorded rows — orders `[[1, "customer-a", 1250], [2, "customer-b", 2750]]`,
payments `[[1, 1250], [2, 2750]]`. The validation persisted on the
execution (`validated_at` 2026-12-03T12:00:25.069455+00:00, the final probe
run; see the probe-bug note in §8 for why five `recovery_execution.validated`
audit events exist) and a GET afterwards returns the identical stored
validation. The execution's own outcome was never rewritten — the
validation is recorded separately, as the endpoint documents.

Negative probes, all as designed: validate on the blocked execution →
**409** ("Only a succeeded execution can be validated"); validate on the
unsupported Postgres execution → **409**; validate on an unknown execution
id → **404**. The blocked and unsupported executions are recorded honestly
here as **NOT VERIFIED, not passed** — there is no validation to run on
either, and neither was validated.

## 2. Independent replay — agreement is the point

In the stage's own script (outside the running app), using the lab modules
directly:

- **Execution `7f0bb2ad…` bundle.** `digest(lab_report)` recomputed from the
  recorded report equals the recorded bundle sha256
  `cab3129d24318cc73e007bfc4151791b6c5e37529d0fe03a228d7fbb4a0e1a7c`
  (the E09-reported `cab3129d…`). `verify_bundle` → `verified`. Re-running
  `validate_payments` over the recorded rows in a fresh disposable SQLite
  DB → `passed: true`, checks and records identical to the app's business
  validation. **Agreement: exact** — app and replay agree on passed,
  checks, and records; app and replay agree the bundle is `verified`.
- **Lab job `895f025d…` (SQLite data_deletion).** Bundle sha256 recomputed
  `ad673aade56486129ce184cf965ece081004629009111e44fe3b6a059533e18c`
  (the E09-reported `ad673aade…`). `verify_bundle` → `verified`.
  `validate_payments` over the recorded rows → `passed: true`, checks and
  records identical to the run's recorded validation. Recorded run outcome
  `recovered`, `lost_order_ids` `[]`. **Agreement: exact.**
- **Lab job `4a9c8e8b…` (Postgres-local data_deletion).** Bundle sha256
  recomputed `a5761185fd919daab8091ff2b3375d3d319f5a7599bc3bf2cb32f20baf0ad20b`
  (the E09-reported `a5761185…`). `verify_bundle` → `verified`.
  `validate_payments` over the recorded rows → `passed: true`, checks and
  records identical to the run's recorded validation. Recorded run outcome
  `recovered`, `lost_order_ids` `[]`, measured 1,678 ms. **Agreement: exact.**

Every bundle recomputed byte-exact; every replay agrees with the recorded
validation. No disagreement anywhere.

## 3. Postgres reference-app leg — fresh genuine restore

E09's restored Postgres database is gone: the local backend is a disposable
`initdb` cluster in an owned temp dir, removed on cleanup. There is no
restored database left to point the reference app at. So this leg performs
a **fresh genuine restore in this stage**, driven by the app's own
`PostgresPayments` adapter code (local backend), following the same
data_deletion protected-run sequence as E09's job `4a9c8e8b…` — backup,
discover, inject `delete_workload`, contain, restore, validate — and then
reads the restored rows through the reference app. The E09 job's own
recorded evidence was replayed in §2, not substituted.

Sequence (final probe run; three earlier runs behaved identically):
backup valid (`backup_write_blocked: true`, `backup_valid: true`); reference
app healthy with **2 orders before the damage**; `delete_workload` injection
executed; reference app reports **0 orders after the damage**; containment
passed (2 writer handles revoked, reconnect denied); restore completed in
**811 ms** (earlier runs: 824 ms, 818 ms); reference app restarted against
the restored database `payments_restored`.

- **Real login:** POST `/login` with the demo creds (`demo` / `demo-only`)
  → 200 with a token (the token value is never recorded). Wrong password →
  **401**. GET `/orders` without a token → **401**.
- **GET `/orders` with the returned token → 200**, returning the restored
  rows: `[{id: 1, customer: "customer-a", amount_cents: 1250}, {id: 2,
  customer: "customer-b", amount_cents: 2750}]`, `total_cents: 4000`.
- `validate_postgres_payments` over the restored database → `passed: true`,
  all five checks true. A direct read of `payments_restored` confirms the
  settled payments match the orders: payments `[[1, 1250], [2, 2750]]`.

The Postgres selection itself remains honestly **BLOCKED** at evaluate
(Docker) — that was E09's finding and is not re-litigated here. The
Postgres recovery is proven by the local-lab job's replay (§2) plus this
fresh genuine restore read through the reference app, never by substituting
the blocked selection.

## 4. SQLite live-environment leg

The final DB held 0 live environments, so the stage started its own
(POST `/api/live-environment/start`, owner). The runner ticks every 10 s,
each tick writing one real order and its settled payment into
`live-env/live.db`. After three new ticks the counts read
`transaction_count` 6, `order_count` 6, `payment_count` 6 (cumulative
across the probe runs; §8), and the run was stopped cleanly via the API.
Final state at handoff: **stopped**, 9 transactions, 9 orders, 9 payments
(the last three ticks of the final run are orders 7–9 below).

Live orders in full (from `live.db`, checkpointed after the stop so the
file on disk holds all rows):

| id | customer | amount_cents |
|----|----------|-------------|
| 1 | customer-a | 1000 |
| 2 | customer-b | 1137 |
| 3 | customer-c | 1274 |
| 4 | customer-d | 1411 |
| 5 | customer-e | 1548 |
| 6 | customer-a | 1685 |
| 7 | customer-b | 1822 |
| 8 | customer-c | 1959 |
| 9 | customer-d | 2096 |

Payments match one-for-one (`[[1, 1000], [2, 1137], [3, 1274], [4, 1411],
[5, 1548], [6, 1685], [7, 1822], [8, 1959], [9, 2096]]`), and the API's
cumulative counts (9/9/9) match the total `live.db` rows (9 orders,
9 payments). The live-env tick log (`live-env/live.jsonl`) holds the nine
tick records.

## 5. Post-restore orders lists (handoff)

- **SQLite execution `7f0bb2ad…`** (recorded validation rows, app +
  independent replay agree): orders `[[1, "customer-a", 1250],
  [2, "customer-b", 2750]]`, payments `[[1, 1250], [2, 2750]]`.
- **Postgres reference app** (fresh restore in this stage, §3): orders
  `[{id: 1, customer: "customer-a", amount_cents: 1250}, {id: 2,
  customer: "customer-b", amount_cents: 2750}]`, payments `[[1, 1250],
  [2, 2750]]`, `total_cents: 4000`.
- **SQLite live environment** (§4): the nine orders above, payments
  matching one-for-one.

## 6. Checks

Final probe run (run 5): **52/52 passed** — entry 6/6, app validation
9/9 (incl. the three negative probes), independent replay 16/16, Postgres
reference-app leg 13/13, live environment 8/8. The merged evidence is
`e10-checks.json` (52 checks). No check failed in the final run.

## 7. Limitations (not failures)

- **Mac-side:** NOT VERIFIED (same as E01–E09).
- **Docker-backed Postgres restore:** NOT VERIFIED — no Docker on this VM;
  the Postgres selection stays BLOCKED at evaluate, as in E09.
- **No live AWS** (no account; same as E01–E09).
- The selection flow was verified through the API only, not the UI
  (same as E09).

## 8. Probe-bug history (honestly recorded; all fixed, none a product defect)

1. **Wrong audit column.** Run 1 crashed after the app validation had
   already succeeded and persisted: the probe queried
   `audit_events.record_id`, which does not exist — the column is
   `target_id`. Fixed; no work lost (run 1's log shows the validation
   returned `passed: true` and `validation: None` before the first call).
2. **Re-run artifacts (run 2).** Two "failures" were the probe measuring
   first-run preconditions on a second run: the entry check compared the
   validation column (already set by run 1) and the "before validate" GET
   expected an empty validation. Fixed by comparing statuses only and by
   recording the stored validation as observed.
3. **Live-env poll broke immediately (run 3).** Start is idempotent — it
   resumes the existing env row, whose count was already ≥ 3 — so the
   poll loop exited before any new tick. Fixed by waiting for three NEW
   transactions above the starting count.
4. **Cumulative vs new counts (run 4).** The API counts are cumulative
   across runs (6 total) while the check compared them to the 3 new rows.
   The product was right; the check was wrong. Fixed by comparing the
   cumulative API counts with the total `live.db` rows (9/9 in run 5).
5. **Five validation audit events.** The validate endpoint ran once per
   probe run (runs 1–5); all five returned identical `passed: true`
   results with identical checks and records. The stored validation is
   from the final run. Re-validation is idempotent by design — the
   endpoint replays the same recorded bundle each time.

## 9. Cleanup

The 8119 server was stopped cleanly (SIGTERM; no kill -9) and the final DB
was WAL-checkpointed (`PRAGMA wal_checkpoint(TRUNCATE)` → `(0, 0, 0)`,
no sidecars). The evidence copy is md5-identical to the runtime DB
(`21280583a1ac5684acb4fd83d2ffbc45`, 3,026,944 bytes, head 0022) and reads
36 inventories, 8 contracts, 22 analyses, 70 jobs, 10 lab runs,
4 selections, 3 executions, 1 live environment (stopped, 9/9/9), with the
stored validation (`passed: true`, bundle `verified`) on `7f0bb2ad…` and
5 `recovery_execution.validated` audit events. The `live.db` file was
checkpointed separately (9 orders, 9 payments). Stage diff clean
(`diff -rq` vs `qual-final4/`, excluding `__pycache__`/`runtime`). No
production source modified; nothing written outside the report,
`~/workspace/e10-work/`, and the stage copy's runtime dir. The 8118 and
earlier stage servers were never restarted and remain down.

## 10. E11 handoff

- **Final DB (seed for E11):**
  `~/workspace/e10-work/runtime/cloudsentinel.db` (checkpointed; a copy is
  retained at `~/workspace/e10-work/evidence/cloudsentinel.db`,
  md5-matched `21280583…`). Head 0022, 37 tables, 36 inventories,
  8 contracts, 22 analyses, 70 jobs, 10 lab runs, 4 selections,
  3 executions, 1 live environment.
- **Manifest:** `~/workspace/e10-work/evidence/e10-validation.json`
  (per-execution app validation + independent replay with agreement,
  Postgres reference-app leg, live-env counts and orders; `final_db`
  fingerprint included) and `e10-checks.json` (52/52).
- **Validated execution ids:** SQLite `7f0bb2ad…` (selection `75410e93…`)
  — validated by BOTH the app (`passed: true`, bundle `verified`) and the
  independent replay (bundle sha256 recomputed `cab3129d…`,
  `verify_bundle` `verified`, `validate_payments` `passed: true`), with
  exact agreement. The blocked (`d2d7108d…`) and unsupported (`0f14aba8…`)
  executions were not validated — recorded NOT VERIFIED, not passed.
- **Live-env state at handoff:** environment `fac8bcca…`, **stopped**,
  `transaction_count` 9, `order_count` 9, `payment_count` 9; the nine
  orders/payments are listed in §4 and in the manifest. The live database
  file is at `~/workspace/e10-work/runtime/live-env/live.db` (checkpointed).

## E11 entry condition

**MET** — ≥1 execution validated by BOTH the app and the independent
replay, with agreement (`7f0bb2ad…`, exact agreement on passed, checks,
records, and bundle status), AND ≥1 post-restore orders list (three: the
SQLite execution's recorded rows, the Postgres reference-app read, and the
live environment's nine orders).

YAYAYAY
