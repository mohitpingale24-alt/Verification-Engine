# Task O01 — Actual SQLite Recovery

**Task:** O01 (O-series, operational recovery). **Hold:** GPT 2, Addendum 91
(confirmed 2026-12-02 ~10:40 IST; gate met — I01–I09 verified and closed,
no defects; target `integrated/` at verified migration head 0022).
**Worker:** MUSE 1. **Date:** 2026-12-02.
**Target:** `~/workspace/eri_data_collection/integrated/` only.
**Report:** this file, `integrated/acceptance/task-o01-actual-sqlite-recovery.md`
(the only file written by this task; no production source was modified).

## Verdict

**An actual SQLite recovery was performed through the application — no mocks,
no simulated success. 60/60 independent checks passed, 0 failed.**

- **Leg A (recovery):** the genuine reference payments workload was built by
  the app's own lab adapter, backed up for real, damaged for real
  (`data_deletion`: both orders and both payments deleted), and restored for
  real through the app's recovery-execution path (approved selection →
  evaluate → approve execution → restore → validate) with the A2B binding
  (approved pair `2.0@backup`, executed pair `2.0@backup`). The restored
  database matches the original workload exactly: same rows, same schema,
  `integrity_check` ok, zero foreign-key violations — and it is byte-identical
  to the backup it was restored from. The protected run's outcome is
  `recovered`; the baseline control is `recovery_failed`, exactly as the
  checker requires.
- **Leg B (cancellation):** a running restore was cancelled by the owner
  (202); the run ended `cancelled`, never `succeeded`, published no lab
  report, and the original workload stayed damaged (nothing was published)
  while the backup stayed byte-identical. A collaborator's cancel attempt
  was refused 403 — cancellation stays owner-only.
- **Leg C (stale approval):** a selection whose assessment was flagged stale
  after approval was refused at restore with 409, flipped back to
  `selected`, and audited once. Fresh re-approval restored it successfully
  (200, `succeeded`) — the refusal was the fingerprint, not a broken
  selection.

No qualification verdict is claimed. This is a local lab recovery on
disposable resources; it says nothing about production or cloud recovery.

## Environment and method

- **App:** `integrated/` at migration head **0022** (verified on each leg's
  disposable app DB: `alembic_version` = `0022`, 37 tables = 36 model tables
  + `alembic_version`). Three fresh disposable app DBs, one per leg, under
  `~/workspace/o01-work/legA|legB|legC/`; the only databases migrated are
  those three disposable SQLite files. No shared Postgres, no shared runtime,
  no dev/app-gaps/mseries/frozen writes.
- **Probe:** own script `~/workspace/o01-work/probe_o01.py` (run with
  `dev/.venv` python, `PYTHONPATH=integrated`, `TMPDIR=~/workspace/o01-work/tmp`,
  cwd `integrated/`). It drives the real HTTP API via `TestClient`
  (`worker_enabled=False`, the `gate_helpers.workspace` settings shape) and
  the same seeding/advisory/manifest steps the verified suite uses
  (qualification-control advisory fixture covering release 2.0; lab manifest
  approved; digest `c46cec27bcb57988f137123d75e997a679dfc59d0ebce889e4b0cdba78a3f39d`).
- **Independent comparison:** the probe reads the real workload, backup,
  archive and restored files directly with its own `sqlite3` code — full row
  dumps, `PRAGMA table_info` + `user_version`, `integrity_check`,
  `foreign_key_check`, SHA-256 — never the app's own validators. Read-only
  hooks on `SQLitePayments` capture the files at each stage (created, backup
  taken, damaged, restore entered, restore done, validated); they observe,
  they do not change the app's behaviour. Full per-stage snapshots and all
  60 check results are in `~/workspace/o01-work/o01_results.json`.
- **The workload:** the lab's reference payments workload, built by the app's
  `SQLitePayments` adapter (`backend/app/lab/adapter.py:106`): orders
  `(1, 'customer-a', 1250), (2, 'customer-b', 2750)` and payments
  `(1, 1250), (2, 2750)` — 2 orders, 4,000 cents settled. It is the fixed
  two-order shape the lab defines; it is not hand-crafted fixture data
  pasted into the probe. The backup is a real file copy taken by the
  adapter (`backup()`), the damage is the real `inject("delete_workload")`
  (`DELETE FROM payments; DELETE FROM orders`), and the restore is the real
  `restore()` copy into `restored.db`, followed by the real business
  validation (`validate()`).
- **Exact commands:** the probe run is reproducible with
  `cd ~/workspace/eri_data_collection/integrated && TMPDIR=/home/hatch/workspace/o01-work/tmp PYTHONPATH=/home/hatch/workspace/eri_data_collection/integrated /home/hatch/workspace/eri_data_collection/dev/.venv/bin/python /home/hatch/workspace/o01-work/probe_o01.py`
  (final run: 60 checks, 60 passed, 0 failed, ~102 s wall).

## A note on byte-identity (found, diagnosed, corrected in the probe)

The first probe run failed 4 checks, all four from the probe's own wrong
assumptions — not app defects — and each was corrected and re-run to green:

1. The binding record stores pairs as **dicts** (`{"release": "2.0",
   "point": "backup"}`), not the `"2.0@backup"` string. The probe compared
   against the string; the executed pair equals the approved pair exactly.
2. The backup is a **logical** copy, not a byte copy: the app copies with
   SQLite's online backup API (`src.backup(dst)`,
   `backend/app/lab/execution.py:17`), which regenerates 3 header
   bookkeeping bytes (offsets 27, 43, 95 — change counter /
   version-valid-for). Verified standalone with the identical hashes: the
   workload file is untouched by the backup (hash unchanged before/after),
   the backup differs from it in exactly those 3 header bytes, and all
   12,285 remaining bytes are identical. File bytes are therefore the wrong
   identity criterion across a backup-API copy; rows + schema + integrity
   are the claim for workload↔restored, and **byte-identity is claimed
   backup↔restored** (the restore is a copy of the backup through the same
   API, and the two hashes match exactly).

The report below states the corrected criteria and gives the exact hashes.

## Leg A — actual recovery through the app (lab source, A2B binding)

Selection `d9e9cdf5-99b8-478b-b8cb-aa13a9021793`, execution
`dfe9ec28-f52a-4cee-a42e-0cd408788118`. Approved pair `2.0@backup`
(lab-sourced selection; the seeded lab run recorded the pair; the approval
recorded an `approval_fingerprint`). Evaluate → 201, execution approved,
restore POST `{scenario: data_deletion}` → **200 in 3.153 s wall**,
execution status **`succeeded`**, `current_operation: recovered`.

**What the app recorded (execution detail, GET with detail):**

- `lab_bundle_sha256`:
  `faad7a35a9d08126df8af8c47c13e8dd337cf8ac46ebe5f507bd8f55e1b7a5e6`
- `lab_independent_check.status`: `verified`
  ("Independent replay of recorded local-model and business evidence;
  not authentication of execution")
- Runs: `["recovery_failed", "recovered"]` — baseline control
  `recovery_failed`, protected run `recovered` (the control stays unbound,
  per the A2B design; the checker requires the baseline to fail).
- Protected-run validation: `passed: true`, checks
  `database_integrity: true, expected_orders: true, settled_payments: true,
  revenue_cents: true, no_orphan_payments: true`; records
  `orders: [[1, "customer-a", 1250], [2, "customer-b", 2750]]`,
  `payments: [[1, 1250], [2, 2750]]`.
- `data_loss`: `predicted_rto_ms: 72`, `predicted_rows_lost: 0`,
  `selected_point: "backup"`, `selected_release: "2.0"`,
  `measured_duration_ms: 1060`, `measured_rows_lost: 0`,
  `lost_order_ids: []`, `rpo_scope: "Fixed quiescent two-order workload;
  no post-backup writes"`, `bytes_lost: null` ("The lab measures lost
  rows, not bytes; no byte count is claimed.").
- Binding record (route-level, identical in the protected run's
  `scenario_evidence`): `approved_alternative_id: "2.0@backup"`,
  `required_pair: {"release": "2.0", "point": "backup"}`,
  `authorized_fallback_pairs: []`, `executed_pair: {"release": "2.0",
  "point": "backup"}`, `executed_point: "backup"`,
  `fallback_used: false`, `fallback_reason: null`,
  `fallback_authorized_by: null`, `control` absent/false.
- Validate endpoint → 200; export endpoint → 200.

**Independent comparison (probe's own file reads):**

| File (stage) | SHA-256 (first 12) | Rows |
|---|---|---|
| workload at creation | `153b5d7e0035` | orders [[1, customer-a, 1250], [2, customer-b, 2750]], payments [[1, 1250], [2, 2750]] |
| backup at backup() | `6e78a7d16279` | same rows, same schema, integrity ok, 0 FK violations |
| archive at creation | `6e78a7d16279` | same as backup |
| workload after damage | `b8b5338a6e6e` | orders [], payments [] (damage is real) |
| restored at validate | `6e78a7d16279` | orders [[1, customer-a, 1250], [2, customer-b, 2750]], payments [[1, 1250], [2, 2750]] |

Full hashes: created workload
`153b5d7e00352fa9beae6824c6f723c19299424a489744c99f9a08591d5d4675`;
backup / archive / restored
`6e78a7d16279ab9c4037106ffa5ab65971eca365f6a282c41fd7e6c4ee1a9668`;
damaged workload
`b8b5338a6e6e1fdd95012db2cbb67e689022d95c25bcc2053ff566a9994504fe`.
All files 12,288 bytes.

Checks passed: restored rows equal the original workload row by row;
restored schema equals the original schema (`user_version` 2, identical
`PRAGMA table_info`); `integrity_check` = `ok`; zero foreign-key
violations; restored byte-identical to the backup it came from
(`6e78a7d16279…` = `6e78a7d16279…`); backup byte-identical before and after
the restore; archive byte-identical across the run; the `LabRun` source
record unchanged by the restore; the selection still `approved` afterwards;
no `csx-exercise-*` temp dir left behind.

## Leg B — cancellation of a running restore (analysis source)

Selection (analysis source, alternative `backup-a`), evaluate → 201,
execution approved, then the adapter's `restore()` step blocked once
(the R02 observability hold: the block only makes the running window
observable — the restore itself is real). Restore started in a thread;
execution showed `running` while blocked.

- Collaborator cancel while running → **403**
  (`{"detail": "Only the workspace owner can perform this action"}`) —
  cancellation stays owner-only, and the 403 did not set the flag.
- Owner cancel → **202**, `detail.cancel_requested: true`, exactly one
  `recovery_execution.cancel_requested` audit row.
- Block released → restore thread finished; restore call returned 200 with
  status **`cancelled`**; final execution status **`cancelled`**, error
  `"cancelled by the owner while the restore was running"`, `finished_at`
  set.
- Cancelled run published **no `lab_report`** in its detail (detail holds
  only the `evaluation`); exactly one `recovery_execution.cancelled` audit
  row; **zero** `recovery_execution.restored` audit rows. Audit sequence
  for the execution:
  `evaluated, approved, cancel_requested, cancelled`.
- **Original workload untouched:** the selection row (status + detail JSON)
  is byte-identical before/after; the backup file is byte-identical across
  the cancelled run (SHA-256 `91cc0e876230…` before and after); the live
  workload is still damaged afterwards (orders [], payments []) — the
  cancelled run published nothing, so nothing was repaired; no
  `csx-exercise-*` temp dir left behind.

## Leg C — stale-approval rejection (analysis source)

Selection (analysis source, alternative `backup-a`) approved; then the
source assessment was flagged stale (`_mark_flagged_analyses_stale`,
contract id, run `o01-probe`); evaluate → 201, execution approved;
restore attempted.

- Restore → **409**: `{"detail": "This selection is stale; fresh approval
  is required: assessment flagged stale since approval (reassessment
  needed)"}`.
- Selection flipped back to **`selected`**; `approved_by` and `approved_at`
  cleared to `None`; the fingerprint remains in the detail as the record of
  what no longer matches.
- Execution stayed **`approved`**; its detail holds only the `evaluation`
  key — the refused restore stored nothing and ran nothing.
- Exactly one `recovery_selection.stale` audit row, reasons
  `["assessment flagged stale since approval (reassessment needed)"]`.
- No `csx-exercise-*` temp dir left behind.
- **Fresh re-approval restores:** the selection was re-approved (200),
  re-evaluated, and the restore returned 200 with status **`succeeded`** —
  the refusal was the fingerprint, not a broken selection.

## Preservation summary

- Leg A: backup and archive byte-identical before/after the restore; the
  `LabRun` source record unchanged; the selection still approved.
- Leg B: backup byte-identical across the cancelled run; selection row
  unchanged; live workload still damaged (nothing published).
- Leg C: the refused restore stored nothing (execution detail is the
  evaluation only) and ran nothing (no temp dir created).

## Limitations

- The workload is the lab's fixed two-order reference workload (2 orders,
  4,000 cents). It is genuine in the sense that it is real SQLite data
  built, backed up, damaged and restored by the app's real mechanisms —
  but it is a fixed fixture shape, not a production-scale or user-supplied
  workload.
- Local lab recovery only (disposable SQLite files, `TestClient`, single
  process). It says nothing about production or cloud recovery, and
  nothing about the Postgres adapter (that is O02's scope).
- The backup↔restored byte-identity holds because both are products of
  the same SQLite online-backup copy; workload↔restored identity is at
  the record/schema/integrity level (3 header bookkeeping bytes differ —
  see the note above), which is the correct criterion for a backup-API copy.
- No independent qualification verdict is claimed; this task's own
  verification is GPT 2's separate verdict on this report.

## Files changed

Exactly one file: `integrated/acceptance/task-o01-actual-sqlite-recovery.md`
(this report). No production source was modified. Evidence: the probe
`~/workspace/o01-work/probe_o01.py` and its full results
`~/workspace/o01-work/o01_results.json` (60 checks, 60 passed, 0 failed);
disposable app DBs under `~/workspace/o01-work/legA|legB|legC/`.

YAYAYAY
