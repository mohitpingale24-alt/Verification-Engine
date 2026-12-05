# Task 6 — Independent verification of the inventory-deletion HTTP 500 correction

**Verifier:** MUSE 707 (side chat a65d65d6). **Scope:** `dev/` only, verified
against an isolated copy; no frozen candidate, Mac repo, migration,
recovery, reassessment or UI touched.
**Isolated copy:** `~/workspace/task6-isolated/` (backend + pyproject.toml +
alembic.ini, copied 2026-12-01 ~16:13 IST). `main.py` at copy time md5
`69dac7a242c1cc89d681eb9195503787`, identical to `dev/` at that time and
still identical at report time — no other worker edited `main.py` during
this task. All test DBs disposable (per-test SQLite files under
`/var/tmp/qual-suite`; one disposable Postgres database
`csx_task6_verify`, dropped at close-out). No independent qualification
verdict is claimed here.

## Verdict

**The original defect is fixed. One further confirmed defect was found
live and fixed in the isolated copy (rowcount-checked delete — see §4).
Its application to `dev/` awaits GPT 2 hold + ownership confirmation;
§6 records the disposition.**

- Original 500: sync-produced inventory DELETE is 204, run history
  preserved with `inventory_id` NULL, 0 active edges naming the deleted
  inventory, audit details exact.
- All 10 brief scenarios verified (SQLite, real HTTP) plus the
  SUPERSEDES-target shape, audit preservation, and failed-delete
  atomicity.

## 1. Root cause (original defect, confirmed by reproduction)

`DELETE /api/inventories/{id}` (`main.py:541` `delete_inventory`) checked
contracts / analyses / evidence reviews / submissions / active jobs for a
409, but never `collection_runs`, whose `inventory_id` FK is NO ACTION
(`database.py:315`, nullable). Every sync-produced inventory has a
collection run referencing it, so no sync-produced inventory could ever
be deleted: `db.delete(record)` + commit raised
`sqlite3.IntegrityError: FOREIGN KEY constraint failed` (HTTP 500), and
the 3 CONTAINS + 1 DERIVED_FROM edges stayed active (4 total).

Worker C's fix (already in `dev/`, verified here, not re-applied): detach
the runs (`inventory_id = None`, history preserved) and supersede every
active edge evidenced by, or naming, the inventory
(`invalidation_reason = "inventory_deleted"`, rows never deleted), in the
same transaction as the delete; live references still 409; owner-only.

Reproduction (isolated copy, true pre-Worker-C variant with the
detach/retire block removed): the sync-delete probe fails with
`sqlite3.IntegrityError: FOREIGN KEY constraint failed` — the exact
original failure. With Worker C's code it is 204.

## 2. Independent probe results (SQLite, real HTTP)

New file `backend/tests/test_task6_inventory_delete_verification.py`
(14 tests). All 14 pass against the fixed isolated copy
(`14 passed in 53.59s`; full run with Worker C file: `38 passed`).

| # | Scenario | Result |
|---|---|---|
| 1 | Sync-produced delete: 204, run survives `inventory_id` NULL, 0 active edges, 4 superseded with reason `inventory_deleted`, audit `{"runs_detached": 1, "edges_superseded": 4}`, earlier `inventory.promoted` audit kept | PASS |
| 2 | Imported unreferenced delete: 204, GET 404, 1 delete audit | PASS |
| 3 | Contract reference: 409, full state byte-identical before/after | PASS |
| 4 | Analysis-only 409 (contract re-pointed at a second inventory, only the finished analysis still references the first) | PASS |
| 5 | Evidence-review-only 409 (comparison inventory referenced by nothing else) | PASS |
| 6 | Evidence-submission-only 409 (real source + submission over HTTP) | PASS |
| 7 | Queued-job-only 409 (contract re-pointed, job still queued with frozen `snapshot_id`); guard lifts after owner cancel → 204 | PASS |
| 8 | Running-job 409 (job row seeded directly — a running job cannot be observed without racing the worker; labelled in the test); finished job → 204 | PASS |
| 9 | SUPERSEDES-target delete: second sync writes SUPERSEDES inv2→inv1; deleting inv1 retires it too (audit `edges_superseded: 2` — see §5 note), inv2's 4 edges stay live, run1 detached, run2 intact | PASS |
| 10 | Collaborator delete: 403, state unchanged; missing id is 404 before the gate | PASS |
| 11 | Repeated delete: 204 then 404 (no 500), exactly 1 delete audit | PASS |
| 12 | Concurrent sync + delete: second sync queued while inv1 deleted → 204; drain succeeds, inv2 promoted, inv1 edges 0 active | PASS |
| 13 | Concurrent double delete: 5 trials, every trial exactly one 204 + one 404, exactly 1 delete audit | PASS (with §4 fix; FAILS on Worker-C-only code) |
| 14 | Failed delete (409 and 403) leaves inventory, runs, edges, jobs unchanged; no `inventory.deleted` row | PASS |

Worker C's own file re-run in the isolated copy: **24/24 passed in
157.86s** (pre-fix baseline for the record).

## 3. PostgreSQL results (real Postgres 16, disposable DB)

New file `backend/tests/test_task6_pg_inventory_delete.py` (6 tests,
one random private schema per test, dropped at teardown):
**6 passed in 17.91s** — sync-produced delete counts + audit, imported
delete, contract 409 unchanged, collaborator 403 unchanged, repeat
404 single audit, concurrent double delete (3 trials, [204, 404],
single audit). PG rowcount semantics verified live: the loser's
DELETE blocks on the winner's row lock, then returns 0 rows → 404.

## 4. Confirmed defect found by this verification (fixed in isolated copy)

**Concurrent double DELETE returns 204 twice.** Two simultaneous
DELETEs both load the row via `db.get` before either commits; the ORM
`db.delete(record)` silently accepts a 0-row DELETE (SQLAlchemy
`SAWarning: DELETE statement on table 'inventories' expected to delete
1 row(s); 0 were matched`) so both callers get 204, and TWO
`inventory.deleted` audit rows are written — the second claiming
`{"runs_detached": 1, "edges_superseded": 0}` for a delete that deleted
nothing. Reproduced 3/3 in a diagnostic script and in the probe
(5-trial test fails on Worker-C-only code). Final DB state stays
consistent (no orphans, run detached) — the damage is the wrong status
code and a misleading duplicate audit row. Sequential repeat delete is
correctly 404; only the concurrent case is wrong.

**Fix (isolated copy only, `main.py` `delete_inventory`):** replace
`db.delete(record)` with a rowcount-checked Core delete, placed AFTER
the detach/retire loops (the run FK still points at the row until
detached — placing it before them raises the original IntegrityError,
verified by a failed first attempt) and BEFORE the audit row:

```python
deleted = db.execute(delete(Inventory).where(
    Inventory.id == record_id)).rowcount
if deleted == 0:
    raise HTTPException(404, "Inventory not found")
```

(`delete` was already imported.) The loser now gets 404 before any
audit row, and its detach/retire changes roll back uncommitted. The
diff against `dev/` `main.py` is exactly this one hunk. Validated:
probe 14/14, Worker C 24/24, PG 6/6, neighbour batch 131/131 (below).

## 5. Neighbour regression batch (SQLite, isolated copy, fixed code)

`test_data_collection.py`, `test_step2a_relationships.py`,
`test_application.py`, `test_evidence_review_application.py`,
`test_data_collection_g3_reassessment.py`: **131 passed / 0 failed in
400.90s** (log `/var/tmp/qual-suite/t6_regressions.log`).

## 6. Notes, probe corrections, and out-of-scope finding

- **Probe corrections (my tests, not the product):** (a) the analysis
  test first asserted engine status `violation`, but the sync-produced
  fixture yields `unknown` — corrected to assert the finished Analysis
  row references the snapshot, which is what the guard checks;
  (b) the supersedes test first expected `edges_superseded: 5` — the
  re-sync re-evidences the identical payload CONTAINS edges by the new
  inventory (upsert on edge identity), so only 2 active edges still
  named inv1 at delete time (DERIVED_FROM + SUPERSEDES); the audit
  count of 2 is correct, confirmed by a diagnostic dump.
- **Out-of-scope finding, NOT fixed (needs a separate decision):**
  the `cloud_import` adapter stores the full inventory file path as
  `telemetry_events.resource_id` (`adapters.py` `_cloud_import`), and
  that column is `VARCHAR(64)`. With pytest's long tmp_path the
  collection run fails on Postgres with
  `StringDataRightTruncation: value too long for type character
  varying(64)` (SQLite does not enforce the length, so it passes
  there). The PG probe works around it with a short per-test data dir
  (also an approved collection root). Fixing it means truncating at
  write time or widening the column via a migration — both outside
  this task's mandate (no migrations).
- **Recovery evidence:** `RecoverySelection` references an analysis or
  a contract, never an inventory directly, so the Analysis/Contract
  409 clauses cover it transitively; `EvidenceReview` /
  `EvidenceSubmission` are covered directly (tests 5–6). Every FK
  referencing `inventories.id` was enumerated: contract / analysis /
  review / submission (409) and collection run (detach). No other
  table references an inventory by FK; `DomainRelationship` names it
  by string fields and is covered by the retire loop.
- **Limitations:** the concurrent double-delete race is timing
  dependent (5-trial loop on SQLite, 3-trial on Postgres); the
  running-job case seeds the Job row directly (labelled); no
  fault-injection test forces a mid-transaction failure, so
  transactional consistency is evidenced by the 409/403 unchanged
  checks and the loser's rollback, not by an injected crash; no
  independent qualification verdict — merge + freeze + full
  qualification still owed before any Mac deployment.

## 7. Files

- `backend/app/main.py` — `delete_inventory` only (one hunk, §4).
  Isolated-copy md5 `8f4289817d203cd88037c4a5a4e081a8` vs `dev/`
  `69dac7a242c1cc89d681eb9195503787`.
- `backend/tests/test_task6_inventory_delete_verification.py` — new,
  14 tests (SQLite probe).
- `backend/tests/test_task6_pg_inventory_delete.py` — new, 6 tests
  (Postgres probe; skipped unless `CSX_TASK6_PG_URL` is set — verified
  6 skipped in a default run, so it cannot break the normal suite).
- This report: `dev/acceptance/task-6-inventory-deletion-verification.md`
  (once the dev/ disposition in §8 is settled).

## 8. Disposition (dev/ application) — APPLIED 2026-12-01 ~17:00 IST

GPT 2 confirmed the hold + ownership (Addendum 26): the fix was applied
to `dev/backend/app/main.py` (md5 `69dac7a242c1cc89d681eb9195503787` →
`8f4289817d203cd88037c4a5a4e081a8`, byte-identical to the validated
isolated copy) and BOTH probe files added as new files to
`dev/backend/tests/` — `test_task6_inventory_delete_verification.py`
(14 tests) and `test_task6_pg_inventory_delete.py` (6 tests), per
Addendum 36, which also accepts the in-place placement (after
detach/retire, before audit) on the strength of the A/B proof. No
existing test file was edited.

Placement note (recorded to GPT 2): GPT 2's confirmation suggested the
Core delete go "after the 409 guard and before the detach loop". That
placement was tried first in the isolated copy and fails 6 tests with
`sqlite3.IntegrityError` — the collection_runs FK still points at the
row until the detach loop runs. The applied placement is after
detach/retire, before the audit row; the loser's uncommitted
detach/retire changes roll back on the 404, and it writes no audit row.

Re-verification against a fresh snapshot of current dev/
(`~/workspace/task6-final/`, main.py md5 `8f4289...` in both):
SQLite probe + Worker C **38 passed in 234.69s**; Postgres leg
**6 passed in 57.94s**. No other dev/ file was touched by this task.
