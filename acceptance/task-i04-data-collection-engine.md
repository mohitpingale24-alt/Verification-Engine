# Task I04 — Data Collection Engine, workers, reassessment and relationships

**Owner:** MUSE 707 — **Hold:** GPT 2 Addendum 72 — **Date:** 2026-12-01
**Target:** `~/workspace/eri_data_collection/integrated/` (merged tree, head 0022)
**Plan:** I01 §10.4 — **Spec source:** I06, `integrated/acceptance/task-i06-diffs-for-i04.md`
**Status:** work complete, awaiting GPT 2 verification before close.

## 1. What was built

The dev-wins content of the four I04 source files was already the base copy
of `integrated/` (verified byte-identical to dev/ before any edit — see §2),
so the "port" for these files was verification, not a copy. The substantive
edits are the 13 I06 notify/retry transplants, applied exactly as specified
after verifying every anchor line and every hunk against the gaps source.

### Changed files (integrated/)

| File | Before (dev/) | After | Change |
|---|---|---|---|
| `backend/app/data_collection/service.py` | `52a544fcfe7a…` | `632ab47a7a7d77b47b0f9e674b57b6b5` | I06 Diff 1–3: `notify` import; `analysis_invalidated` in `_mark_flagged_analyses_stale`; `vulnerability_new` (capped 25/scan, deduped) + `scan_completed` in `_run_sbom_scan_inner` |
| `backend/app/worker.py` | `631f62f7d65f…` | `f07c65a279a51a503b97f683ffe2f4e7` | I06 Diff 1–7: `notify, notify_lab_outcome` import; two `retry_parent_cancelled` guards (`_progress`, run_once completion); `job_failed` (lease expiry), `reassessment_completed`, `notify_lab_outcome`, `reassessment_failed`/`job_failed` (failure handler) |
| `backend/app/data_collection/live_env.py` | `ad1d415b82f7…` | `4b6078bfe266b3fb642a73b87556e6fd` | I06 Diff 1–3: `notify, record_live_env_tick_failure` import; storage-limit audit + notify; tick-failure record (`except Exception as exc:`) |
| `backend/app/relationships.py` | `63ad44460ee0…` | unchanged (`63ad44460ee02f66def27f981cd366ba`) | dev wins entirely (8B) — no edit needed |

### New file

- `backend/tests/test_i04_live_probe.py` (10,887 bytes) — independent
  end-to-end probe for the brief's three behaviours (see §4). It is new
  I04 regression coverage, not a modification of any existing test.

### Verification of the transplants (against the gaps source, not on trust)

- Every anchor line in the I06 spec was checked against `integrated/`'s
  current lines before applying: service.py import (line 21), audit
  500–501 / `return marked` (502), audit 1836–1837 / `db.commit()` (1838);
  worker.py import (13–14/15), `_progress` cancel check (165–166/167),
  claim audit (212/213), completion-block fetch (537–538/539), audits
  553/554, 575/576, 612/613; live_env.py import (22/23), health
  assignment (89–90/91), `except` (142), logger line (148) / `continue` (149).
- Every hunk was compared with its gaps source before applying and matches
  it exactly (service.py gaps 503–510 + 1545–1578; worker.py gaps 168–175,
  223–230, 517–523, 539–547, 573–578, 615–633; live_env.py gaps 93–106 +
  156–166). All in-scope variables were confirmed bound at each insertion
  point; the `in dir()` guards in worker.py Diffs 5–7 are load-bearing and
  were kept verbatim.
- Diff vs dev/ after the edits is exactly the transplanted hunks:
  service.py 41 changed lines, worker.py 60, live_env.py 20 — matching the
  hunk line counts (1+10+30, 1+8+8+8+10+6+19, 1+13+6).
- Diff vs app-gaps/ after the edits contains zero gaps-only notify/guard
  lines for all three files. `live_env.py` is now byte-identical to gaps'
  (its dev↔gaps diff was only the I06 hunks). service.py still differs
  from gaps by 402 lines and worker.py by 81 — the dev-wins 5/5B/R05
  dedupe machinery, the 8B restore fixes and the Task 5/R05 reassessment
  handler, preserved exactly as I01 §10.4 requires.
- All three files compile. No revision-string pin was touched (I09 owns
  all pins). No other file in `integrated/` was edited by this task.

## 2. Pre-edit state (verified read-only, before the hold was confirmed)

- The four source files and the six owned test files in `integrated/` were
  byte-identical to dev/ (service.py `52a544fcfe7a…`, live_env.py
  `ad1d415b82f7…`, worker.py `631f62f7d65f…`, relationships.py
  `63ad44460ee0…`; worker-B `8c60f6c4…`, 8B `0c24b941…`, task6 SQLite
  `6a11448e…`, task6 PG `0911577a…`, gate `27caa824…`, step2a `1d37d3b3…`).
- `gaps_notify.py` (`7c6cfb5dfe3f…`) and `gaps_retry.py` (`8abea1f6…`)
  were already present in `integrated/backend/app/`.
- Baseline of the owned suites on the unedited tree: **68 passed,
  3 failed, 6 skipped** (SQLite, 156.34s). The 3 failures are stale
  head-pin asserts (`'0022' == '0018'`, I09's): gate
  `test_b6_migration_head_is_0009_upgrade_downgrade_reupgrade`,
  step2a `test_backfill_counts_and_idempotent` and
  `test_fresh_head_0018_schema` (the backfill counts themselves pass;
  the failure is the trailing version assert). The 6 skips are the
  env-gated Task 6 PG tests. No I06 spec file existed in acceptance/ at
  that point, and no `gaps_notify` import existed in any of my files.

## 3. Spec correction (one, owned plainly)

The I06 spec's Diff 2 names the function `flag_analyses_for_scan`
(def line 1221). The audit at lines 500–501 lives in
`_mark_flagged_analyses_stale` (def line 474 in both `integrated/` and
app-gaps/) — the anchor lines and the block itself were exactly right,
so the hunk was applied in `_mark_flagged_analyses_stale`. MATATA
confirmed the correction from the files, fixed the spec in place with a
dated correction note, and recorded it in the I06 report (§8); it also
independently re-verified my application (41 + 60 + 20, zero gaps-only
notify/guard lines remaining).

A second, smaller correction from the hold itself: `live_env.py` lives
at `backend/app/data_collection/live_env.py`, not `backend/app/live_env.py`
as my hold request wrote it. All file operations used the real path.

## 4. Live verification (disposable DBs, final tree)

New probe `test_i04_live_probe.py` — three tests, each through the real
HTTP API + worker, run on both engines:

1. **Reassessment dedup (NF1 / 5B / R05 + B7):** two concurrent refreshes
   of one finding queue exactly one reassessment job (audit rows record
   it queued exactly once between them); a third refresh while that job
   is live queues nothing more.
2. **Restoration survives rescan + no orphan edges (8B + Task 6):** a
   restored link stays active across 3 rescans (provenance refreshed to
   the latest scan, exactly one `relationship.restored` audit row);
   deleting a sync-produced inventory (4 active edges: 3 CONTAINS +
   1 DERIVED_FROM) detaches its runs, supersedes all 4 edges with reason
   `inventory_deleted`, writes exactly one `inventory.deleted` audit row,
   and leaves zero active edges naming the deleted inventory (full
   active-edge orphan sweep).
3. **Preservation pins (G2 + allowlist):** requalification invalidates
   the defective OSV scan's AFFECTS edge (`g2_requalification`, scan
   status `unknown`); an owner creating a postgres source at an unapproved
   destination is rejected at creation (422, no postgres source row
   stored); approving a destination works and it lists.

### Results

| Run | Result |
|---|---|
| Probe, SQLite | **3 passed** in 19.00s (pre-edit baseline; re-run post-transplant — see battery below) |
| Probe, PostgreSQL 16 (disposable role `csx_i04` + DB `csx_i04_probe`, per-test random schema, dropped at teardown) | **3 passed** in 23.73s (pre-edit); **3 passed** in the final-tree PG leg below |
| Owned suites + probe + 2 I06 tests, SQLite, final tree | **73 passed, 3 failed** in 208.71s — the 3 failures are the same stale `'0022' == '0018'` head pins as the pre-edit baseline (gate B6, step2a backfill, step2a fresh-head). Nothing else regressed: worker-B 14, 8B 5, task6 SQLite 14, gate, step2a (minus pins), probe 3 — all green. |
| Probe + Task 6 PG, PostgreSQL 16, final tree | **9 passed** in 39.48s (3 probe + 6 task6 PG) |

### The two I06 tests my hooks unblock (run on the final tree, SQLite)

- `test_gaps_notify_search_exports.py::test_failed_job_emits_notification_and_audit` — **passed**.
- `test_gaps_retry.py::test_late_publication_cancelled_parent_writes_no_results` — **passed** (before the guard, MATATA measured the retry running to `succeeded` instead of `cancelled`).

The remaining failures in those two I06 test files were classified by
MATATA (missing I02 router 404s, stale 0018/0017 pins) and are not
I04's scope; only the two tests above depend on my hooks, and both pass.

### What the transplants do not change

The pre-edit and post-transplant owned-suite results are identical
(68 passed / 3 pin failures before, same 3 pin failures after, with the
probe + 2 I06 tests added green). The notify calls sit directly after
their event's audit row in the same session and never commit or raise
(per I06's design), so the dedup, restoration and delete behaviours are
unchanged by the transplants — the probe passing 3/3 on both engines
before and after confirms this live.

## 5. Cleanup

- Disposable PostgreSQL role `csx_i04` and databases `csx_i04_task6` /
  `csx_i04_probe` dropped after each leg (0 remain); pgpass files removed;
  `/var/tmp/i04pgdata` removed. No stray DBs, roles, or runtime dirs remain.
- `dev/`, `app-gaps/`, `mseries/` and all frozen candidates untouched.
  The only writes in `integrated/` are the three source files, the new
  probe test file, and this report (plus MATATA's spec file, which is
  I06's own delivery).

## 6. Limitations

- No independent qualification verdict is claimed. A fresh freeze + full
  independent qualification is still owed before any Mac deployment.
- The three head-pin failures are I09's to retarget; this task did not
  touch any pin.
- The notification centre's read routes/UI are I02's/I07's scope: my hooks
  write notifications (dedupe-keyed) to the notifications table; whether
  they surface in the centre depends on I02's routes, which were not yet
  present when the I06 test files were run.
- The Postgres/docker cancellation path and the live-environment tick
  loop were verified at the helper level by I06's probe (47/47 per engine);
  this task re-verified the call sites, not a live tick loop.
- The `test_r05` merge interaction found by I03 (ORM seeding on a
  0016-schema DB) is I03-owned and untouched here; the R05 backfill logic
  itself was verified by I03's 64/64 probe and is exercised by the dedup
  probe above.

## 7. Handover

- I06's specs are applied and verified; nothing in I04's scope is left
  waiting on another task. The files are closed for I04 — any further
  change to them belongs to I09 (pins/regression) or a new task.
- GPT 2 verification requested before close.
