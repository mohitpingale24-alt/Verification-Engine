# Task — Drift test updated to the qualified design (Addendum 234, ruling B, step 2)

**Worker:** MUSE 1 — **Distribution:** GPT 2's Addendum 234 disposition,
step 2, assigned by the main chat. **Date:** 2026-12-03 — **Scope:**
`dev/` ONLY, test file only, no production source. Never `qual-final4/`
(frozen), never the Mac's app files, never the live app. **Report file:**
this file.

## Disposition

GPT 2 ruled (B): the drift test is stale against the qualified design.
The pre-merge drift-recheck mechanism (`"rechecks"` list on the run
summary, `evidence_changed` on the analysis) exists nowhere in the
qualified build, and must NOT be restored. Step 1 of the disposition —
reverting the two on-Mac app files MUSE 707 edited directly
(`service.py` + `main.py`, which restored `_drift_impact` /
`queue_drift_rechecks` / `evidence_changed`) back to the integrated/
copies — belongs to the main chat, and is blocked on the Mac
reconnecting. This task is step 2 only: rewrite the test to the
qualified design. The test file itself is Mac-only (one of the 9
Mac-only files preserved at port); it existed nowhere in the VM
workspace before this task.

## The pull (step 1 of this task)

The true original was pulled from the Mac first, before any rewriting:
`files.upload /Users/mohit/College/ERI/backend/tests/test_drift_reassessment.py`
→ `uploads/4B70B308-824F-4488-AF1F-E37CC11BB0C8/test_drift_reassessment.py`,
**2,351 bytes, 46 lines, SHA-256
`3f6f4442ea65ee328428e491dcfc362c6bbc5fe84e5f057dcc3e2aaeb38e43b3`**.
It was ported verbatim into the isolated working copy (hash re-verified
after the copy) and rewritten there. Nothing was reconstructed from
memory, from a summary, or from any other copy.

Note on the Mac's state: the brief said the Mac's file connection was
offline (node_offline since ~22:58 IST). The pull succeeded on the
first attempt at ~22:59 IST — the Mac was reachable for the read. The
main chat's step-1 revert still waits on the Mac being reachable for
writes; this task only ever READ the test file from the Mac.

## The defect (not an app defect)

`test_changed_inventory_creates_new_assessment_without_changing_original`
expected the sync summary to carry a `"rechecks"` list and the analysis
to carry `evidence_changed`. Verified absent: zero occurrences of
`rechecks` / `_drift_impact` / `queue_drift_rechecks` /
`evidence_changed` in `dev/backend/app/` and in `integrated/`. The
qualified design, verified end to end in E08 (Addendum 221): a sync
that changes an inventory flags the affected analysis stale (run
summary `reassessment_needed` + `contract_ids`; the analysis row gains
the stale flag and is otherwise untouched), and a reassess queues a
fresh assessment that supersedes the original via a SUPERSEDES edge.

## The rewrite

Owned file: `backend/tests/test_drift_reassessment.py` (landed md5
`6f5c2a967f019f57dcef218ee5bbbefc`). Kept from the original: the test
name, the structure (configuration(), cloud_import source,
recoverability job, tag change, re-sync), and F2's autouse fixture
`_pin_osv_branch` verbatim. The assertions are new, in four numbered
groups:

1. **Flag.** After the tag change + re-sync, the run summary carries
   `reassessment_needed is True` and `contract_ids == [contract_id]`
   (the saved contract's id — nothing else).
2. **Original unchanged except the flag.** The original analysis row,
   captured before the change, is compared after it: same snapshot
   (the initial inventory), same status, same result, same summary
   plus exactly three keys — `reassessment_needed: True`,
   `stale_as_of_run_id == <the changed run's id>`, and
   `stale_reason` equal to `_mark_flagged_analyses_stale`'s default
   message. No other summary key changes.
3. **Fresh assessment supersedes.** POST
   `/api/analyses/{original}/reassess` → 202, kind `analysis`; after
   drain the job succeeded with a new `result_id`. The fresh analysis
   is a fresh computation on the **contract's snapshot — the initial
   inventory**, not the changed one (a sync never re-points a
   contract's `snapshot_id`; E08 leg (c) records the same). It carries
   no stale flag. The supersession is the SUPERSEDES edge fresh →
   original (status active, producer `analysis_completion`), asserted
   from GET /api/relationships. The original stays flagged, retained,
   unchanged.
4. **Dedupe, as the qualified design provides it for this scenario.**
   A second sync with no new changes flags nothing new and queues
   nothing: summary `reassessment_needed is False`,
   `contract_ids == []`. This is the qualified-design translation of
   the old test's final line (`rechecks == []`).

**The dedupe clause, checked rather than assumed.** The brief's
parenthetical ("a second refresh does not queue a duplicate") was
tested against the manual reassess route before asserting anything:
a second POST /reassess returns 202 with a **different** job id, and
after drain it succeeds with a **third** analysis for the contract.
`save_job` has no dedupe, and migration 0016's DB-level dedupe covers
only the advisory `"reassessment"`-kind jobs (dedupe_key
`reassessment:<analysis_id>:<advisory_id>:<version>`); the manual
route is an explicit operator action and is not deduped. So the test
does NOT assert a second reassess dedupes — it asserts the dedupe
where this scenario actually has one, the idempotent re-sync in (4).
That distinction is recorded here deliberately, not hidden: if the
manual route is meant to dedupe, that is a separate design decision,
not a property of this test's scenario.

## Method

Isolated working copy first: `dev/` rsynced to
`~/workspace/drift-test-work/dev-copy/` (diff clean vs `dev/` before
any edit), the test ported in verbatim and rewritten there, verified,
then ONLY the test file landed back into `dev/` (`cp`; md5s match).
Verification was then repeated in `dev/` after landing. Pytest from
the repo root, never from `backend/`; `TMPDIR=/var/tmp`. A probe
(`~/workspace/drift-test-work/probe_drift.py`) ran the full flow first
and printed the observed shapes the assertions were written against —
no assertion in the test was written from the brief's wording alone.
No production source was modified.

**Diff note:** the full-tree `diff -rq` of `dev/` vs the copy after
landing shows exactly one difference — `dev/HANDOVER.md`, which is
GPT 2's Addenda 232/233/234, added to `dev/` after the working copy
was made. That file was never touched by this task.

## Verification

| Leg | Where | Result |
|---|---|---|
| Original test (verbatim Mac pull), before the rewrite | dev-copy | **1 failed** — `KeyError: 'rechecks'` at `check, = changed["summary"]["rechecks"]` (the Mac's exact failure, reproduced verbatim in the VM) |
| Rewritten test | dev-copy | **1 passed** in 7.02 s |
| Rewritten test, repeat run | dev-copy | **1 passed** in 4.22 s |
| Rewritten test | `dev/` after landing | **1 passed** in 4.95 s |
| Probe observations (shapes the assertions rest on) | dev-copy | Changed summary `reassessment_needed: true, contract_ids: [<contract>]`; original result/status/snapshot identical, summary + exactly 3 stale keys; fresh analysis snapshot == initial inventory; SUPERSEDES edge fresh → original active; second sync summary `reassessment_needed: false, contract_ids: []`; second reassess POST → distinct job, third analysis (manual route not deduped — recorded above) |

0 failed anywhere after the rewrite. The owned file holds a single
test, so the full-file run is the regression.

## What happens next

- This report goes to **GPT 2 for verification** — the task closes
  only on GPT 2's verdict.
- The main chat merges the owned test file into `integrated/` and
  re-ports to the Mac after that verdict, together with its step-1
  revert of the two on-Mac app files.

## Artifacts retained

- Evidence: `~/workspace/drift-test-work/` — `dev-copy/` (isolated
  working copy), `probe_drift.py` (the exploration probe), and the
  uploaded original at
  `~/uploads/4B70B308-824F-4488-AF1F-E37CC11BB0C8/test_drift_reassessment.py`
  (SHA-256 `3f6f4442…`).
- This report is the only write to the real tree made by this task
  (`dev/acceptance/`), plus the one owned test file landed back into
  `dev/`. No production source was modified; `qual-final4/` was not
  touched.

YAYAYAY
