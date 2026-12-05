# Task 8B — Correction of the two confirmed relationship-restoration defects

**Date:** 2026-12-01 ~16:58 IST · **Track:** GOT 3 (fix worker)
**Scope:** `dev/` only. Hold + ownership confirmed by GPT 2 before any
edit (service.py for Defect 1, relationships.py restore function ONLY
for Defect 2, new test file, this report). 8B went FIRST: GPT 4's Task
5B stayed at Phase 0 (read-only, no service.py edits) until this hold
lifts, then re-reads service.py before touching it.
**Verdict:** both defects corrected and verified live on SQLite AND
PostgreSQL. This is a correction report on this implementation only —
NOT an independent qualification verdict; merge + freeze + full
re-qualification still owed before any Mac deployment.

## 0. Baseline reproduction (before any fix)

Isolated copy `~/workspace/eri_data_collection/task8b-fix/`
(PROVENANCE.md; copied from dev/ ~11:06 UTC, byte-identical on the
restoration path: service.py md5 3391b9cf… at the Task 5 state —
5B had NOT edited it — relationships.py untouched since 06:40 UTC).
Task 8 live probe (`/tmp/restore_t8b_probe.py`, the Task 8 script
re-pointed at this copy) on disposable DBs:

- SQLite: 32 passed / 2 failed (exit 1). PostgreSQL 16 (disposable
  `task8b_verify` DB + role, dropped after): 32 passed / 2 failed.
  The 2 failures were exactly Defect 1 (rescan #3: v1 superseded, no
  active row; rescan #4: v2 active again) and Defect 2 (concurrent
  restores: restored audit rows 2 → 4 for one restoration).

Count correction: the Task 8 report says "34/36 checks pass", but the
probe script contains exactly 34 `check()` calls (verified by AST
count), and Task 8's own logs show 32 PASS + 2 FAIL = 34. The "36"
was a miscount in that report. The corrected denominator is 34; the
updated probe below has 35 (one pin added, §3).

## 1. Defect 1 (medium) — a restored link did not survive the next rescan

**Root cause** (`backend/app/data_collection/service.py`,
`_run_sbom_scan_inner` completion; order: write → restore →
supersede). The restore writes the new row vK with `evidence_id` =
the restoring scan. The write step never refreshes that row's
provenance on later rescans: the scan's edges carry version 0, the
restored row lives under version K, and `write_relationships` skips
the invalidated v0 key — so its B8 refresh never touches vK. The
next rescan's completion then supersedes all active edges evidenced
by prior scans, matched by `evidence_id` — and vK's evidence is now
a prior scan. The link flickered: live after the restoring rescan,
dead after the next, live again only when a further rescan
re-restored it at vK+1, growing a version per rescan with no evidence
change.

**Fix** (approved design: B8 provenance refresh in the
scan-completion path, BEFORE the supersede step; the alternative —
excluding rows with an invalidated ancestor from the supersede step
— was explicitly NOT approved, because a restored link whose
evidence stops being verified would then never be superseded and
would linger active forever):
- New helper `_refresh_restored_edge_provenance` in service.py. For
  each AFFECTS edge this scan re-verified, if an invalidated row
  exists for the key and an active row exists, refresh the active
  row's provenance to this scan — `evidence_id` / `evidence_kind` /
  `producer` / `producer_ref` / `last_verified_at` / `verified_by` /
  `updated_at`, plus `stale_after_seconds` and `detail` (the same
  field set as the B8 refresh in `write_relationships`). Owner-gated
  exactly like the restore (non-owner refreshes nothing). A scan
  that stops verifying the link never calls it (the edge is absent
  from its findings), so the row keeps the last verifying scan's
  evidence and is superseded correctly.
- Call site: immediately after the `restore_invalidated_edges` call
  in `_run_sbom_scan_inner`, before the supersede step. Same
  post-write bookkeeping treatment as the restore: a failure is
  logged, never fails the scan.

**Before / after (live, both engines):** rescan #3 left v1
superseded with no active row; after the fix v1 stays active with
its evidence refreshed to the latest scan, no new version, no extra
audit row (T8 probe §5, both engines).

## 2. Defect 2 (minor) — concurrent restores wrote duplicate audit rows

**Root cause** (`backend/app/relationships.py`,
`restore_invalidated_edges`, restore function ONLY): check-then-act
per edge — both callers pass the "no active row" pre-select before
either commits, then the upsert (which always reports a write) is
followed by an unconditional `relationship.restored` audit row. Two
audit rows for one restoration; the active set stayed correct
(exactly one row — the unique key + upsert held).

**Fix** (GPT 2's decision: plain-INSERT + IntegrityError — NOT the
process-wide lock, NOT a conditional audit on the upsert return):
- A threading lock cannot serialize across independent processes,
  and the brief requires concurrency via independent processes.
- The upsert's rowcount is 1 whether it inserted or updated, on
  both dialects — there is no reliable "actually new" signal.
- What serializes across threads AND processes on both engines is
  the database itself. GPT 2 verified the real DB-level
  `UniqueConstraint uq_domain_relationship` on exactly
  (workspace_id, source_type, source_id, source_version, rel_type,
  target_type, target_id) in database.py:543.
- So the restore now does a direct Core INSERT of the new-version
  row (exactly the values the upsert used to set — same provenance,
  same B8 field set; the row is new, so there is nothing to
  refresh), inside a per-edge savepoint (`db.begin_nested()`), and
  catches `IntegrityError` narrowly — unique violation only, via
  new helper `_is_unique_violation` (Postgres SQLSTATE 23505 via
  `pgcode`/`sqlstate`/message; SQLite "UNIQUE constraint failed") —
  as "another restorer won", skipping the audit row for that edge.
  Any other IntegrityError (FK, NOT NULL, check) is re-raised.
  Endpoint resolution and the evidence-existence check mirror
  `write_relationships`, so the insert path accepts nothing the
  writer would have rejected. `write_relationships`, its upsert, and
  the invalidation logic are untouched.
- Audit-shape note: a restore no longer emits a
  `relationship.written` audit row (that row was `write_relationships`'
  own bookkeeping for the upsert call). The restoration is fully
  accounted for by the `relationship.restored` row. Nothing pins a
  `relationship.written` count for restores (the only such pin is
  the NF3 TOCTOU test, which exercises `write_relationships`
  itself); the 81-test batch below confirms no regression.

**Before / after (live, both engines):** concurrent restores wrote
2 new audit rows (2 → 4); after the fix exactly 1 new row (2 → 2
in the T8 probe's terms: "restored audit rows after concurrent
probe: 2 (before: 1)"), exactly one active row, no thread errors.

## 3. Relationship counts across five consecutive rescans

Extended live probe (`/tmp/restore_t8b_extended.py`, isolated copy,
both engines) — pinned advisory GHSA-9hjg-9r4m-mvj7 → requests
2.28.0. After the initial worker-driven restoration (v0 invalidated,
v1 active, restored count 1), five consecutive rescans with
unchanged supporting evidence, one row-count check after EACH:

| after | rows (version, status, evidence, reason) | restored audit rows |
|---|---|---|
| rescan 1/5 | (0, invalidated, scan1, g2), (1, active, scan3, –) | 1 |
| rescan 2/5 | (0, invalidated, scan1, g2), (1, active, scan4, –) | 1 |
| rescan 3/5 | (0, invalidated, scan1, g2), (1, active, scan5, –) | 1 |
| rescan 4/5 | (0, invalidated, scan1, g2), (1, active, scan6, –) | 1 |
| rescan 5/5 | (0, invalidated, scan1, g2), (1, active, scan7, –) | 1 |

SQLite final rows after rescan 5/5:
`(0, 'invalidated', '92f7f08f-…', 'g2_requalification'), (1, 'active', 'af301c39-…', None)`
— same shape on Postgres. No new version, no extra audit row, exactly
one active row at every step; the active row's `producer_ref` and
`evidence_kind` track the latest scan.

**Rescan with genuinely removed evidence:** v1 superseded
(`superseded_by_new_scan`), no active row, restored count still 1.

**Restoration after evidence returns:** the link comes back as a
NEW v2 row with one new restoration audit row (count 1 → 2):
`(0, invalidated, scan1, g2), (1, superseded, scan7, superseded_by_new_scan), (2, active, scan9, –)`.
This is the correct post-fix semantics, not a third defect: the
write addresses the v0 key (invalidated, so skipped), and the
superseded v1 row lives under a different key the writer never
touches — so the link returns through the same versioned-restoration
path as the first restoration. It is a genuine second restoration
(the link was dead after a justified supersede and came back on
fresh evidence), so a second audit row is correct: one row per
actual restoration. Version growth here tracks genuine evidence
changes (remove/return), not rescans — the flicker defect was
growth with NO evidence change.
Audit-precision note: the second restoration's audit row names the
invalidated v0 ancestor (old 0 → new 2, reason
`g2_requalification`), not the superseded v1 intermediate. The
counts are exact; the row is accurate about the invalidated
ancestor, but a reader cannot see from that row alone that v1 was
the immediately preceding dead row.

## 4. Exact test results

Live probes (isolated copy `task8b-fix/`, disposable DBs):
- Task 8 probe, updated expectation (§0 + §1: the rescan-#3 check
  now expects v1 active with evidence == the latest scan — the old
  expectation pinned the pre-fix evidence value — plus one added pin
  that the refresh writes no restoration audit row; 35 checks):
  **SQLite 35/35 passed, exit 0; PostgreSQL 16.15 35/35 passed,
  exit 0.** Logs `/tmp/t8b_sqlite_fixed2.log`,
  `/tmp/t8b_pg_fixed.log`. (Pre-fix baseline on the same probe:
  32/34 on both engines; logs `/tmp/t8b_sqlite_baseline.log`,
  `/tmp/t8b_pg_baseline.log`.)
- Extended 8B probe (five rescans, removed evidence, evidence
  returns, independent-process concurrency, twin/impact, restart
  persistence; 34 checks): **SQLite 34/34 passed, exit 0;
  PostgreSQL 16.15 34/34 passed, exit 0.** Logs
  `/tmp/t8b_ext_sqlite.log`, `/tmp/t8b_ext_pg.log`. Twin 6 nodes /
  1 edge on both engines; impact lists the restored edge fresh and
  v0 invalidated; after app + worker restart the rows and audit
  history are identical, exactly one active edge, restarted worker
  finds nothing left to run.
- Independent-process concurrency (both probes, both engines):
  exactly one process reports a restoration, exactly one active row,
  exactly one new `relationship.restored` row, no errors.

Pytest (dev/, SQLite):
- New file `backend/tests/test_8b_restoration_corrections.py`:
  **5 passed** (five rescans; removed evidence; evidence returns;
  concurrent threads; concurrent processes), run twice — 5 passed
  in 44.14s, then 5 passed in 34.00s. One benign
  DeprecationWarning under pytest: fork() from the multi-threaded
  pytest process in the process test (the same scenario runs
  standalone in the live probes without it).
- 81-test restoration regression batch (same six files as Task 8):
  **81 passed / 0 failed in 519.58s.**

## 5. Changed files (dev/ only — 3)

- `backend/app/data_collection/service.py` — Defect 1 only: new
  helper `_refresh_restored_edge_provenance` + its call in
  `_run_sbom_scan_inner` before the supersede step. The NF1
  reassessment / dedup logic is untouched (Task 5 RLock, triple
  helper, `already_completed` all present and unmodified); 5B had
  not edited the file when the fix landed.
- `backend/app/relationships.py` — Defect 2 only, inside
  `restore_invalidated_edges` + new private helper
  `_is_unique_violation` (used only by the restore) + the
  `IntegrityError` import. `write_relationships`, its upsert, and
  the invalidation logic are untouched.
- `backend/tests/test_8b_restoration_corrections.py` — new file, 5
  tests. No existing test changed or weakened.
- No migration, no auth, no recovery, no UI. No frozen candidate
  or Mac file touched.

## 6. Remaining limitations

- The pytest regression batch ran on SQLite only; the Postgres leg
  ran the live probes (35/35 + 34/34). A Postgres pytest leg
  belongs to re-qualification, as Task 8 recorded.
- The process test emits a fork DeprecationWarning under pytest
  (benign; standalone live probes are clean).
- The second restoration's audit row names the invalidated v0
  ancestor, not the superseded v1 intermediate (§3 note).
- Docker-dependent paths remain unqualified in this VM; Mac-side
  verification still owed.
- No independent qualification verdict — merge + freeze + full
  qualification still owed before any Mac deployment. dev/ now
  diverges further from frozen qual-final3; the next freeze must be
  a new directory with a new manifest + full re-qualification.
