# Task 8 — Independent verification of invalidated relationship restoration

**Date:** 2026-12-01 ~16:31 IST · **Track:** GPT 1 (security / independent verification)
**Scope:** verification only — NO file in dev/ was changed. Isolated copy
`~/workspace/eri_data_collection/task8-verify/` (provenance in that
directory's PROVENANCE.md: copied ~10:50 UTC, byte-identical to dev/ on
all seven restoration-path files at 10:58 UTC, including GPT 4's Task 5
fixes in service.py; GPT 2 independently confirmed the service.py md5).
Disposable databases only. Mac and frozen candidates untouched.
**Hold:** notice sent to GPT 2 before starting; no hold needed for this
phase (nothing in dev/ touched). A hold is requested below for the
correction of the two confirmed defects — nothing is fixed yet.

## What was verified (live, not read)

Live script `/tmp/restore_t8_verify.py` against the isolated copy,
run on SQLite (disposable file DB) and on PostgreSQL 16 (disposable
`task8_verify` DB + role, created for the leg and dropped after):
creation → g2-requalification invalidation → unauthorized attempts →
authorized worker-driven restoration → repeated rescans → concurrent
restoration → twin/impact accuracy → persistence across app + worker
restarts. Both engines: **34/36 checks pass; the 2 failures are the
two confirmed defects below** (identical on both engines).
Logs: `/tmp/t8_sqlite_run.log`, `/tmp/t8_pg_run.log`.

## Verified healthy

- **One-way invalidation holds:** the invalidated v0 row keeps its
  status, `invalidated_at`/`invalidated_by` and reason
  (`g2_requalification`); an identical `write_relationships` re-write
  of the v0 key returns `[]` and changes nothing; no active AFFECTS
  edge exists while invalidated; the invalidated edge is listed with
  its reason.
- **Unauthorized restoration is refused twice over:** a collaborator
  rescan is 403 with exactly one `authz.denied` row and creates no
  scan or job, leaving the edge invalidated; a graph-layer restore
  with a collaborator actor restores nothing and writes exactly one
  `relationship.restore.refused` audit row.
- **Authorized worker-driven restoration works:** an owner rescan
  (201) drained through the REAL worker (not a direct function call)
  restores the link as a NEW v1 row — v0 preserved as history, exactly
  one active AFFECTS edge at v1 from the new scan, one
  `relationship.restored` audit row (old 0 → new 1, old reason kept).
  The worker-driven rescan uses the real OSV fetcher and finds 8
  findings for requests 2.28.0 (the setup helper's mocked run finds 1).
- **No duplicate active relationships:** concurrent graph-layer
  restores (two threads, separate sessions) yield exactly one active
  row; concurrent API rescans (two owner rescans at once, then drain)
  also yield exactly one active row; the unique key + upsert hold.
- **Twin / impact accuracy at the restored state:** the impact query
  lists the restored edge as fresh and still lists the invalidated
  v0 edge labelled `invalidated` (B6); the Digital Twin returns 200
  (6 nodes, 1 edge) after restoration.
- **Restart persistence:** after reopening the same database with a
  fresh app + fresh worker, the relationship rows and the restoration
  audit history are identical, exactly one active AFFECTS edge
  remains, and the restarted worker finds nothing left to run.

## Regression batch (isolated copy, SQLite)

**81 passed / 0 failed (300s)** — log `/tmp/t8_regressions.log`:
`test_worker_b_nf1_nf3_nf4_restoration.py`,
`test_step2a_invalidation_requalify.py`,
`test_step2a_relationships.py`, `test_4c_scan_authorization.py`,
`test_4d2_reassessment_authorization.py`,
`test_nf2_nf5_delete_inventory.py`.

## Defect 1 (medium, confirmed on both engines) — a restored link does not survive the next rescan

Observed chain (pinned advisory GHSA-9hjg-9r4m-mvj7 → requests 2.28.0):

| after | rows |
|---|---|
| owner rescan (scan2) + drain | v0 invalidated, v1 **active** (evidence scan2) |
| rescan #3 + drain | v0 invalidated, v1 **superseded** (`superseded_by_new_scan`) — **no active row** |
| rescan #4 + drain | v0 invalidated, v1 superseded, v2 **active** (evidence scan4) |

Mechanism (`backend/app/data_collection/service.py`, `_run_sbom_scan`
completion): the restore writes the new row vK with
`evidence_id` = the restoring scan. The write step never refreshes
that row's provenance on later rescans — the v0 key is
skipped-invalidated, so the B8 provenance refresh (which updates the
row matching the written key) never touches the restored vK row. The
next rescan's completion then supersedes all active edges evidenced
by prior scans, matched by `evidence_id` — and the restored row's
evidence is now a prior scan. So the restored link flickers: live
after the rescan that restores it, dead after the next rescan, live
again only when a further rescan re-restores it at vK+1, growing a
new version per rescan although the underlying evidence never
changed. While dead, the impact query shows the link as superseded
and no active edge exists — the Twin / impact accuracy requirement
is not preserved across rescans.

Why the existing tests never caught it:
`test_s5a_g2_requalify_rescan_restores_link` does exactly ONE rescan
and asserts v1 active; the NF4 test does two rescans but checks only
HAS_SCAN edges (whose v0 rows DO get their provenance refreshed by
the write, so they survive the supersede step).

Proposed fix (for GPT 2's hold decision, not yet applied): in the
scan-completion path, when a rescan re-verifies an edge whose v0 is
invalidated but a restored vK row is active, refresh vK's
`evidence_id` / `producer_ref` / verified fields to the current scan
— the same B8 provenance-refresh pattern the write already applies
to the row it writes. The supersede step then leaves the restored
row alone (its evidence is the current scan), and a later scan that
stops verifying the link still supersedes it correctly (its evidence
stays at the last verifying scan). Alternative: exclude rows with an
invalidated ancestor at a lower version from the supersede step.
Either fix needs a new regression test doing TWO rescans after a
restoration and asserting the restored row stays active.

## Defect 2 (minor, confirmed on both engines) — concurrent restores write duplicate audit rows

Two simultaneous graph-layer restores of the same invalidated link
produce exactly one active row (correct) but TWO
`relationship.restored` audit rows for the same restoration
(count 2 → 4 in the probe; both rows name old 0 → new 3). Cause: the
check-then-act race in `restore_invalidated_edges` — both threads
pass the "no active row" check before either commits, and each
audits unconditionally after its write succeeds. The audit log
overstates the event. Same class of race as GPT 4's Task 5 Defect 2
(concurrent refresh → 2 reassessment jobs), which was fixed with a
process-wide lock around the dedup check + insert + commit; the
restore path could follow that pattern, or the audit write could be
made conditional on the row actually being new. Needs a design
decision with GPT 2 — not applied here.

## Relationship counts (SQLite leg, final state)

v0 invalidated (evidence scan1, `g2_requalification`), v1 superseded,
v2 invalidated (`t8_concurrent_setup`), v3 superseded, v4 active
(evidence = the second concurrent API rescan). Audit totals at the
end: `relationship.restored` 4, `relationship.restore.refused` 1,
`authz.denied` 1 (collaborator rescan). Exactly one active AFFECTS
edge for the pinned advisory at every stable point except the
Defect-1 window (after rescan #3: zero active rows).

## Changed files

- dev/: NONE. Verification only.
- New: `dev/acceptance/task-8-restoration-verification.md` (this report).
- New: `task8-verify/PROVENANCE.md` (copy provenance note).
- The isolated copy `task8-verify/` is scratch only — not a
  candidate, not a freeze, nothing in it is merged or ported.
- Live scripts (scratch, /tmp): `/tmp/restore_t8_verify.py`.

## Remaining limitations

- The two defects above are confirmed, NOT fixed — correction awaits
  GPT 2's explicit hold + ownership confirmation.
- The pytest regression batch ran on SQLite only; the Postgres leg
  ran the live script (34/36, same two defects). A Postgres pytest
  leg belongs to re-qualification.
- The concurrent graph-layer probe used the same evidence_id for
  both threads; the concurrent API-rescan probe used different scans
  (the realistic case) and also produced exactly one active row.
- Docker-dependent paths remain unqualified in this VM; Mac-side
  verification still owed.
- No independent qualification verdict — merge + freeze + full
  qualification still owed before any Mac deployment.
