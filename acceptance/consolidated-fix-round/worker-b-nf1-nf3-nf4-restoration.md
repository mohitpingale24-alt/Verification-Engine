# Worker B — NF1 / NF3 / NF4 / §5a restoration (consolidated fix round)

**Worker:** B. **Date:** 2026-12-01. **Scope:** `backend/app/data_collection/service.py`
and `backend/app/relationships.py` (+ their tests) in `dev/` only (head 0014).
No frozen tree touched, no Mac writes, no migration, no `main.py` edit.
No acceptance is declared here.

## Summary

| Item | Status |
|---|---|
| NF1 (Medium) — B7 silent-skip for pre-flagged analyses | **FIXED** |
| NF3 (Low) — B5 TOCTOU resurrection window + stale identity-map reads | **FIXED** (guard + re-check + fresh-session rule documented) |
| NF4 (Low) — prior scans' HAS_SCAN edges stay active after rescan | **FIXED** (HAS_SCAN added to the supersede set) |
| §5a — invalidated-edge restoration path (required condition) | **FIXED** (versioned restoration, no schema change) |

## 1. NF1 — B7 silent-skip (Medium) — FIXED

**Review defect:** in the common production sequence a scan completes *with*
findings (flagging the dependent analysis stale, queueing nothing — scan
completion never queues), and a later refresh then found nothing *newly*
flagged (`_mark_flagged_analyses_stale` skips an analysis already flagged for
the same run id), so the refresh queued **zero** reassessment jobs and wrote
**zero** `advisory.refresh.reassessments` audit rows.

**Fix — `backend/app/data_collection/service.py`, `_propagate_refreshed_findings`
(~:843–1027), new helper `_already_flagged_analyses_for_scans` (:1029–1050):**

- Queueing is decoupled from the flag skip. After the fresh-flagging loop,
  the tail merges in analyses already flagged stale for one of the affected
  scans (`summary.reassessment_needed is True` and `stale_as_of_run_id` in
  the affected scan ids). Such an analysis is queued on exactly the same
  terms as a newly flagged one: one reassessment per analysis, only when it
  has no queued/running reassessment (`_existing_reassessment_job_id`), in
  deterministic sorted-id order, within the 50-job cap.
- The already-flagged snapshot is taken **before** the fresh-flagging loop:
  after flagging, a newly flagged analysis is indistinguishable in its
  summary from one flagged at scan completion.
- The `advisory.refresh.reassessments` audit row is now written whenever
  findings reached an affected scan (`if affected_scans:` instead of
  `if flagged_by_analysis:`), even when nothing was queued, with the reason
  recorded: new keys `already_flagged` (analyses flagged at scan completion)
  and `reason_nothing_queued` ("already has a queued/running reassessment
  job", "no dependent analysis is flagged stale", queue-full, or
  unavailable). All pre-existing audit keys are unchanged.

**Design decision — queue in the `_propagate` tail, NOT at scan completion.**
The alternative (queue at scan completion when flagging) was rejected on
evidence: scan completion is a pure flagging step with no job-admission
interaction, and the refresh is the event that confirms the advisory is
still live. Keeping the single queueing site in this tail preserves that
boundary and leaves the scan path untouched.

**Tests** (`backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py`):
- `test_nf1_preflagged_analysis_gets_reassessment_on_refresh` (:74) —
  live path: scan with 1 finding → analysis flagged, 0 jobs → vuln-intel
  refresh of the same advisory → exactly 1 reassessment job, audit
  `queued == already_flagged == [analysis_id]`; second refresh → 2 jobs
  total (one for the fresh analysis created by draining the first), still
  exactly 1 for the original analysis.
- `test_nf1_audit_written_when_nothing_new_queued` (:125) — direct
  `_propagate` call with a reassessment already queued: 0 new jobs, but
  the audit row exists with `queued == []`,
  `already_queued == already_flagged == [analysis_id]` and a non-empty
  `reason_nothing_queued`.
- Prior B7 controls still pass: 76 advisories → 1 job (live test) and the
  cap test (49/50 → 1 queued, total exactly 50) — see verification below.

## 2. NF3 — B5 TOCTOU + stale identity-map reads (Low) — FIXED

**Review defect:** a writer pre-selects a row as active, a concurrent
invalidation lands, then the writer's upsert resurrects the row (the
`set_` unconditionally clears the invalidation and sets `active`).
Separately, `expire_on_commit=False` means code reading a row in the same
session after `write_relationships` sees pre-upsert state.

**Fix — `backend/app/relationships.py`, `write_relationships`:**

- Upsert guard (:477): `where=(DomainRelationship.__table__.c.status !=
  "invalidated")` on the `on_conflict_do_update`. A row invalidated after
  the pre-select makes the upsert a no-op instead of a resurrection.
  **Keyword spelling:** the review says `where_`, but this SQLAlchemy
  version (2.1.9) rejects `where_` (`TypeError: unexpected keyword
  argument`) — the parameter is `where`. Verified by probe (see below).
- Rowcount re-check (:479–493): when the upsert touches an existing row
  with `result.rowcount == 0`, the stored status is re-read with a Core
  scalar select (NOT the identity-mapped `existing` instance, which still
  reports pre-upsert state) and, if `invalidated`, the edge is counted as
  `skipped_invalidated` and not written.
- Fresh-session rule documented in the `write_relationships` docstring
  (:345–370) and in this file: never assert on a row in the same session
  that ran `write_relationships` — verify in a fresh session (or
  `db.expire()` / `db.refresh()` first).

**Probe evidence (before the fix, `/tmp/nf3_probe2.py`, `/tmp/nf3_probe3.py`,
run against the real `DomainRelationship` table):**

- `where=` guard compiles on **both** dialects (SQLite SQL and PostgreSQL
  SQL printed; PG compile of a SQLite-built statement is not valid, so the
  PG statement was built with `pg_insert` separately).
- SQLite execution: guarded upsert on an invalidated row → rowcount 0,
  status stays `invalidated`, evidence/reason untouched; same upsert on an
  active row → rowcount 1, evidence refreshed; fresh insert → rowcount 1;
  identical-value re-write of an active row → rowcount 1; superseded →
  active upsert → rowcount 1. So rowcount 0 reliably means "guard fired",
  never a legitimate re-verification.
- Live PostgreSQL execution of the guard was **not** possible in this VM
  (no live PG leg in this worker's scope); the PG statement shape is
  compile-verified only — the re-qualification track's Postgres leg is the
  place to confirm it live.

**Test** — `test_nf3_concurrent_invalidation_cannot_resurrect` (:157):
deterministically reproduces the race by patching `Session.execute` so a
concurrent invalidation (separate session, committed) lands after the
pre-select and before the upsert. Asserts the re-write returns `[]`, the
audit records `skipped_invalidated == 1`, and a fresh session still sees
`invalidated` / `g2_requalification` / original `evidence_id`.

## 3. NF4 — prior scans' HAS_SCAN edges stay active (Low) — FIXED

**Review defect:** the rescan-completion supersede step matched only
`CONTAINS` / `AFFECTS`, so several active `release → HAS_SCAN → scan`
edges accumulated for one release.

**Decision — fix, not document.** Evidence: `flag_analyses_for_scan`
queries HAS_SCAN by specific scan id, so the accumulation did not mislead
flagging, but impact queries listed multiple scans for one release and the
supersede semantics for CONTAINS/AFFECTS already establish that a rescan
retires the prior scan's edges. HAS_SCAN edges carry
`evidence_id ==` their scan id, so the existing evidence-matched step
covers them with no other change; the rescan's own edge (new scan id) is
spared, exactly like its CONTAINS/AFFECTS edges.

**Fix — `service.py` :1521:** supersede tuple `("CONTAINS", "AFFECTS")` →
`("CONTAINS", "AFFECTS", "HAS_SCAN")`; comment at :1430–1434 updated.

**Test** — `test_nf4_rescan_supersedes_prior_has_scan` (:239): scan +
rescan on the same release-linked target → exactly 2 HAS_SCAN edges,
`{scan1: "superseded", scan2: "active"}`, prior row reason
`superseded_by_new_scan`.

## 4. §5a — invalidated-edge restoration path (required condition) — FIXED

**Review judgment:** terminal invalidation as-shipped is not acceptable:
g2 requalification invalidates a scan's edges, then a rescan with the fixed
correlator re-verifies the same advisory→component link, and the re-write
is silently skipped — the graph permanently shows a true link as
invalidated. **No migration was required** (confirmed by implementation):
the unique key already includes `source_version`, so the link is re-created
under a bumped `source_version` — a NEW row/key, not a resurrection.

**Mechanism — `backend/app/relationships.py`, `restore_invalidated_edges`
(:502–582), wired into scan completion in `service.py` (:1485–1512):**

- For each edge the rescan genuinely re-verified (its own AFFECTS edges,
  built only from this scan's findings matched to same-scan components):
  if an invalidated row exists for the key at any `source_version` and no
  active row exists at any version, create a new row at
  `max(existing versions) + 1` via `write_relationships`. The invalidated
  row is untouched (status, `invalidated_at`/`invalidated_by`, reason,
  evidence preserved as history). Audit `relationship.restored` records
  edge, old row id, old/new versions, old invalidation reason, actor,
  reason. A plain `write_relationships` re-write of an invalidated key
  still returns `[]` (B5 test still passes; also pinned in the §5a test).
- **Owner gate (fail-closed):** `actor` must be the workspace owner
  (`Workspace.admin_id`); a missing actor or reason raises
  `RelationshipError`; a non-owner actor restores nothing and the refusal
  is audited as `relationship.restore.refused` (with the candidate edges)
  — the call never raises into the scan, so a collaborator rescan still
  records its findings. Route-level gating of who may trigger a rescan
  belongs to the rescan endpoint (Worker C / NF2 scope); this is the
  graph-mutation gate.
- **Scope:** only AFFECTS edges are passed to restore. CONTAINS / HAS_SCAN
  keys embed the scan id, so a rescan never re-verifies the same key for
  them. Advisory-refresh propagation deliberately does **not** restore: a
  refresh is cache-derived, weaker evidence than a fresh scan; the owner
  rescan is the restoration trigger.
- **Failure isolation:** the restore call in scan completion is wrapped so
  a restoration failure (e.g. missing actor) is logged and never turns a
  completed scan into a failed one — same principle as the post-commit
  flagging step. It runs before the prior-scan supersede step; the restored
  row carries the new scan's `evidence_id`, so the supersede step (matched
  by prior scan ids) spares it.

**Tests** (`test_worker_b_nf1_nf3_nf4_restoration.py`):
- `test_s5a_g2_requalify_rescan_restores_link` (:282): S1 scan (1 finding)
  → `requalify_osv_scans` invalidates its AFFECTS edge → owner rescan →
  2 rows: v0 `invalidated` (evidence S1, reason preserved) + v1 `active`
  (evidence S2, `source_version == 1`); exactly 1 active AFFECTS via the
  API; `relationship.restored` audit with old/new versions 0/1; identical
  re-write of the v0 key still returns `[]` and leaves 2 rows.
- `test_s5a_collaborator_rescan_does_not_restore` (:340): collaborator
  rescan (created + run as collaborator) → still 1 row, v0 invalidated,
  `relationship.restore.refused` audited; later owner rescan restores v1
  (evidence S3), proving the refusal was the gate, not a broken path.

## Files changed

| File | Change |
|---|---|
| `backend/app/data_collection/service.py` | NF1 tail + `_already_flagged_analyses_for_scans` (:843–1050); NF4 supersede set (:1521) + comment (:1430–1434); §5a restore wiring at scan completion (:1485–1512); imports: `Workspace`, `restore_invalidated_edges` |
| `backend/app/relationships.py` | NF3 `where=` guard + rowcount re-check (:465–493), docstring TOCTOU guard + fresh-session rule (:345–370); `restore_invalidated_edges` (:502–582); import `Workspace` |
| `backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py` | **New file**, 6 tests (NF1 ×2, NF3 ×1, NF4 ×1, §5a ×2) |

No other production file touched. No migration. `main.py` untouched.

## Verification

All runs from `dev/`, `PYTHONPATH=/home/hatch/.local/lib/python3.12/site-packages`,
`TMPDIR=/var/tmp/qual-suite` (chmod 0755), `-p no:cacheprovider`:

| Run | Command (short) | Result |
|---|---|---|
| New tests | `pytest backend/tests/test_worker_b_nf1_nf3_nf4_restoration.py -q` | **6 passed** (17.90 s) |
| Step 2a files + G2 | `pytest backend/tests/test_step2a_relationships.py backend/tests/test_step2a_invalidation_requalify.py backend/tests/test_data_collection_g2_osv_correctness.py -q` | **73 passed, 1 skipped** (live-OSV skip, pre-existing) in 141.71 s |
| B7 controls + NF1 + G3 neighbour | `pytest …::test_b7_advisory_refresh_queues_one_reassessment_per_analysis …::test_b7_propagate_respects_queue_cap_and_stays_pending …NF1 ×2 backend/tests/test_data_collection_g3_reassessment.py -q` | **11 passed** (24.48 s) |
| NF3 probes | `/tmp/nf3_probe2.py`, `/tmp/nf3_probe3.py` (real table, SQLite exec + PG compile) | all assertions passed (see §2) |

One failure occurred during development and was a **test** bug, not
production: the first NF1 live test read `Job.params` after its session
closed (`DetachedInstanceError`) — the same deferred-load trap the NF3
fresh-session rule documents. Fixed by materializing params inside the
session in the test helper; no production code changed for it.

Full backend suite NOT run (out of scope for this worker; the
re-qualification track runs it).

## Still open / notes for the coordinator

- **NF3 live-Postgres leg:** the `where=` guard is compile-verified for
  PostgreSQL but executed only on SQLite here. The re-qualification
  track's Postgres leg should confirm the guarded upsert live (and that
  `rowcount == 0` is reported the same way by psycopg). If psycopg ever
  reported rowcount differently for the guarded no-op, the fallback is the
  stored-status re-check already in the code — but that path is currently
  only exercised on SQLite.
- **§5a route-level gating:** the restore gate checks the actor of the
  scan run (workspace owner). Who may *trigger* a rescan at the HTTP layer
  is the rescan endpoint's gate (Worker C / NF2 scope) — if that endpoint
  stays collaborator-operable for unlinked scans, a collaborator rescan
  still records findings but cannot restore invalidated links, by design.
- **Advisory-refresh restoration is intentionally not wired** (§4 above):
  a refresh re-verifying an invalidated AFFECTS edge still skips it
  (`skipped_invalidated` in the audit detail). If the coordinator wants
  refresh-triggered restoration too, it should be a separate decision —
  the evidence bar for restoration is a fresh scan, not a cache refresh.
- **Pre-existing B7 audit wart (not changed):** when `queue_reassessment`
  returns an *existing* (succeeded) job id for an identical triple, the
  tail counts that analysis in `queued` even though no new job was
  created. It does not affect job counts (verified by the tests above),
  only the audit list's wording on repeat refreshes. Left as-is to keep
  this round minimal; flagging it here rather than silently fixing it.
