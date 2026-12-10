# P8 implementation note (Sun Burn, 2026-12-07, VM only, no Mac touch)

Design: `~/workspace/v4-work/p8-monitoring/p8-design.md` (1,014 lines,
amended — see below). Work dir: `~/workspace/v4-work/p8-monitoring/`.
Verify tree: `verify-tree/` (dev-v4 hardlink + Mac-current files overlaid;
the Mac files were read via device upload, never edited in place).
Deliverables: `impl/` (new files whole; edited files as unified patches
against the Mac base files in `mac-current/`).

## 0. Design amendment (done FIRST, before any code)

Addendum 326 verification: §6.3 and §12 misstated R1. Verified from
the Mac's `backend/app/engine/recoverability.py` (md5 `8c4859fe…`):
`_minimum_cost_killing_set` takes a `deadline`, computes
`timeout_ms = int((deadline - monotonic()) * 1000)`, calls
`optimizer.set(timeout=timeout_ms)`, and falls back to bounded
enumeration when the deadline passes or the optimum is unproven.
The P4 audit's R1 ("no solver timeout") described the old dev-v4
engine (md5 `c7039b3f…`), whose function has no `optimizer.set(timeout=...)`.
What is true now: the guard exists and is **unpinned** (security review
V-1 — "timeout landed but unpinned"). §6.3 and §12 are corrected in the
design file (Amendment 1, with the evidence), and the extended
fingerprint table pins `_minimum_cost_killing_set`, which is what makes
the guard visible to change detection. Nobody should now "fix" a hole
that is already closed.

## 1. What was built

| File | Change |
|---|---|
| `backend/validation/refinement_scope.py` | Extended SEMANTICS table (P4 §A.1, corrected — see §2) + call-closure checker + `extended_refinement_fingerprint` / `extended_refinement_review_scope`. Original 5-file table + pin untouched. |
| `backend/validation/test_refinement_scope.py` | Original 2 tests unchanged + 5 new tests (candidate pin, unreviewed-until-T1, comment-only/R1-guard trip, bounds-trip, closure). |
| `backend/validation/manifests.py` (new) | Manifest build / validate / check (`current` / `stale` / `unknown`; `deleted` is stale, unreadable is unknown). |
| `backend/app/change_detection.py` (new) | `detect_changes` over S1–S6 snapshots; ordering + timestamp-only noise reported, never invalidating; missing baseline → unboundable. |
| `backend/app/requalification.py` (new) | Plan (`requalify`), reverse index + closure, §4 preservation check, trigger mapping, run-row shaping, `current_results` (ruling 3 reader), `notification_for`, worker execution (`run_p8_requalification`, `fetch_current_hashes`, `fetch_rerun_inputs`, `execute_rerun`). |
| `backend/app/worker.py.patch` | One new branch: `p8_requalification` (18-char kind, fits String(20)). Thin dispatcher; never queues another p8 job. |
| `backend/app/database.py.patch` | New model `P8RequalificationRun` (15 columns, 3 CHECKs). No existing model touched. |
| `backend/migrations/versions/0025_p8_requalification_runs.py` (new) | `revision 0025`, `down_revision 0024` (renumbered from 0024 after Addendum 337 — P6 takes 0024); creates exactly one table; downgrade drops only it. |
| `backend/app/main.py.patch` | Two read-only routes: `GET /api/v4/requalification/history/{result_id}` + `GET /api/v4/requalification/runs` (trigger/state filters, 500 cap). Same role gate as the graph routes. |
| `backend/tests/test_p8_change_detection.py` (new) | Group A: manifests + detector + noise. |
| `backend/tests/test_p8_requalification.py` (new) | Groups B + C: invalidation/preservation + jobs/audit/history. |
| `backend/tests/test_p8_soundness.py` (new) | Group D: the §8.3 experiment incl. negative control D(d). |
| `backend/tests/test_p8_history.py` (new) | Group E: history/routes/migration/model. |
| `backend/tests/test_evidence_monitoring_migration.py.patch` | Head-pin `0022` → `0025` (one line). The pin was already stale against the Mac's own 0023 head; reconciled as part of this landing. Regenerated with full 3-line context and correct counts — the first version was corrupt for `git apply` (headers claimed 7 lines per side, bodies supplied 6); the regenerated one passes `git apply --check` and applies cleanly. |
| `backend/tests/test_evidence_review_migration.py.patch` | Head-pin `0022` → `0025` (one line). Same reconciliation and regeneration. |

## 2. The extended fingerprint table (first increment)

The P4 §A.1 list as written did NOT match the Mac tree: 12 of its
57 names are METHODS, not module-level declarations
(`Model.*` in analysis.py, `RecoverabilityModel.*` in
recoverability.py). The table pins them qualified
(`Model._plan_backup`, `RecoverabilityModel._point_status`, …) —
the bare names do not exist and `_declaration` would raise.
`external_recovery_model.py` exists on the Mac (sha `9c8d8e40…`,
byte-identical to the formal copy).

Call closure converged by fixed-point iteration: 57 → 118
declarations (3 rounds), 0 violations, 0 unresolvable, 0 exclusions
used. The resolver treats a class call as `__init__` when the class
defines one explicitly, else the class declaration itself
(dataclasses: the fields ARE the constructor). First candidate pin
(computed over the Mac tree):
`6e0350519910fa9f4d8f4fd5a49849ac11136f47174e5cdb762965646591eac1`.

CORRECTED per MacBook Addendum 333 (PASS with a T1 condition —
the candidate pin is NOT approved as REVIEWED): the first table
missed two declarations the design's T3 explicitly names as
bounds that must be caught — `MAX_STATES = 4096` and
`MAX_TRANSITIONS = 32768` in `validation/recovery_properties.py`.
MacBook verified empirically that changing either did not trip
the first pin, while the R2 pin does trip on them. Both are now
in the table (that file 5 → 7 decls, total 118 → 120). The
corrected pin was recomputed independently over the Mac tree and
matches MacBook's value exactly:
`a951bc8f13957f9efb4850c121c11e7f5ca0d089db3b7a54d746d38cfcc01adf`.
Verified: changing `MAX_STATES` 4096 → 4097 trips the pin, and
changing `MAX_TRANSITIONS` 32768 → 32769 trips it to a different
value; a new test (`test_extended_bounds_changes_trip_pin`)
regression-guards both. NOT a gap (per Addendum 333): the 16
missing `RecoveryGame` methods and `Authorizer.authorize` —
changing a method body trips the pin via the pinned parent class,
so they are not added.
`REVIEWED_EXTENDED_FINGERPRINT` is now SET to the corrected pin
(`a951bc8f…`) — MacBook Addendum 337 (T1 GATE PASSED) approved it
as REVIEWED after re-running the 49 tests green, recomputing the
pin independently over a clean Mac backend tree (exact match),
verifying both bounds trips, and running a negative control
proving the bounds test genuinely guards both. A matching
fragment now reports `conditional_review`. The original 5-file
pin still matches the Mac engine exactly (`a8e60c15…`,
`conditional_review`).

## 3. The five §13 rulings, as implemented

1. **Weekly full re-run AND on every engine-commit advance.**
   An `engine:engine_commit` change returns decision `full_rerun`
   (T7). The weekly half is a scheduler concern: `run_p8_requalification`
   accepts `force_full` + `force_full_reason` (the scheduled job passes
   them); the cron itself is not created here.
2. **Index bound derived from measurement, 10,000 as the starting
   default.** `INDEX_BOUND_DEFAULT = 10_000`; exceeding it returns
   `full_rerun` (`index_bound_exceeded`). No measurement was taken
   in this increment (no production chain exists on the VM to
   measure against) — the bound is a default, not a measured value.
3. **No stale result may ever appear in a current count.**
   `current_results()` excludes latest-state `stale`/`withdrawn`;
   the history routes return every state unfiltered (history is
   never filtered, only counts are). Stale rendering is P7's
   follow-up, not this increment's.
4. **M4 invalidates enrichment only, not finding existence.**
   Tested: an S4-only drift re-runs the finding and the re-run
   still finds it `exposed`.
5. **A monitor policy edit does not invalidate the monitor's last
   verdict.** A monitor verdict whose re-run is deferred stays
   `stale` (not `requalified`) until the monitor's next run
   re-reviews it; the run row records `state_after: stale`.

## 4. What was verified (VM, overlay tree)

Full P8 suite: **49 passed** (change_detection 16, requalification
14, soundness 6, history 6, refinement_scope 7 — the seventh is
the bounds-trip test added with the Addendum 333 correction) in
~9 s; 50 with the migration-metadata check included. Re-run on
the renumbered (0025) version after Addendum 337: **50 passed**
again, and the 38 head-pin migration tests pass with pins at
0025. The renumber changed no behaviour — only the revision
number, the reviewed pin, and the pin assertions.
- The soundness experiment passes for S3 (fixed-version + edge
  invalidation, the latter flipping a verdict to withdrawn),
  S6 (fingerprint drift), and multi-family S3+S6; the no-op drift
  invalidates nothing. The negative control D(d) passes: a detector
  dropping S5 cannot produce an incremental verdict set (the run
  fails closed to `full_rerun`, `preservation_failed_without_change`),
  and silent preservation would have been wrong (exposed vs
  withdrawn).
- Migration chain 0001→0024 in 4.1 s on disposable SQLite; head
  0024; downgrade to 0023 drops only the p8 table (37 tables
  remain); re-upgrade restores it.
- Overlay fidelity (CORRECTED — an earlier draft of this note
  wrongly claimed the Mac's worker.py was byte-identical to
  dev-v4's): dev-v4's worker.py is 937 lines and carries the
  policy-synthesis functions inline; the Mac's is 699 lines
  (md5 `f07c65a2…`) with that code refactored out. database.py
  differs only in the 0023 EVIDENCE_SOURCE enum; main.py differs
  only in the known Mac increments (monitor second leg,
  external-scan handling, begin_projection_read, the two v4
  graph routes). Patches were diffed against the Mac base files
  in `mac-current/`, not dev-v4. The verify/control trees were
  rebuilt as real copies (`mac-base/`, link count 1) after the
  hardlink incident below; the two trees differ ONLY by the P8
  change set (verified by `diff -rq`).
- Regression (graph + monitors + reviews, 209 tests, same set on
  both trees): P8 tree **8 failed / 201 passed**; P8-reverted
  control **9 failed / 200 passed**. **Zero failures are unique
  to the P8 tree** — P8 caused none of them. The one
  control-only failure
  (`test_configuration_or_coverage_drift_is_never_ignored[policy]`)
  passed in the P8 run: flaky noise, not a regression either way.
- The 8 shared failures are all in `test_v4_security_graph.py`
  and are a stale-test artifact, PROVEN, not inferred: the
  overlay carried dev-v4's pre-F-A test file (782 lines, 21
  tests), which asserts `edge["provenance"]["evidence_id"] ==
  inventory_id` for EVERY edge. The Mac's schema-6 graph also
  projects COLLECTED_FROM legs whose evidence_id is the promoting
  run, so that assertion fails. The Mac's current test file
  (960 lines, 27 tests, uploaded read-only from the Mac, md5
  `ce1b658a…`) scopes the assertion to inventory-evidence edges
  (`if evidence_kind == "inventory"`, with the F-A comment) — and
  with that file in place, **27/27 pass on BOTH trees**. The
  Mac's own graph suite is green on the Mac (42 tests, commit
  5ecc15d); the overlay just had the old test file.
- First regression attempt (before the rebuild) read 27 failed /
  182 passed on both trees: the overlay then lacked the Mac's
  `relationships.py` (0023 EVIDENCE_SOURCE work), so monitor
  creation failed with `Unknown entity type:
  EVIDENCE_MONITOR/EVIDENCE_SOURCE`. Overlay gap, identical on
  both trees, fixed by overlaying the Mac's file — not a P8
  regression.
- MacBook's own A/B re-run (Addendum 333) was cleaner than mine
  and supersedes it as the regression record: P8 tree **1 failed
  / 208 passed**, control **2 failed / 207 passed**. The 8 graph
  failures did not reproduce — both trees pass the graph tests
  27/27 with the Mac's current test file (confirmed here too).
  The P8 tree's one failure is the flaky drift test
  (`test_configuration_or_coverage_drift_is_never_ignored[policy]`),
  passing 6/6 on retry on both trees. Zero P8-caused failures in
  either run.
- Migration-metadata check
  (`test_new_migration_matches_metadata_and_preserves_all_existing_data`)
  passes with the model restored: the P8 suite + that test is
  **49 passed**. An earlier failure of that test was the hardlink
  clobber (the model had been reverted out of database.py while
  migration 0024 still created the table), not a real mismatch.
- Head-pin tests (`test_evidence_monitoring_migration.py:74`,
  `test_evidence_review_migration.py:121`): **38 passed** with
  the pins updated to `0024` (both files, one line each).

## 5. Design clarifications recorded in code (not deviations)

- Manifests are computed, not stored: the manifest for a result is
  rebuilt from current inputs at check time; the record of a
  manifest is the run row that carries it (`re_run_output.manifest`).
  A result with no stored manifest is `unknown` until re-run.
- Dependency ids extend the design's list with `principal:<arn>`
  (M1 needs recovery manifests to name the cited principal),
  `ti:<source>:<key>` (M4), and `engine:<what>` (T1/T4/T7).
- A `full_rerun` decision is reported (audit + job message), not
  run inline: the complete verification is the qualification suite
  / the scheduled weekly job, not something a p8 job runs inside
  itself.
- Two `p8.result.stale` audit rows per deferred monitor verdict
  share the action name (mark-stale + completion with
  `state_after: stale`); they are distinguished by their details
  (`triggers` vs `verdict_changed`).

## 6. Still unknown / Mac-side verification needed

- The full backend regression on the Mac (the overlay ran the
  targeted set only); the alembic 0022→0023→0024 chain on the real
  Mac database (the overlay ran it on a fresh disposable SQLite
  chain); the two read-only routes against the real Mac server.
- Hardlink incident (recorded so it is not repeated): the first
  verify-tree was a `cp -al` hardlink copy of dev-v4. Copying Mac
  files over hardlinked paths mutated every tree sharing the
  inode — dev-v4's `database.py`, `relationships.py` and
  `engine/*.py` now carry the Mac's content, and the P8 edits to
  `worker.py` / `database.py` / `main.py` / `refinement_scope.py`
  were silently reverted when the control tree was built the same
  way. dev-v4 was NOT reconstructed (it is a scratch working
  copy; the authoritative sources are the Mac, `mac-current/`,
  and `impl/`). Rule: never use a hardlinked tree as a mutable
  test bed — real copies only (`cp -r`, link count 1).
- T1 DONE: MacBook Addendum 337 (T1 GATE PASSED) approved the
  corrected pin as REVIEWED; `REVIEWED_EXTENDED_FINGERPRINT` is
  set. Renumber to 0025 DONE the same day (migration
  `0025_p8_requalification_runs.py`, down_revision 0024,
  head-pin patches + tests to 0025, both patches regenerated
  with full 3-line context and verified with `git apply
  --check`); the renumbered version re-ran green (50 passed +
  38 pin tests). MacBook verifies the renumbered version before
  it lands.
- Verify-tree scaffolding (test bed ONLY, not P8 deliverables):
  P6's `0024_threat_intel_cache.py`, its `threat_intel/models.py`,
  and P6's env.py import were added to the verify-tree so the
  0023 → 0024 → 0025 chain resolves there (the P8 migration's
  down_revision is 0024). The P8 deliverables are unchanged in
  scope: the 0025 migration, the reviewed pin, the regenerated
  head-pin patches, the updated tests.
- The full backend regression on the Mac (the overlay ran the
  targeted set only); the alembic 0023 → 0024 → 0025 chain on the
  real Mac database (the overlay ran it on a fresh disposable
  SQLite chain); the two read-only routes against the real Mac
  server.
- The index bound (10,000) and the weekly cadence need measurement
  / a ruling once a production chain exists; the weekly cron is not
  created here.
- `fetch_current_hashes` covers edge / inventory / contract /
  record / scan / advisory; `file:` hashes come from the caller
  (the fingerprint machinery), and `principal:` / `ti:` / `engine:`
  readers follow the same pattern but are not wired to live
  sources in this increment (the plan functions take
  `current_hashes` as input, so the readers are separable).
- The R1 timeout fix is unpinned until the extended pin is
  reviewed (V-1) — that is the T1 ruling above, not a code gap.
