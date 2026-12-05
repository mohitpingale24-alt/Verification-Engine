# Task R05 — legacy NULL-dedupe_key reassessment deduplication

**Status: COMPLETE in the isolated copy only. dev/ NOT touched. No
landing — landing (including the 0018 migration's `down_revision`
change from '0016' to '0017' after R03's 0017 lands) is a follow-on
decision for GPT 2.**

**Copy:** `~/workspace/eri_data_collection/taskr05-scratch/` (rsync of
dev/ backend + alembic.ini + pyproject.toml + requirements.txt +
requirements.lock + scripts, copied 2026-12-01 12:32:39 UTC; byte-
identity verified before editing — see PROVENANCE.md; GPT 2
independently checked five files and confirmed byte-identical).
**Hold:** GPT 2 confirmed both defects (re-ran the probe in the copy,
exit 0, all 14 cases), assigned revision **'0018'** (R03 owns '0017'),
and confirmed the four-part fix with two conditions (PROVENANCE.md
before editing; downgrade no-op documented in the migration
docstring) — both met. **R04 closed separately** (GPT 1, 42/42 on live
PostgreSQL 16, no defect found, no dev/ edits) — the 0016 ground this
task builds on is independently verified clean.

## 1. What was verified safe (no change needed)

Probe `/tmp/verify_r05_legacy.py` (guarded `def main()`; forked
process pairs, each child its own factory, barrier-synced; legacy rows
seeded directly as kind="reassessment", dedupe_key=None, on a
head-0016 schema; fresh disposable DB per case), 14 cases, exit 0:

- **A/B/C** well-formed legacy queued/running/succeeded rows block new
  jobs cross-process — both processes return the SAME legacy id, 1 job
  total.
- **D/E** failed/cancelled legacy rows free a retry — exactly 1 new
  keyed job across 2 processes.
- **K** new evidence revision queues exactly 1 legitimate job.
- **L** legacy queued + real scan + full `_propagate`: 1 job, audit
  `already_queued=[legacy id]`.
- **M** ambiguous (missing-version) legacy + `_propagate`: also 1 job,
  `already_queued` — the per-analysis check masks the ambiguity there.
- **N** legacy queued survives worker restart, executes exactly once.

## 2. Confirmed defects (both live-reproduced pre-fix)

**Defect 1 — ambiguous legacy rows bypass the triple pre-check
(direct queue path).** `_existing_reassessment_job_for_triple`
matches on `existing.get("advisory_version") == (advisory_version or
"")`, so a live NULL-key row with a missing or JSON-null version can
never match a real version, and NULL keys are not indexed, so the
unique index cannot catch it either. **F** (version key missing) and
**G** (version JSON null) both ended with **2 live jobs** for the same
analysis+advisory (one created, one deduped to the same NEW id).
**H** (params={}) and **I** (params=None) also queued a new job
(all_rows=2) while the orphaned legacy row stayed invisible to every
lookup and would fail at execution with the misleading "analysis no
longer available" error. The `_propagate` path is NOT affected (its
per-analysis check catches rows that carry analysis_id) — the hole is
the direct `queue_reassessment` path, which tests and any future
caller use.

**Defect 2 — duplicate legacy rows both execute.** **J**: two live
NULL-key rows, same triple, complete params — the queue call correctly
returned the first (no new job), but on drain **BOTH rows executed —
2 analysis jobs** for one reassessment. Pre-0016 the Task 5 race could
create exactly such duplicates, so this is realistic history, not a
synthetic shape. A naive backfill would also violate the unique index
here (two live rows, same key).

## 3. The correction (copy only, 13 files)

1. **NEW migration `0018_reassessment_legacy_backfill.py`**
   (revision '0018', down '0016' **in the copy**; at landing becomes
   down '0017' after R03's 0017 lands — landing order R03 first, then
   R05). Data-only, no schema change. Backfills `dedupe_key` ONLY
   where reliably reconstructable: params is a dict with analysis_id +
   advisory_id (non-empty strings) AND advisory_version present and a
   string ("" counts — the writer normalises None to ""; missing/null
   version is NOT reconstructable). Only LIVE rows
   (queued/running/succeeded), earliest (created_at, id) per triple,
   and a key already held by a live keyed row is never re-assigned.
   Failed/cancelled rows stay NULL (they never block). Python-side
   computation from a SELECT ordered by created_at, id; dialect-
   portable (params may arrive as dict on Postgres / str on SQLite).
   Idempotent. Downgrade: documented no-op (one-way data repair; full
   revert is the 0016 downgrade, which drops the column + index).
2. **`service.py`** (reassessment path only): new
   `_existing_ambiguous_reassessment_job` — earliest live row for the
   same analysis_id whose advisory is unmatchable (advisory_id
   missing/null, or advisory_id matches and advisory_version
   missing/null) — wired into `_queue_reassessment_detailed` after the
   triple pre-check, returning (id, False, status) under the same
   contract, so `_propagate` classifies it already_queued/
   already_completed. Fail-closed, consistent with `_propagate`'s
   per-analysis serialisation. Rows with no analysis_id never block.
   New `_earlier_live_reassessment_twin` — id of an EARLIER live job
   for the same triple (params match, excluding self, earlier by
   (created_at, id)), or None.
3. **`worker.py`** (reassessment handler only): before queueing the
   analysis job, a later twin stands down — marks itself succeeded
   with message "Superseded by duplicate reassessment <earlier_id>"
   + audit row `reassessment.duplicate_skipped`. "Earlier" (not
   "already succeeded") is deterministic when two workers claim twins
   concurrently. If the earlier twin later fails, the next refresh
   re-queues (failed never blocks), so the reassessment is delayed,
   not lost. Orphan rows (no analysis_id) now write an audit row
   `reassessment.orphan_failed` and raise a distinct error
   ("Reassessment job has no analysis_id; cannot execute (incomplete
   parameters)") instead of the misleading "no longer available".
4. **NEW test file `test_r05_legacy_reassessment_dedupe.py`** (4
   tests): chain head 0018 (see §5 for the 0017 gap), fresh install
   head 0018 + empty autogenerate diff, backfill matrix (14 seeded
   rows), downgrade/re-upgrade idempotency.
5. **`test_worker_b_nf1_nf3_nf4_restoration.py`** (+6 tests): ambiguous
   missing-version and null-version legacy rows block the direct queue
   across 2 processes (both return the legacy id); unknown-advisory
   legacy row blocks the analysis (fail-closed); duplicate twins
   execute once (1 analysis job, superseded message, exactly 1
   duplicate_skipped audit row, no row deleted); orphan fails
   distinctly (orphan_failed audit row, 0 analysis jobs); ambiguous
   `_propagate` classifies already_queued (regression pin).
6. **Pin files** (head assertions 0016 → 0018, same surface as 5B):
   `test_data_collection_g2_osv_correctness.py`,
   `test_data_collection_gate_original_defects.py` (incl. the B.6 grep
   disjunct), `test_evidence_monitoring_migration.py`,
   `test_evidence_review_migration.py`, `test_workspace_backup.py`,
   `test_step2a_relationships.py` (incl. rename
   `test_fresh_head_0016_schema` → `test_fresh_head_0018_schema`).
   `test_5b_reassessment_dedupe_migration.py`: chain/fresh-install to
   0018; downgrade test rewritten as 0018 → 0016 → 0018 (no-op
   downgrade, key preserved; the 0016 → 0015 drop stays covered by
   test_9's full cycle). **test_9 NOT touched** — it pins head 0016
   in 6 tests and fails in the copy on exactly those pins (see §5);
   its update is GOT 3's follow-on, same as for 0016.
7. **`PROVENANCE.md`** (copy root): copy time, source, byte-identity
   verification, working rule (nothing lands from this task).

No recovery execution, authorisation, unrelated functionality or UI
touched. No job id, status, or history rewritten — only `dedupe_key`
is written, on the rows in §3.1. `runtime/session.key` differs between
dev/ and the copy; that is test-run noise, not work product.

## 4. Verification (all re-run in the copy after the fix)

- **Pre-fix probe** `/tmp/verify_r05_legacy.py`, 14 cases, exit 0
  (defects F/G/H/I/J live; A/B/C/D/E/K/L/M/N safe) — see §1–2.
  Two probe bugs fixed along the way (TestClient returned closed;
  `Audit.details` not `.detail`); neither touched the app.
- **Post-fix probe** (same script, exit 0): **F/G now return the
  legacy id from both processes, 1 job total**; **J drains to 1
  analysis job** (was 2); H/I unchanged by design (the orphan cannot
  block any analysis; it fails at execution with the distinct error +
  orphan_failed audit row, pinned by the worker-B test); A/B/C/D/E/K/
  L/M/N unchanged and correct.
- **Live PostgreSQL leg** `/tmp/verify_r05_pg.py`, **6/6 PASS** on
  PostgreSQL 16 (disposable role r05 + DB r05_app, TCP password auth,
  both dropped after; password file removed): backfill matrix with
  dict params, autogenerate diff empty on the upgraded DB,
  downgrade/re-upgrade keeps backfilled keys, two processes vs an
  ambiguous legacy row → legacy id with 1 job, two processes vs a
  backfilled triple → same id, twin helper (late → early, early →
  None). Auth verified first via `su postgres`; no flake this run.
- **Migration tests** (R05 file + 5B file): **8 passed**.
- **Worker-B file**: **20 passed** (14 pre-existing + 6 new R05).
- **Regression batch** (21 files: Task 5's 14 + both migration files
  + six pin files): **261 passed, 1 skipped, 0 failed** in 569.26s.
  The skip is the pre-existing live-OSV check (env-gated).
- **test_9 in the copy: 6 failed** — exactly the 6 head-pin tests
  (`assert list(script.get_heads()) == ["0016"]` → actual `['0018']`
  etc.). Expected: test_9 is GOT 3's follow-on, same as for 0016.
- **dev/ untouched** (verified by diff — only the 13 files above
  differ in the copy; `runtime/session.key` is test noise).

## 5. Migration requirements (for landing)

- Revision **'0018'**; in the copy `down_revision = '0016'`; at
  landing in dev/ it becomes **`down_revision = '0017'`** (after R03's
  0017, telemetry width, has landed — landing order R03 first, then
  R05). The copy's chain therefore has a GAP (0018 → 0016, no 0017
  present): the chain tests assert the gapped walk
  `['0018','0016',...,'0001']` with 17 version files in the copy; at
  landing they become the contiguous 0018..0001 walk with 18 files,
  and the test_9 follow-on carries the same update.
- Pin updates at landing: test_9 (GOT 3) + the six pin files + the 5B
  migration file — all already 0018 in the copy; test_9 is the only
  one still on 0016.
- The 0018 downgrade is a documented no-op; the 0016 downgrade
  (drops column + index) is the full-revert path. Downgrade →
  re-upgrade round-trips (re-running the backfill is a no-op).
- Landing is GPT 2's follow-on decision; nothing in this task applies
  to dev/.

## 6. Remaining limitations

- **Ambiguous rows are not backfilled and never will be by this
  migration** (their version is unknown). They are handled at runtime
  instead: the ambiguous pre-check stops new jobs for them, and the
  worker stands later twins down. An ambiguous row that is live but
  never claimed (e.g. a stuck queued row) blocks new queues for its
  analysis until it completes or fails — the block is transient
  (expired running leases fail at claim time) and matches
  `_propagate`'s existing per-analysis serialisation.
- **Orphan rows (no analysis_id) are not backfilled and cannot block
  anything.** They fail at execution with the distinct error +
  `reassessment.orphan_failed` audit row. They are not deleted — the
  brief requires historical data preserved.
- **The finding-half dedup race in `_propagate`** (select-then-insert
  on VulnerabilityFinding) is a different defect class, never observed
  duplicating — still out of scope, as in 5B.
- **No independent qualification verdict** — the copy is not a
  candidate; merge + freeze + full qualification still owed before
  any Mac deployment. Nothing ported.
