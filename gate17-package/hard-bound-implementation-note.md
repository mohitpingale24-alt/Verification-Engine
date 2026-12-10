# Hard-bound M5+M6 — implementation note (Gate 17 takeover, workstream C)

Date: 2026-12-08. VM only; no Mac touch, no GitHub push.
Base: `mac-fresh-run/` (workstream A fresh-Mac tree, 22 uploaded files +
d905c69 fills). Implementation: `mac-fresh-impl/` (copy of the base;
`mac-fresh/` pristine — all 22 md5s still verify — and `mac-fresh-run/`
untouched). Patch: `hard-bound-implementation.patch` (unified diff
`mac-fresh-run/` → `mac-fresh-impl/`, 1,035 lines, 8 files; applies with
`patch -p1` from the checkout root; verified: a scratch copy of the
base + the patch is byte-identical to `mac-fresh-impl/`).

## What changed, per file

### `backend/app/engine/recoverability.py` (843 → 856 lines) — M5
- `_minimum_cost_killing_set`: new keyword `hard_bound: bool = False`;
  guard is now `if hard_bound or not allow_soft_optimizer or z3 is None
  or monotonic() >= deadline: return fallback`, with a docstring
  stating the flag never invokes the solver and never changes the
  verdict. The `allow_soft_optimizer=False` call site is untouched
  (O2-P2 requires the literal `False` there).
- `verify_recoverability`: new keyword `hard_bound: bool = False`,
  passed to the killing-set call and to `harden_recoverability`.
- `harden_recoverability`: new keyword `hard_bound: bool = False`,
  passed to both internal `verify_recoverability` calls (baseline +
  CEGIS re-verification). No new imports (plan §0 held).

### `backend/app/worker.py` (1218 → 1403 lines) — M5 call sites + M6 P5
- New imports: `import importlib`, `import multiprocessing` (top).
- `_resolve_dotted(dotted)` — test-only seam (plan §2.1 step 2).
- `_policy_synthesis_entry(connection, payload)` and
  `_p8_rerun_entry(connection, payload)` — module-level child targets
  beside `_analysis_compute`.
- `_policy_synthesis_inputs(session_factory, params)` — NEW helper
  (Addendum 380b): the parent phase extracted from
  `run_policy_synthesis` (DB reads through `correlate_exposure`).
  Returns the plan's 5-tuple plus the three parent-phase products the
  fresh code computes from the same session (see Deviations).
  Returns the unknown dict itself for a missing correlator /
  `ExposureError`, exactly as before.
- `_policy_synthesis_compute(snapshot, contracts, graph,
  findings_output, bounds, *, fingerprints=None, upgrades=None,
  upgrade_exclusions=None)` — the plan's compute phase (plan sets +
  controls + `synthesize`). **Replaces** the fresh
  `_policy_synthesis_compute(database_url, params, *, deadline)`
  wrapper (deleted; its only caller was the rewired dispatch).
- `run_policy_synthesis` — thin wrapper: inputs + compute. Behaviour
  unchanged (same returns, same raises, same unknown shapes).
- M5 call sites: `_policy_synthesis_plan_sets` and
  `_policy_synthesis_reverify.reverify` now call
  `verify_recoverability(..., hard_bound=True)`.
- `Worker._run_policy_synthesis_bounded(job_id, params, *,
  _compute=None)` and `Worker._run_p8_rerun_bounded(job_id, action,
  inputs, *, _runner=None)` — next to `_analyze`, same spawn+poll
  shape (spawn context, `Pipe(duplex=False)`, daemon child, 0.5 s
  poll, `timeout + 5`, timeout → unknown, child failure →
  `RuntimeError`, `terminate`/`join(2)`/`kill`/`join(1)` cleanup).
- Dispatch rewires in `run_once`: `policy_synthesis` now calls
  `self._run_policy_synthesis_bounded(job_id, params)`;
  `p8_requalification` now passes
  `rerun_runner=lambda action, inputs:
  self._run_p8_rerun_bounded(job_id, action, inputs)` and
  `job_deadline=time.monotonic() + 300` (verification_checkpoint kept).

### `backend/app/requalification.py` (786 → 806 lines) — M5 call site + M6 P8
- `execute_rerun`, `reverify_recoverability` branch: `verify_recoverability(..., hard_bound=True)`.
- `_BOUNDED_RERUN_ACTIONS = {"reverify_recoverability",
  "recrosscheck", "replay_certificate"}` (plan routing table; a future
  action defaults to direct).
- `run_p8_requalification(..., rerun_runner=None,
  job_deadline=None)`: bounded actions use `rerun_runner(action,
  inputs)` when supplied, else the existing `run_with_deadline`
  path (unchanged default); pure actions still call `execute_rerun`
  directly. The job-cap check sits at the top of the loop body,
  before `fetch_rerun_inputs`: on trip, the current and all remaining
  reruns record `{"verdict": "unknown", "output": {"reason": "Job time
  limit; no completed verification"}}` through the normal recording
  path (`state_after` "stale"). No new import: the function already
  imports `time as _time` locally (see Deviations). One docstring line
  notes the two optional parameters.

### `backend/validation/refinement_scope.py` (390 lines, 1 line changed)
- `PROPOSED_EXTENDED_FINGERPRINT` updated to the recomputed value
  (below). `REVIEWED_EXTENDED_FINGERPRINT` untouched.

### `backend/validation/test_refinement_scope.py` (133 lines, 1 line changed)
- `CANDIDATE_EXTENDED_PIN` updated to the same recomputed value.
  `PREVIOUS_REVIEWED_EXTENDED_PIN` untouched.

### `backend/tests/test_hard_bound_m5.py` (NEW, 228 lines) and
### `backend/tests/test_hard_bound_m6.py` (NEW, 274 lines)
- Placed in the tree from `hard-bound/` (the `hard-bound/` originals
  were updated in place to match byte-for-byte). See "Test changes".

### `next-increments/SHA256SUMS` (18 lines now)
- Two entries added with fresh hashes (plan §4): the two new test
  files, paths as named in the plan. The measurement script is NOT
  listed: it stays in `hard-bound/` (its in-tree landing location is
  undecided — MacBook's call).

## Deviations from the plan (all forced by the fresh code)

1. **P5 was already child-bounded.** The fresh dispatch ran the whole
   `run_policy_synthesis` in a spawned child via `run_with_deadline`
   (`_policy_synthesis_compute(database_url, params, *, deadline)`),
   returning unknown stage `"verification"` on timeout. M6 replaces
   that whole-job bound with the plan's split bound (parent inputs +
   child compute); the old wrapper is deleted, and the timeout result
   is now the plan's unknown stage `"synthesis"` (plan open question
   #2 — MacBook to confirm the stage vocabulary).
2. **`_policy_synthesis_inputs` returns 8 values, not 5.** The fresh
   parent phase also computes input fingerprints (needs the ORM
   contracts' `.version` — the child only gets `{id, body}` rows,
   so they cannot be recomputed there) and upgrade controls (needs
   the stored fixed versions from the DB). The wrapper unpacks
   `loaded[:5]` plus the extras when present, so the test double's
   5-tuple still works; the entry passes the extras as keywords to
   the default compute only (a dotted test compute takes exactly
   the five plan args).
3. **`_policy_synthesis_entry` has no `_analysis_entry` to sit
   beside** — the fresh worker deleted `_analysis_entry` and has
   `_analysis_compute(kind, snapshot, params, *, deadline)` instead.
   The new entries sit beside it. No `_analysis_entry` was
   recreated (O3 adaptation is out of scope).
4. **P8 was already per-action bounded.** The fresh loop already
   routes solver actions through `run_with_deadline
   (_execute_verification_rerun, ...)` with a per-action budget.
   The plan's `rerun_runner` replaces that call when supplied; the
   `run_with_deadline` path stays as the default for callers that
   pass no runner (removing it would drop an existing bound).
5. **No new `import time` in `requalification.py`.** The plan assumed
   none existed; `run_p8_requalification` already imports `time as
   _time` locally, and the cap check uses it.
6. **M5's killing-set call was already solver-free in production.**
   Fresh `verify_recoverability` passes `allow_soft_optimizer=False`
   at its killing-set call site, so `hard_bound=True` there is
   belt-and-braces (and the flag is what the tests exercise
   directly). The O2-P2 check forbids changing that literal `False`.
7. **Fresh line anchors differ from the plan** (stale-tree anchors):
   worker `_analysis_compute` 47, `_policy_synthesis_plan_sets` 248,
   `_policy_synthesis_reverify` 273, `run_policy_synthesis` 317,
   `run_once` p8 branch 865, policy_synthesis branch 1005;
   requalification `execute_rerun` 360, `run_p8_requalification` 546.

## Test changes (in `hard-bound/` originals and the tree copies)

- **Addendum 380a (flaky control):** `test_soft_path_unchanged`
  control deadline widened +30 s → +120 s (headroom only; the solver
  still returns when it finishes, ~15 s normally — the assertion
  `z3_optimal`, cost exactly 97 is unchanged). Same widening in
  `measure_hard_bound.py` part 1.
- **Addendum 380b (missing API):** `_policy_synthesis_inputs`
  CREATED (see above); the 3 P5 M6 tests pass against it.
- **M5 import fix:** `test_hard_bound_m5.py` no longer imports
  `configuration` from `test_o3_findings` — that module cannot be
  imported on the fresh tree (it imports the deleted
  `_analysis_entry`; adapting it is out of scope). It now uses
  `test_engine.configuration()`, verified identical to
  `test_o3_findings.configuration()` except the validation
  description string, which the engine only checks for truthiness.
  Same substitution in `measure_hard_bound.py`.
- **M5 fixture corrections (test bugs, proven on the stale tree
  too):** `test_verdict_identical_with_hard_bound` asserted the
  holds fixture has a `minimum_killing_set` — it never does (no
  falsifiable atoms → no killing sets; stale tree identical). The
  test now asserts verdict identity + block-presence identity, and
  the `bounded_enumeration` method only when a block exists (the
  violation fixture still must have one). `test_harden_threads_
  hard_bound` asserted `harden_recoverability` returns the baseline
  verdict — but when a candidate verifies, harden returns the
  hardened result (`holds_within_bounds`, no block; stale tree
  identical). The test now restricts controls to the non-fixing
  key-protection control (found via `candidate_controls`), so no
  candidate verifies, the baseline is returned, and the CEGIS loop
  still runs 2 re-verifications (asserted). (`controls=[]` was
  tried first: it crashes in `z3.Sum([])` — a pre-existing
  harden edge, not fixed here.)
- **M6 job-cap fixture fix:** `_cap_fixture` now seeds the `User`
  (`test-user`) + `Job` (`job-cap-1`) rows the
  `p8_requalification_runs` foreign keys require, with an explicit
  `db.flush()` between them (a same-flush add of both trips the FK
  in this tree). No production code changed for this.
- **alembic.ini (task item 3):** no test hard-codes a path —
  `migrate_database` resolves `alembic.ini` from the location of
  the `database.py` actually imported. The fix is run
  configuration: run pytest from `mac-fresh-impl/` with the impl
  tree first on `PYTHONPATH`, so the impl tree's `alembic.ini`
  (migrations to 0028) is used, never the stale
  `r2-obligations-mac` one. Verified: the cap test's migration log
  runs 0001 → 0028.

## Test results (all on `mac-fresh-impl/`)

- Hard-bound: **13 passed** (6 M5 + 7 M6) in ~28–42 s.
  Run from the tree root:
  `PYTHONPATH=<user-site>:.:backend/tests python3 -m pytest
  backend/tests/test_hard_bound_m5.py backend/tests/test_hard_bound_m6.py`
- Measurement: **exit 0, ALL PARTS PASS** (`measure_hard_bound.py`
  from `hard-bound/`, CWD = tree root):
  control `z3_optimal` cost 97 in 14.3 s; hard-bound 5 runs
  `bounded_enumeration` cost 227, 0.3–0.4 ms (deadline 50 ms);
  verdict identity holds/violation identical; M6 P5 unknown in
  6.05 s; M6 P8 unknown in 6.02 s; no child left behind either run.
- Validators after the change: **42/42 + 33/33**, exit 0,
  checker `c1157923…`, models `4bcafcbe…` (match the manifest).
- Refinement suites: **13 passed, 1 skipped** (same as the fresh
  baseline; the skip is `test_landed_manifests_were_stale`).
- Formal tests: **716 passed**.
- Soft-path baseline (`o2p2_measure_timeout.py`): forced runs
  min 51.2 ms / median 52.3 ms / max 16.9 s — the known soft tail,
  unchanged. The script then stops at its `test_o3_findings`
  import (deleted `_analysis_entry`) — out of scope, see below.

## Pins before / after (recomputed with `recompute_impl_pins.py`)

| Pin | Before (fresh) | After | Move? |
|---|---|---|---|
| Engine `REVIEWED_FINGERPRINT` | `a8e60c15…` | `a8e60c15…` (== REVIEWED) | No |
| Extended | `d4983de3…` (== PROPOSED) | **`ec54e7ea34d9b56e67d92d0856cc71a360d7d85d1a0976cd3573d1c725465caa`** (== PROPOSED, updated) | **Yes** |
| App | `af0176ed…` (== PROPOSED) | `af0176ed…` (== PROPOSED) | No |

- Extended moved exactly as the plan predicted: the AST diff over
  the extended table shows exactly 3 changed declarations, all in
  `app/engine/recoverability.py`: `_minimum_cost_killing_set`,
  `verify_recoverability`, `harden_recoverability`. App table: 0
  changed. Call closure: 0 violations, 0 unresolvable, 0 exclusions.
- `REVIEWED_EXTENDED_FINGERPRINT` (`a951bc8f…`) NOT edited;
  `REVIEWED_FINGERPRINT`, `APP_REVIEWED_FINGERPRINT`,
  `PREVIOUS_REVIEWED_EXTENDED_PIN` NOT edited. The new extended
  value is recorded as PROPOSED only — **promotion is Max's
  decision**. The `extended-crosscheck.manifest.json` still records
  the REVIEWED extended pin, so it correctly reads stale until the
  re-pin is promoted (it was already stale on the fresh tree for the
  same reason).
- New test-file hashes (also in `next-increments/SHA256SUMS`):
  `test_hard_bound_m5.py` `1df9d97900eb6daaa2e67e22e962589a88d6bdc8b7a216eceda52506f4b32a83`,
  `test_hard_bound_m6.py` `a5b299d748f95af811af9e5cd5bc0ed1aef6f2c79b9a3ed97ca63bc2214fa724`.

## What MacBook must verify

1. The M5 flag threading and the three `hard_bound=True` call sites
   (worker plan-sets + reverify, requalification reverify) — in
   particular that `allow_soft_optimizer=False` still stands at the
   `verify_recoverability` call site (O2-P2 requires it).
2. The P5 dispatch rewire (deviation 1): the split bound replaces
   the whole-job `run_with_deadline` bound; confirm the timeout
   unknown stage `"synthesis"` (plan open question #2) and that
   the parent-phase DB reads running in-process is acceptable.
3. The P8 dispatch rewire (deviation 4): production now routes
   through `_run_p8_rerun_bounded`; confirm the 300 s whole-job cap
   (plan open question #3) and recording capped reruns as
   `unknown`/`stale`.
4. The test-only dotted-path seams (`_compute` / `_runner`) — plan
   open question #4 (values are Python arguments, never job params).
5. The two M5 test-fixture corrections above (holds fixture has no
   killing sets; harden returns the hardened result when a candidate
   verifies) — both verified against the stale tree as pre-existing
   engine behaviour, not implementation drift.
6. The new extended PROPOSED pin `ec54e7ea…` and whether it is
   promoted to REVIEWED (with the app PROPOSED `af0176ed…`).
7. The `extended-crosscheck.manifest.json` re-record after promotion.
8. Re-run on the Mac: the 13 hard-bound tests, the measurement
   script, validators, refinement suites, formal tests, and the
   full backend suite (expect the Mac count + 13, 0 failed).

## Hold + go-ahead must cover

- Applying `hard-bound-implementation.patch` (`patch -p1` from the
  ERI-v4 checkout root) — files: `backend/app/engine/
  recoverability.py`, `backend/app/worker.py`, `backend/app/
  requalification.py`, `backend/validation/refinement_scope.py`,
  `backend/validation/test_refinement_scope.py`, `backend/tests/
  test_hard_bound_m5.py` (new), `backend/tests/test_hard_bound_m6.py`
  (new), `next-increments/SHA256SUMS`.
- The pin promotion decision for the extended pin (PROPOSED
  `ec54e7ea…` → REVIEWED or not) — NOT included in this patch as a
  REVIEWED change.
- The measurement script's in-tree landing location (stays in
  `hard-bound/` for now; not in the patch).
- Mac-side re-runs listed in item 8 above before anything counts
  as landed.

## Out of scope (not done here)

- O3 test adaptation (`test_o3_findings.py` cannot collect on the
  fresh tree — deleted `_analysis_entry`): needs a separate ruling.
- The formal API test's 4 s cold-spawn flake: context only.
- `o2p2_measure_timeout.py`'s own `test_o3_findings` import (same
  O3 cause): left as-is; its soft-path numbers were still read.
- `policy_synthesis.py`'s own soft solver timeout: untouched per
  the plan (bounded at the job level by M6).
- `harden_recoverability` with `controls=[]` crashing in
  `z3.Sum([])`: pre-existing edge, not fixed here.
