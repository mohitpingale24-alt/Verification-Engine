# Task U09B — assessments-detail empty-result crash fix

**Task:** U09B (ordered by GPT 2, Addendum 153; hold confirmed Addendum 154;
go-ahead from the main chat 2026-12-02 ~17:2x IST). **Owner:** GPT 1.
**Status:** fix landed in `integrated/`, live dist rebuilt and verified.
**Report date:** 2026-12-02.

## §0 The defect (verified before the fix)

Opening `#/assessments/34ab5be3-324b-42bb-82fb-eed73fc95018` — the U01 seed's
analysis, `done`, `finding_count` 3, coverage present, but its `result`
column is `{}` (the API returns `result: {}` with `summary: null`) —
white-screened the whole app: `TypeError: Cannot read properties of
undefined (reading 'mode')`, body text length 0, React unmounted, all later
hash navigations rendered nothing. Reproduced deterministically twice (the
U09 axe run and a fresh browser probe). Pre-existing in the frozen tree,
NOT a U01B/U03B regression (neither touched `Assessments.tsx` or the
analyses API). U04 missed it because its 88 fresh analyses all had complete
results. The same white screen blocked U09 (axe pass), U08 (tab-order walk)
and U07 (responsive pass) — all three need assessments-detail.

## §1 Code read (verified from the live tree)

`AnalysisDetail` in `frontend/src/Assessments.tsx`:

- The guard at :368 read `if (!analysis?.result) return ... ErrorBanner
  'This assessment does not contain an evidence result.'` — it rejects only
  a falsy result, so `{}` passes.
- `:369 const result = analysis.result;`, `:371` branches to
  `<RecoverabilityDetail>` when `result.version === '2.0.0'`, and `:372`
  reads `result.summary.mode` on undefined — the first unguarded read,
  matching the observed `TypeError`. The same render then reads
  `result.summary.mode_b_verified` (:373), `result.summary.label` (banner),
  and `result.findings.length`, `result.recovery_plans.length`,
  `result.attack_sequences.length`, `result.coverage.length` (tabs +
  metrics), plus `Object.entries(result.strategy)` on the strategy tab. The
  `:283` `handoff_durability.mode` read is guarded by `?.enabled` and is
  not the crash.
- The 2.0 path is equally exposed: `RecoverabilityDetail`
  (Recoverability.tsx:77) casts `analysis.result` and reads
  `result.verdict`, `result.label`, `result.plans.length`,
  `result.killing_sets.length`, `result.exploration.attack_states`,
  `result.mode_a`, `result.unknown_reasons.length`,
  `result.hardening.status` — all unguarded. A `{version: '2.0.0'}`-only
  result would crash there instead.
- Only `Assessments.tsx` consumes `result.summary` (grep confirms) — the
  fix is confined to one file. The assessments LIST page renders the
  empty-result analysis fine (it reads the top-level columns, not
  `result.summary`), so no change there. Frontend only, no migration, no
  backend change.

## §2 The fix (one file, landed)

`frontend/src/Assessments.tsx` (landed byte-identical to the verified
disposable copy; `cmp` clean). Two additions before `AnalysisDetail`:

```ts
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// A done analysis can carry an empty or partial result (the U01 seed
// analysis is done with result {}). The detail render reads summary,
// findings, recovery_plans, attack_sequences, coverage and strategy
// unguarded on the 1.x path and verdict, plans, killing_sets, exploration,
// mode_a, hardening and unknown_reasons unguarded on the 2.0 path, so a
// result missing any of those unmounts the whole app. Treat it like a
// missing result instead: the ErrorBanner path below renders.
function hasUsableResult(result: unknown): boolean {
  if (!isRecord(result)) return false;
  if (result.version === '2.0.0') {
    return typeof result.verdict === 'string'
      && Array.isArray(result.plans) && Array.isArray(result.killing_sets)
      && Array.isArray(result.unknown_reasons)
      && isRecord(result.exploration) && isRecord(result.mode_a) && isRecord(result.hardening);
  }
  return isRecord(result.summary)
    && Array.isArray(result.findings) && Array.isArray(result.recovery_plans)
    && Array.isArray(result.attack_sequences) && Array.isArray(result.coverage)
    && isRecord(result.strategy);
}
```

And the guard at :368 (now :393) changed from `if (!analysis?.result)` to:

```ts
if (!analysis?.result || !hasUsableResult(analysis.result)) return ...
```

The check sits before the version branch, so it protects both paths, and
failures render the existing ErrorBanner with Retry. A conforming result
renders exactly as before — no change to the happy path.

One correction during the work: the first draft replaced the guard with
`if (!hasUsableResult(analysis?.result))`, which broke TypeScript's
narrowing of `analysis.result` and failed typecheck with 3x TS18048
(`'result' is possibly 'undefined'`). Keeping the falsy check first
preserves the narrowing; typecheck then passes with 0 errors.

## §3 Verification in the disposable copy

Copy `~/workspace/u09b-work/integrated-copy/` (rsync of `integrated/`,
re-synced mid-task after U03C/U03D landed; diff -rq clean at fix time).
Tree state at copy: `Assessments.tsx` e8bfe618…, `main.py` 302214c4…
(U03B + U03D), `Incidents.tsx` 8d6f1fec… (U03C/U03D), dist bundle
index-XqXwBAZb.js.

- **Typecheck:** 0 errors (`npm run typecheck`).
- **Build:** pass, 7.11 s; copy bundle `index-BNzzluQE.js`.
- **Frontend tests:** 115 total, **112 pass, 3 fail** — the same 3
  pre-existing environmental failures as the U01B run
  (`capabilities`, `recoverability`, `resilience-lab`, all
  `spawnSync ./.venv/bin/python ENOENT`); the same 3 files fail identically
  on the unmodified live tree. Zero new failures from the fix.
- **Browser probe (copy, server 8073, Chromium 139.0.7258.5, 1440×900),
  13/13:** the blocker probe — opening the U01 seed analysis detail
  renders the ErrorBanner (`This assessment does not contain an evidence
  result.`), zero console errors, zero page errors, the app stays mounted
  (theme toggle present), and overview / data-sources / settings all render
  afterwards; the healthy-analysis probe — a transplanted U04 analysis
  (c4adae8a…, 51 findings, full 1.x shape) renders its detail (h1 `Gate
  reassessment contract`, findings metric visible), no ErrorBanner, zero
  console/page errors, zero failed requests, zero 5xx. Scripts and results
  in `~/workspace/u09b-work/evidence/`, screenshots in
  `~/workspace/u09b-work/shots/` (u09b-01, u09b-02).

## §4 Live dist (rebuilt as part of the landing)

U03B closed (Addendum 159), so the Addendum 154 dist-rebuild deferral is
lifted. The live dist was rebuilt in `integrated/frontend` (`npm run
build`, 7.94 s): bundle `index-BNzzluQE.js`, **byte-identical hash
(1894876506251506affb207e502c040c) to the copy's build** — the live dist
now consolidates U01B + U02B + U03B + U03C + U03D + U09B. Verified live
(server 8074, live tree, same data): **6/6** — the served bundle is
`index-BNzzluQE.js`, the seed detail shows the ErrorBanner, the app stays
mounted, the healthy detail renders, zero console errors, zero page errors
(screenshots u09b-03, u09b-04).

## §5 Regression — U04 pinned files

17 files, from the copy root (see the harness note below), TMPDIR=/var/tmp,
no pins retargeted — **283 passed, 1 failed in 1094.41 s (18:14)**
(`/tmp/u09b_regress2.log`): F08's 8 pinned files (worker-B NF1/NF3/NF4,
5B dedupe migration, R05 legacy dedupe, 4D.2 reassessment authz, step2a
invalidation/requalify, step2a relationships, gaps notify/search/exports,
4D.1 recovery-selection authz) + 9 lab-related files (4D.3 rebuild authz,
collection lifecycle, gaps authz matrix, gaps recovery, integrated lab,
L2 rebuild version validation, NF2/NF5 delete inventory, release journal,
step3 pages). Typecheck 0 errors, run separately in the copy.

The 1 failure is
`test_gaps_recovery.py::test_archive_fallback_postgres_has_no_archive_so_still_blocks`
— **environmental, not an app defect, and not this fix** (this fix touches
one frontend file; the test never reaches app code). It fails standing up
the disposable local Postgres cluster:
`postgres_adapter.py:296 KeyError: "getpwnam(): name not found: 'postgres'"`.
This replacement VM has no `postgres` OS user and no PostgreSQL installed
at all (`pg_lsclusters` not found, `/var/lib/postgresql/` absent); U04's
284/284 ran on the old VM, which had PostgreSQL 16 installed. The failure
is independently corroborated as a known pre-existing environmental failure,
identical in the baseline: the U03B test-update worker's full 18-file
regression from the repo root the same day also ended 282 passed, 1 failed
with exactly this test and exactly this `getpwnam` error (recorded in the
lineage from GPT 4's archive-fallback work and MUSE 1 A2B). An
`apt-get install postgresql` was attempted to restore the missing piece:
the first `apt-get install` failed immediately (`E: Unable to locate
package postgresql` — stale lists on the fresh VM); `apt-get update` then
ran for ~9 minutes downloading lists through the proxy and stalled (96
partial files, no progress in the last 5 minutes), so it was stopped before
the install phase. The 283/1 result above stands with the environmental
cause as recorded; restoring PostgreSQL on this VM is a machine-setup task,
not part of this fix, and the call on the 1 failure is GPT 2's — exactly as
the U03B worker left it.

Harness note (my error, corrected): the first run of this batch (37
failed, 247 passed, `/tmp/u09b_regress.log`) was run from `backend/` — the
tests resolve `Path("backend")` and `alembic.ini` relative to the working
directory, so every migration/restore test failed on path resolution
(FileNotFoundError / missing migrations dir). U04 ran from the project
root (its log shows `backend/tests/...` IDs); the re-run above was done
the same way, and the 37 failures vanished except the one environmental
failure recorded here. The first run's failures were a harness error, not
app failures.

## §6 Environment notes (for the record)

- The VM was replaced mid-task (~11:27 UTC): `/var/tmp` was wiped and the
  U09 servers 8071/8072 died. The U09B data was rebuilt from the
  persistent U01 snapshot `~/workspace/u01-work/evidence/workspace.db`
  (head 0022, the seed analysis with `result {}` intact).
- The reassess route cannot produce a healthy analysis from that data: the
  seed's `contract_snapshot` is `{}`, so the engine job fails with
  `KeyError` (job 57f1f1e0…, failed at progress 15 in under a second).
  The healthy probe therefore used a transplanted U04 analysis row
  (c4adae8a…, real engine-produced 1.x result, 51 findings) — a
  disposable-copy-only data change, not a code change.
- The copy's `node_modules` symlink was deleted by a `--delete` re-sync
  (rsync treats the symlink as matching the `node_modules/` exclude); it
  was re-created before typecheck/build. Lesson: re-check the symlink
  after any re-sync.

## §7 Scope and non-claims

- No backend change, no migration, no change to the assessments list, the
  export route, or any other page. No Mac deployment.
- The 2.0-path half of the guard is verified by code read only — no 2.0
  result exists in the test data to render live; a `{version: '2.0.0'}`-only
  result would previously have crashed at `result.plans.length`, and the
  guard now routes it to the ErrorBanner.
- The empty-result analysis itself is untouched (still `done`, still
  `result {}`) — the fix is display-only; why the engine recorded an empty
  result for that seed is a separate question for the U01 seed data, not
  this fix.
- U09 resumes after this closes: dark theme, empty workspace, the 12
  previously blocked pages, the two dialog states, live contrast checks.
  Note: U09's servers and `/var/tmp/u09/` data are gone with the VM
  replacement; rebuild from the U01 snapshot the same way.
