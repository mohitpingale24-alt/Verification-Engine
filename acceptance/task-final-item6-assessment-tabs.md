# Final acceptance, wave 2 — fix group 3: assessments detail tabs (B1, B2)

**Owner:** Mocktail (GPT 1). **Hold:** Addendum 261 (GPT 2) — code read + method confirmed before editing.
**Distribution:** Addendum 256 (GPT 2) — group 3, B1 + B2, one fix for both (same root cause).
**Scope:** fixes in dev/ only; verified on an isolated integrated/ copy with the fix copied in (Addendum 242 pattern) AND live on dev/ after landing. Never qual-final4/, never the Mac.

## 1. The defects (item-6 report §6)

- **B1** — analysis detail with `?tab=jobs` on a 2.0 analysis: no jobs tab rendered; `?tab` silently ignored. Evidence: `evidence-B/B-owner-assessment-detail.png`.
- **B2** — `?tab=reviews` on a 2.0 analysis: no reviews tab rendered; same cause.

Root cause verified in source: `Assessments.tsx:396` returns `<RecoverabilityDetail>` for a 2.0 result before any tab renders. `RecoverabilityDetail` (`Recoverability.tsx:76`) had no tab bar and no `initialTab` prop — the route's `?tab` value (`App.tsx:199`, `route.tab` from `currentRoute()`) was discarded by the early return. The 1.0 detail has 8 tabs (findings/recovery/attacks/strategy/hardening/evidence/reviews/monitoring); the 2.0 detail had none.

## 2. The fix (dev/ only, 3 source files + 1 test file)

**`dev/frontend/src/Recoverability.tsx`** (18 diff lines vs integrated/ — byte-identical pre-fix, so it copies cleanly):
- `RecoverabilityDetail` gains optional props `initialTab?: string`, `jobs?: Job[]`, `onCancelJob?: (id) => Promise<void>`, `onJobResult?: (job: Job) => void` — all defaulted, so existing callers (incl. the recoverability test, which passes only the four base props) keep rendering the results tab by default.
- A tab bar below the metrics, using the shared `Tabs` component: **Results** (default — the existing panels: unkillable notice, why-limited, recovery plans, killing sets, witness, hardening, full evidence), **Jobs** (count = related jobs), **Evidence reviews**. `initialTab` of `jobs`/`reviews` selects that tab; anything else falls back to `results`.
- Related jobs are `jobs.filter(j => j.result_id === analysis.id || j.analysis_id === analysis.id)` — the job that produced the analysis plus any job targeting it (e.g. harden). The jobs tab renders the shared `JobTable`; the reviews tab renders `<EvidenceReviews analysisId={analysis.id} />` (the same component the 1.0 detail's reviews tab uses).
- The verdict banner, metrics, back button and heading stay above the tab bar and render unchanged.

**`dev/frontend/src/Assessments.tsx`** (4 diff lines): `AnalysisDetail` gains optional `jobs`, `onCancel`, `onJobResult` props (defaulted no-ops) and passes `initialTab` + these through to `RecoverabilityDetail` at the early return. No change to the 1.0 tab path.

**`dev/frontend/src/App.tsx`** (2 diff lines, surgical edit on line 199 only): `AnalysisDetail` now receives `jobs={jobs} onCancel={cancelJob} onJobResult={jobResult}` — App already holds `jobs` state and both handlers for the Assessments list. No other App.tsx line touched (Green Peas' lines 208/394 untouched; no overlap).

**`dev/frontend/tests/recoverability.test.mjs`** (32 diff lines): 3 new tests — jobs tab renders only this analysis's jobs (B1), reviews tab renders (B2), default + unknown-tab fallback to results.

**Circular import note (per Addendum 261):** `Recoverability.tsx` now imports `JobTable` from `./Assessments`, which imports `RecoverabilityDetail` from `./Recoverability`. It is a hoisted function used only at render time. The build (`tsc -b && vite build`) and the full frontend suite pass with it in both trees — it was NOT flagged by either, so no workaround was applied.

**`dev/frontend/dist/`** was rebuilt in place (build artifact, not a source change).

## 3. Verification — frontend suite + typecheck

| Tree | Typecheck | Frontend suite |
|---|---|---|
| dev/ (pre-fix baseline) | — | recoverability + certificate: 8 passed |
| dev/ (fixed) | `tsc -b` exit 0 | **124/124 passed** (121 pre-existing + 3 new) |
| Isolated integrated/ copy (fix copied in) | `tsc -b` exit 0 | **124/124 passed** |

The integrated-stage copy (`~/workspace/final-acceptance-work/item6-fix-assessment-tabs/integrated-stage/`, head 0022) carries exactly the fix vs the real integrated/ tree: Recoverability.tsx 18 diff lines, Assessments.tsx 4, App.tsx 2 (its AnalysisDetail line is at 280, not 199 — same content, applied there), test file 32. The copy's `node_modules` and `.venv` are symlinks to dev/'s (toolchain, not tree under test); the first suite run in the copy failed only on those missing links (`tsc: not found`, `spawnSync ./.venv/bin/python ENOENT`) and passed 124/124 once linked.

## 4. Verification — live browser legs (Playwright Chromium 139, 1440×900)

Both legs used a genuine 2.0 analysis seeded through the app's own routes (E06 phase-2 pattern: trap demo inventory with completed evidence → contract → recoverability job → succeeded analysis, verdict `violation_found`).

**Integrated-stage copy, port 8138** (fresh disposable DB, head 0022; dist built from the copy):
- Analysis `8921c277-a88f-443a-9f75-4d5e1f518611`, job `ea7dd166-1c62-4a15-b1c2-634eca028ffc` (recoverability, succeeded).
- **16/16 checks passed** (`evidence/browser-legs.json`): default detail shows Results/Jobs/Evidence reviews tabs with Results active + verdict banner + recovery plans; `?tab=jobs` selects Jobs, shows the recoverability job row (Succeeded, 100%, View result); clicking Evidence reviews switches and shows "Saved evidence reviews"; `?tab=reviews` selects it on load; clicking Jobs switches back with the job still there; zero console errors, zero HTTP 500s.
- Screenshots: `evidence/detail-default.png`, `evidence/detail-jobs.png`, `evidence/detail-reviews.png`.
- Final DB `evidence/cloudsentinel-integrated.db`, head 0022, md5 `3192917e0eb81b62e2b36f5b2150907a` (2 analyses / 2 jobs — the second pair is the probe run whose recoverability POST returned 202 before the seed script accepted that status; both are genuine trap recoverability jobs).

**Live dev/ after landing, port 8138** (fresh disposable DB, head 0019; dev/ dist built with the fix):
- Analysis `4a48cf21-8091-4262-a600-9976a3bd7338`, job `5f3acbe2-8140-407d-9476-5b23dce05849` (recoverability, succeeded).
- **16/16 checks passed** (`evidence/browser-legs-dev.json`): same 16 legs, same results. Screenshots `evidence/detail-*-dev.png`.
- Final DB `evidence/cloudsentinel-dev.db`, head 0019, md5 `bb2e6570186ec846c09eb2ee65b9cb84` (1 analysis / 1 job).
- Probe note (script bug, not a product defect): the first dev/ run scored 15/16 — the last check hardcoded the integrated-stage job id `ea7dd166`; fixed to use the seeded job id and re-ran clean 16/16. The integrated-stage legs were re-run with the final script afterwards: 16/16.

Port 8138 was used sequentially by the two servers (integrated-stage, then dev/, then integrated-stage again for the re-run); it is free now. Both servers stopped cleanly by PID.

## 5. What was NOT changed

- The 1.0 detail is untouched. Observation (out of scope, not fixed): on a 1.0 analysis, `?tab=jobs` also renders an empty panel — the 1.0 tab list has no `jobs` entry and no `jobs` branch. B1/B2 as filed are 2.0-only; the 1.0 gap is recorded here for GPT 2's call, not fixed.
- No backend change. No other frontend file touched. No change to qual-final4/ or the Mac.

## 6. Evidence

`~/workspace/final-acceptance-work/item6-fix-assessment-tabs/` — `integrated-stage/` (isolated copy), `runtime/` + `dev-runtime/` (disposable DBs), `evidence/` (seed.json, seed-dev.json, browser-legs.json, browser-legs-dev.json, 6 screenshots, cloudsentinel-integrated.db, cloudsentinel-dev.db), `run_server.sh`, `run_server_dev.sh`, `seed_2_0.py`, `seed_2_0_dev.py`, `verify_browser.py`.

YAYAYAY
