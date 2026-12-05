# CloudSentinel-X UI/UX Redesign — Report

**Working copy:** `~/workspace/eri_redesign` (isolated; seeded only by reading Mac files via device).
**Mac source of truth (read-only):** `/Users/mohit/College/ERI`.
**Date:** 2026-11-29. **Status: build + tests green in the replica; browser verification still owed; nothing ported to the Mac.**

`~/workspace/eri_2_0` was not read or written at any point. The main-chat Resilience Lab sync was left alone.

## 1. What was built

A complete frontend redesign in the existing React 18 + TypeScript + Vite stack (no new dependencies, no framework changes, no backend changes). Design system: centralized tokens (light + dark), one blue accent, semantic status colours, no gradients / glass / neon / decorative illustration / oversized metric cards / cards-in-cards / emoji icons.

### New / rewritten files (frontend)

| File | Size | What changed |
|---|---|---|
| `frontend/src/design-system/tokens.css` | 2,095 B | NEW. Centralized CSS custom properties; light default + `[data-theme="dark"]`. |
| `frontend/src/design-system/components.tsx` | 16,390 B | NEW. `StatusBadge` + `toneFor`, `Stat`, `ProgressBar`, `EmptyState`, `ErrorState`, `Breadcrumbs`, `DataTable` (sortable, keyboard-operable), `Toolbar`, `SelectFilter`, `Tabs`, `Dialog` (focus trap, Esc, focus restore), `DependencyGraph` (SVG, zoom + drag pan, select, inspector, node-list fallback), `AndOrTree`, `Timeline`. |
| `frontend/src/styles.css` | 44,850 B | Full rewrite, token-driven. Keeps every legacy class name page files use; adds DS classes, compact spacing, responsive breakpoints (1250/1000/760 px), `prefers-reduced-motion`. |
| `frontend/src/components.tsx` | 5,198 B | Rewrite, identical exported API. `Badge` now delegates to the design-system `StatusBadge` — **fixes two tone bugs**: `measured` renders info (never green; the copy says it does not confirm a successful restore) and `unsupported` renders warn (never neutral). `Modal` delegates to DS `Dialog`. |
| `frontend/src/App.tsx` | 44,854 B | Rewrite of the shell only. Grouped collapsible sidebar (Operate / Recovery / Containment / Assurance / Admin), collapsed 60 px mode (persisted), compact top bar with breadcrumb, command-palette search over real loaded snapshots/contracts/assessments/jobs, active-job indicator, refresh, light/dark toggle (persisted `csx-theme`, `data-theme` on `<html>`), account menu (name/email/role + Sign out). New routes `#/twin`, `#/containment`, `#/recovery`, `#/hardening`, `#/monitoring`, `#/evidence` (all real list/detail pages over existing APIs). All 7 original routes keep working; unknown hash still falls back to Overview. Overview trimmed to compact stats + recent lists + jobs panel. Activity page renamed Audit Logs (`#/audit` alias kept). Settings trimmed to compact panels. |
| `frontend/src/main.tsx` | 407 B | Sets `data-theme` from `localStorage` before first render (no theme flash). |
| `frontend/src/Auth.tsx` | 2,489 B | Compact single-column sign-in/setup. Same endpoints (`POST /auth/login`, `/auth/setup`), same server-managed-cookie copy. Story panel, tagline and principles marketing copy removed. |
| `frontend/src/ResilienceLab.tsx` | 10,800 B | Command-centre restyle: launch panel, saved-evidence `DataTable`, `JobTable` + live `ProgressBar` for the active exercise, per-run `DependencyGraph` (from `run.discovery`), `Timeline` (from `run.events`), predicted-vs-observed stats, baseline-vs-hardened comparison table, evidence export + replay. Endpoints unchanged. Scope caveats kept verbatim. |
| `frontend/src/Recoverability.tsx` | 12,662 B | Added `AndOrTree` for recovery plans (plan = OR node, requirements = AND children, falsifiability in leaf detail). Dialog notice trimmed to one sentence. Verdict banner, killing sets, witness, hardening, and the “sum of individual falsification costs (not a minimum executable attack cost)” note kept. |
| `frontend/src/Assessments.tsx` | 53,850 B | Attack-path graph in the Attacks tab (one `DependencyGraph` per sequence, built defensively from `attack_sequences[].steps` + outcome node). “Atomic operation model” paragraph demoted to a tooltip on the heading. All tabs, dialogs, `JobTable`, Mode A warning kept. |
| `frontend/src/TeamAccess.tsx` | 4,640 B | Role paragraph compressed to one sentence. Owner-gating, roles, revoke/reset flows unchanged. |
| `frontend/tests/certificate.test.mjs` | 7,495 B | **Only test file touched.** 4 badge assertions updated from the old class format (`badge neutral`, `badge [a-z]+`) to the design-system format (`ds-badge ds-badge-neutral`, `ds-badge ds-badge-[a-z]+`). Assertions still check the same badges and the same “Verified” text — class rename only, no behaviour change. |

### Files deliberately NOT changed

All other page files (`Inventory.tsx`, `Contracts.tsx`, `ContractReadiness.tsx`, `EvidenceReviews.tsx`, `EvidenceMonitoring.tsx`, `PolicyExplorer.tsx`, `PolicyRecheck.tsx`, `InventoryImport.tsx`, `ModelChanges.tsx`, `ModelEditor.tsx`, `RecheckEvidence.tsx`, `PasswordSettings.tsx`, `pagination.tsx`, `api.ts`, `types.ts`, `capabilities.ts`) are byte-identical to the seed. Reason: the candidate “filler” in them is load-bearing anti-overclaim copy (frozen-policy semantics, hypothetical-recheck warning, “No age policy is assumed” field hints, presence-only readiness wording, “Experimental selective reuse” label). The audit marked these to keep verbatim, so they were kept. The shell rewrite already removes the hero/marketing layer around them (Overview hero + journey panel, auth story, footer tagline, “RECOVERY WORKBENCH” branding).

## 2. Inventory table — page → new location → status

| Old page / route | New location | Status |
|---|---|---|
| Overview `#/overview` | Overview (Operate) | Redesigned: compact stats + recent lists + jobs; hero/journey removed |
| Inventory `#/inventories[/:id]` | Inventory (Operate) | Kept, shell only; cost-policy explainer kept (functional) |
| — (did not exist) | **Digital Twin `#/twin`** (Operate) | NEW page: dependency graph of a selected saved inventory (`GET /inventories/{id}`), resource/principal/relationship counts, evidence gaps. Labelled as the inventory model; no live/simulated state claimed |
| Recovery Contracts `#/contracts[/:id]` | Recovery Contracts (Recovery) | Kept, shell only |
| Assessments `#/assessments[/:id]` | Assessments (Operate) | Redesigned detail: attack-path graphs added; all 8 tabs kept |
| — (was a tab) | **Containment `#/containment`** | NEW list page over `GET /analyses`: certificate-check status per assessment → opens detail on Strategy tab |
| — (was a tab) | **Recovery `#/recovery`** | NEW list page: recovery plans + 2.0 verdict per assessment → opens detail on Recovery tab |
| — (was a tab) | **Hardening `#/hardening`** | NEW list page: hardening status per assessment → opens detail on Hardening tab |
| — (was a tab) | **Monitoring `#/monitoring`** | NEW split page: assessment list + `EvidenceMonitoring` for the selected assessment |
| — (was a tab) | **Evidence `#/evidence`** | NEW split page: assessment list + `EvidenceReviews` for the selected assessment |
| Resilience Lab `#/lab[/:id]` | Resilience Lab (Operate) | Redesigned as operational command centre (see §1) |
| Activity `#/activity` | **Audit Logs** (Assurance; `#/audit` alias kept) | Renamed, same table + search |
| Settings `#/settings` | Settings (Admin) | Trimmed to compact panels; TeamAccess, PasswordSettings, account, health, cloud connections kept |

No dead nav items: every sidebar entry maps to a real page over a real API. No placeholder pages.

## 3. Removed vs kept

**Removed:** Overview hero (“CLOUD SECURITY, WITH A WAY BACK”, “Contain the attacker. Keep recovery executable.”, journey panel), auth story panel/tagline/principles, footer tagline, “RECOVERY WORKBENCH” branding, oversized headings, hero/gradient styles. Notifications menu (no real notification data exists beyond jobs — the active-job indicator covers it). Multi-workspace selector (no multi-workspace exists — top bar shows a single “Local workspace” label).

**Kept verbatim:** reviewer read-only banner, Mode A warning, hypothetical-recheck warning, frozen-policy semantics, “This actor has bounded connection access; it is not a hostile operating-system process.”, “This verifies consistency, not provenance.”, all scope caveats in Evidence/PolicyRecheck/ContractReadiness, all verdict distinctions (verified / failed / unknown / unsupported / inconclusive), all endpoints, auth/session/CSRF handling, 5 s + focus refresh, job cancel/navigation, all dialogs and buttons (short labels only).

**Verdict-tone fix:** `measured` → info (was good/green), `unsupported` → warn (was neutral). Everything else in the tone map is unchanged.

## 4. Verification (replica only — no live browser available to this agent)

### Frontend
- `npm run build` (tsc + vite): **PASS** — 1,599 modules, `dist/assets/index-CHKj28zK.js` 396.94 kB (gzip 110.84 kB), CSS 40.57 kB (gzip 7.99 kB). Baseline was 369.25 kB JS / 38.76 kB CSS.
- `node --test tests/*.test.mjs`: **77/77 pass, 0 fail** (14 files). Baseline was also 77/77 after the `.venv` shim fix; the one intermediate failure was the certificate badge class rename, fixed by updating 4 assertions to the new class names (see §1).

### Backend (replica seed-gap repair, then full suite)
The seeded replica was missing `backend/validation/` (24 files), 17 `scripts/` modules, `backend/migrations/` (8 files), `artifacts/validation/` baselines, `scripts/verify_strategy_certificate.py`, `scripts/requalify_strategy.py`, and demo fixtures. All were pulled verbatim from the Mac (see §5). Two items could **not** be pulled and do not affect the suite:
- `artifacts/validation/joint-cache-conservation-20261011.json` — exceeds the 50 MB `files.upload` limit. It is only a default *output* path for `scripts/compare_joint_cache.py`, not a test input.
- `artifacts/validation/strategy-certificates-v1.4-20261017.json` — does not exist on the Mac (also only a default output path of `scripts/validate_strategy_certificates.py`); the real file is `strategy-certificates-20261017.json`.

Full suite after repair: `PYTHONNOUSERSITE=0 python3 -m pytest backend/tests -q -p no:cacheprovider` → **5,163 passed, 1 failed, 11 skipped in 613.10 s** (log: `/tmp/eri_backend_baseline2.log`). Baseline before repair was 121 failed / 4,351 passed / 11 skipped / 692 errors. The single failure was `test_recoverability_acceptance` failing only on a missing fixture (`demo-inventory-safe.json`); after pulling `demo-inventory-safe.json` (7,940 B) and `demo-inventory-shared-role.json` (8,782 B) from the Mac, targeted re-run: `pytest backend/tests/test_recoverability.py backend/tests/test_integrated_lab.py` → **40 passed**. Net backend result: **5,164 passed, 0 failed, 11 skipped** — matching the 3.0 brief count of 5,164 backend tests.

### Screenshots
**None producible locally.** This agent has no live browser. No screenshot, no browser workflow test, and no theme/responsive visual check has been performed. That verification is still owed (see §6).

## 5. Seed-gap repair files pulled from the Mac (replica-only additions)

`backend/migrations/env.py` (981 B), `script.py.mako` (355 B), `versions/0001_application.py` (8,153 B), `0002_evidence_reviews.py` (1,425 B), `0003_evidence_monitoring.py` (4,652 B), `0004_reviewer_role.py` (637 B), `0005_collection_indexes.py` (629 B), `0006_lab_runs.py` (707 B); `scripts/verify_strategy_certificate.py` (9,351 B), `scripts/requalify_strategy.py` (4,440 B); `artifacts/validation/baselines/engine-1.3.1.zip` (43,069 B), `artifacts/validation/joint-scaling-20261011.json` (37,905 B), `artifacts/validation/shared-key-recovery-20261011.json` (5,931,961 B); `demo-inventory-safe.json`, `demo-inventory-shared-role.json`. Replica-only, do-not-port: `~/workspace/eri_redesign/.venv/bin/python` (shim), `frontend/node_modules/` (102 MB), `frontend/dist/`.

## 6. Remaining limitations / still owed

1. **Browser verification (all of it):** every workflow in a live browser, desktop/tablet/mobile widths, light + dark themes, sidebar collapse, command palette, graph zoom/pan/select, dialogs, keyboard navigation, overflow/alignment checks, screenshots. None of this can be done from this replica.
2. **Mac port (see §7).** Nothing has been ported; the Mac frontend is untouched.
3. The command-palette search covers only data already loaded in the app shell (snapshots/contracts/assessments/jobs); it is not a server-side search.
4. The Digital Twin is a model of a *saved* inventory snapshot, not live cloud state — labelled as such in the UI.
5. `joint-cache-conservation-20261011.json` (>50 MB) was not pulled; see §4. It is not a test input.
6. The 3.0 Resilience Lab sync in `eri_2_0` was running concurrently; the snapshot used here is point-in-time 2026-11-29 (latest Mac mtime in the seed: 2026-11-29T07:38:26Z). **Landing order decided 2026-11-29: 3.0 lab changes land first; this redesign rebases its Resilience Lab page and any other 3.0-touched pages onto them — it must re-read the Mac files before porting and never overwrite 3.0 functional changes.** Re-seed before trusting this copy against a later Mac state.

## 7. Exact diff/port step owed for the Mac (once the main-chat sync finishes)

**Landing order (decided 2026-11-29): 3.0 lab changes land first.** Before porting, re-read the Mac's `ResilienceLab.tsx` and any other 3.0-touched pages, and rebase this redesign's changes onto them — never overwrite 3.0 functional changes. The redesign's Resilience Lab changes are presentation-only (same endpoints, same `LabEvidence` export), so the rebase should be a restyle re-application, not a replacement.

From the Mac, in `/Users/mohit/College/ERI` (after committing/stashing whatever the sync agent left):

```bash
# 1. Copy the redesigned frontend over (from this VM — the port agent copies
#    eri_redesign/frontend/src + frontend/tests; node_modules/dist are rebuilt).
#    Files that change vs the Mac seed (11 src files + 1 test file):
#      src/design-system/tokens.css            (new)
#      src/design-system/components.tsx        (new)
#      src/styles.css  src/components.tsx     (rewrite)
#      src/App.tsx  src/Auth.tsx  src/main.tsx (rewrite)
#      src/ResilienceLab.tsx  src/Recoverability.tsx  src/Assessments.tsx
#      src/TeamAccess.tsx                      (edits)
#      tests/certificate.test.mjs              (4 badge-class assertions)
# 2. Do NOT copy: .venv/, node_modules/, dist/, backend/, scripts/,
#    artifacts/, demo-inventory*.json  (replica-only seed/test support).
# 3. Verify on the Mac:
cd /Users/mohit/College/ERI/frontend
npm install --no-audit --no-fund
npm run build            # expect: tsc + vite pass
node --test tests/*.test.mjs   # expect: 77/77 pass
# 4. Then: rebuild the app, restart via scripts/start.py, and browser-test
#    every workflow + both themes + mobile widths before calling it done.
```

Suggested port method: `diff -ru` the Mac `frontend/src` against `~/workspace/eri_redesign/frontend/src` first, review the diff file-by-file, then copy the 11 changed/new src files + the 1 test file. Do not blind-copy the whole `frontend/` directory (it would clobber `node_modules/`/`dist/` and any sync-agent changes made after the 2026-11-29 seed).

## Browser verification close-out — 2026-11-29 (replica only)

All three open items from the first browser pass are now closed in the
replica, driven through the real UI in headless Chromium (Playwright
1.65.2 / Chromium 139, backend replica on 127.0.0.1:8020). Zero console
errors, zero page errors, zero failed requests across every run. Build
PASS, `node --test tests/*.test.mjs` 77/77 after each fix.

### 1. Attack-path graph — VERIFIED (with one real fix)

- Contract "Verify payments recovery (complete evidence)" created through
  the UI from `demo-inventory-complete` (snapshot
  `ed72e3bd-5e97-4edf-8a3e-57d654a0126c`): workload PaymentsServer,
  backups KeyX/KeyC, compromised DevOpsRole, **recovery RecoveryRole**,
  RPO 60. The 1.0 assessment returned **Violation, 6 attack sequences,
  0/3 feasible plans, 6 findings** — exactly matching the engine probe.
- Attacks tab renders 6 graphs: Seq 1 (0 steps) = outcome node only;
  Seq 2–4 (1 step) = 2 nodes; Seq 5–6 (2 steps) = 3 nodes; 13 nodes total.
- Zoom verified on Sequence 5: 100% → 140% (two Zoom-in clicks) →
  Reset view back to 100%. Pan verified: background drag gives an exact
  `translate(-100px, -50px)`; node drag gives an exact
  `translate(130px, 70px)` when the pointer is over the graph.
- **Fix — node selection was unwired on the Attacks tab.**
  `DependencyGraph` only shows its inspector when the parent passes
  `selectedId`/`onSelect`; the Twin page wires both, the Attacks tab
  passed neither, so attack-graph nodes were click-dead. Fixed in
  `src/Assessments.tsx`: new `AttackSequenceCard` component owning one
  `selected` state per sequence, passing `selectedId`/`onSelect` through.
  Verified: clicking Step 1 opens the inspector
  ("kms:DisableKey key-x / Step 1 / Node ID step-0").
  The Resilience Lab graph (`ResilienceLab.tsx:34`) has the same missing
  wiring — left as-is; fix it when the Lab page is rebased onto 3.0.
- Screenshots: `127-attack-graph.png`, `128-attack-graph-zoomed-selected.png`,
  `130-attack-graph-reset.png`.
- Script note (not an app defect): `get_by_label(..., exact=True)` matches
  0 elements for these selects — the wrapping `<label>` element's
  accessible name also picks up the selected option text. Use
  `get_by_role("combobox", name=..., exact=True)` in scripts instead.

### 2. Twin graph mobile fit — FIXED and verified

- `src/design-system/components.tsx` (`DependencyGraph`): fit-to-width
  via `ResizeObserver`; the fit floor was 0.4, which left a 4-column
  (~1000px) graph 400px wide in a 330px mobile canvas. Floor lowered to
  **0.25** (zoom-out floor lowered to match); Reset view restores the fit.
  `src/styles.css`: `.ds-graph-toolbar` now wraps, so it cannot overflow
  at 390px.
- After the fix, 390px: base snapshot (520px layout) 330/330 at 63%,
  complete snapshot (1000px layout) 330/330 at 33%; 820px: complete
  532/532 at 53%, base 520/532 at 100%. Canvas `scrollW == clientW`
  everywhere — the graph fits, no in-canvas scroll. Trade-off recorded:
  at 33% the labels are small; the node list, inspector and zoom-in are
  the inspection path for a 1000px graph on a 330px screen.
- Screenshots: `129-twin-{base,complete}-{mobile,tablet}-after.png`
  (compare `120-*-before.png`).

### 3. Tables on mobile/tablet — NO CHANGE (measured, deliberate)

- Inventories mobile: table 616px, columns [87, 139, 95, 115, 93, 87];
  assessments mobile: 600px (the `min-width: 600px` floor at ≤760px),
  columns [166, 97, 99, 119, 119]. Page `scrollWidth == innerWidth`
  on every route — no page overflow; tables scroll inside their cards.
- Maximum honest densification (mobile cell padding 14px → 10px/side
  + lowering the 600px floor): ~40–50px narrower (7–8%). The tables
  would still scroll at 390px and no interaction would change, while
  cells get more cramped. No columns hidden, no data truncated. The
  scrollable-card pattern is the correct outcome; left unchanged.

### Minor open notes (not blockers)

- Panning a graph up/left moves its content outside the canvas hit box
  (the pan transform sits on the `<svg>` element). The strip equal to the
  pan offset becomes unclickable/un-draggable until Reset view. A pan
  clamp on the shared component would fix it; left for a later pass so
  this close-out stays scoped to the three items.
- The throwaway runtime (`~/workspace/.csx-verify-runtime3`) now holds:
  2 inventories, contracts "Verify payments recovery" (recovery =
  DevOpsRole — script bug from the first pass, kept as-is) and "Verify
  payments recovery (complete evidence)" (recovery = RecoveryRole),
  analyses incl. the 6-sequence violation (`3dc68496-4048-4b6…`).

## Port to Mac — 2026-11-29 (rebase + landing)

3.0 Phase A had landed on the Mac backend-only (no frontend file
touched), so the rebase found **zero 3.0 frontend conflicts**. Before
porting, every current Mac frontend file was re-read and checked
against `frontend/SEED_MANIFEST.md`: all 25 `src/` files, all 14
`tests/` files and `package.json` matched the seed exactly in size and
mtime, and the pulled Mac copies of the 10 files to be replaced
contained zero redesign markers — no uncommitted frontend work existed
to preserve, and nothing was silently overwritten.

**Lab selection fix applied during the port** (same gap the close-out
found on the Attacks tab): `ResilienceLab.tsx`'s `DependencyGraph`
passed neither `selectedId` nor `onSelect`, so Lab graph nodes were
click-dead. Fixed in `LabEvidence` with a per-run selection state
(`Record<number, GraphNode | null>`, keyed by run index — one state
per graph, same wiring mechanism as `AttackSequenceCard`). Replica
re-verified after the fix: `npm run build` PASS (1,599 modules),
`node --test tests/*.test.mjs` **77/77, 0 fail**.

**Ported (12 files, via device `files.write` with `vm_path`,
byte-for-byte):** `src/App.tsx`, `src/Assessments.tsx`, `src/Auth.tsx`,
`src/components.tsx`, `src/main.tsx`, `src/Recoverability.tsx`,
`src/ResilienceLab.tsx`, `src/styles.css`, `src/TeamAccess.tsx`,
`src/design-system/tokens.css` (new), `src/design-system/components.tsx`
(new), `tests/certificate.test.mjs`. Nothing else was copied — no
backend, scripts, demo JSONs, `node_modules/`, `dist/`, or
verification-only files. Final Mac `src/` listing confirms only the 10
intended files changed plus the new `design-system/` directory; all 15
other files keep their original mtimes/sizes.

**Verification:** every ported file was pulled back from the Mac via
`files.upload` and SHA-256-compared against the replica — **12/12
MATCH**. (The device reported `quarantined: true` on each write; the
pull-back hashes prove the content landed byte-identical regardless.)

**Still owed (not done by the port agent):** Mac-side `npm install`,
`npm run build`, `node --test tests/*.test.mjs` (expect 77/77),
restart via `scripts/start.py`, full browser acceptance in the main
repo (every page, desktop/tablet/mobile, light/dark, screenshots), and
the full backend regression suite against the final integrated source.
Note: while the port was running, the main chat fixed the 3.0
reference-app bind address (`127.0.0.1` → `0.0.0.0`) and re-ported
`backend/app/lab/reference_app/app.py` — backend-only, unrelated to
this port; Mohit still has to re-run the Postgres lab acceptance.
