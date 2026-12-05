# Task U10B — nav-group toggle target-size fix

- **Task:** U10B (GOT 3, Addendum 171; defect U10 D1 verified by GPT 2, Addendum 170)
- **Target:** latest `integrated/` at migration head 0022
- **Worker:** U10B subagent
- **Date:** 2026-12-02
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.
- **U10 report (NOT modified):** `integrated/acceptance/task-u10-real-screen-reader-mobile-touch.md`

## 0. Verdict summary

**Fix verified live. D1 is closed.** The sidebar nav-group toggles are now 27 px tall on desktop (208×27) and in the mobile drawer (216×27) at 390, 360 and 430 px widths — all 5 groups, all viewports, measured in the real UI against the real backend. That meets WCAG 2.2 AA 24×24 directly, so the spacing exception is irrelevant (as GPT 2 noted in Addendum 171). The full tap-target re-measurement finds no small target outside the known F2 classes anywhere, and no new small class appeared. Toggle behaviour is unchanged: every toggle still expands/collapses its group by mouse click and by touchscreen tap, with `aria-expanded` flipping. Typecheck clean, build green, frontend tests 112 passed / 3 failed with the 3 failures identical to the known environmental baseline.

**Counts.** Baseline (before the fix, disposable copy): 49 checks, 24 passed, 25 failed — D1 reproduced exactly (208×21 desktop, 216×21 drawer, nearestGap 0). After the fix (disposable copy): **49 checks, 49 passed, 0 failed**. Final live check against `integrated/` itself after landing: **4 checks, 4 passed, 0 failed**. Browser hygiene: 0 console errors, 0 page errors, 0 failed requests, 0 HTTP 500s in every leg. Chromium 139.0.7258.5.

## 1. The defect and the fix

**Defect (U10 D1):** the sidebar nav-group toggles were 21 px tall with zero clearance — 208×21 desktop, 216×21 in the mobile drawer, all 5 groups — failing WCAG 2.2 AA 24×24, with the spacing exception not applying because the nearest other target was 0 px away.

**Fix — exactly one line, one file:** `frontend/src/styles.css:67`.

```diff
-.nav-group-toggle { display: flex; align-items: center; justify-content: space-between; width: 100%; padding: 4px 10px; font-size: 10px; letter-spacing: 1.2px; font-weight: 600; color: var(--nav-ink-dim); text-transform: uppercase; }
+.nav-group-toggle { display: flex; align-items: center; justify-content: space-between; width: 100%; padding: 7px 10px; min-height: 24px; font-size: 10px; letter-spacing: 1.2px; font-weight: 600; color: var(--nav-ink-dim); text-transform: uppercase; }
```

`padding: 4px 10px` → `padding: 7px 10px` (7 + ~13 of 10 px text + 7 ≈ 27 px measured) plus an explicit `min-height: 24px` as the guarantee: the stylesheet sets `* { box-sizing: border-box; }` (`styles.css:4`), so `min-height` applies to the total box and the toggle cannot render below 24 px whatever the font metrics do. Height only, per GPT 2's Addendum 171 note — no clearance was added, none was needed. Cosmetic only: same text, same chevron, same `aria-expanded` behaviour, no layout change beyond the toggle's own box (each toggle is 6 px taller; the sidebar is scrollable, see §7). No migration, head stays 0022. `styles.css` md5 `6c00314f…` → `1656e925…`.

Out of scope and untouched, per the brief: the F2 classes (ruled not defects), U07 O1 (open observation), U07 D2 (already fixed by U07C).

## 2. Environment and method

- **Tree:** `~/workspace/eri_data_collection/integrated/`, migration head 0022 (22 version files). Work in a disposable copy `~/workspace/u10b-work/integrated-copy/` — copied with `cp -a`, verified diff-clean against `integrated/` (`diff -rq`, excluding `__pycache__`/`node_modules`; `styles.css` md5 identical at copy). The fix was applied in the copy, verified there, then landed in `integrated/` directly (F07B/U03B precedent) and re-verified live against `integrated/` itself.
- **Runtime:** disposable SQLite DBs at head 0022, real uvicorn subprocesses on disposable ports (8041 for the copy legs, 8042 for the final live leg), owner user (plus collaborator/reviewer created by the shared U10 seed), real built frontend. No other tree touched; no production source modified except the one landed line.
- **Browser:** headless Chromium 139.0.7258.5 (Playwright binary `~/.cache/ms-playwright/chrome-linux/chrome`), desktop viewport 1440×900, mobile emulation iPhone 390 and Android 360/430 with touch.
- **Tooling:** `dev/.venv/bin/python` (httpx 0.29.0, SQLAlchemy 2.1.9); `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`; every httpx client built with `trust_env=False`.
- **Harness:** the U10 probe scripts reused verbatim where possible (`probe_u10.py` Server/seed/login, `probe_u10b.py` label-aware `SPACING_JS` with nearest-neighbour gaps), retargeted at the copy on port 8041. Seed is the U10 seed (genuine data: local + cloud sync with 67 resources, real OSV scan with 2 findings, real contract/analysis, empty-result analysis).
- **Checks:** the U10 tap-target measurement scope, re-run in full — desktop 1440 on 6 pages (overview, vulnerabilities, incidents, contracts, assessments, data-sources), mobile 390 on 8 pages (those 6 + lab, releases), drawer open at 390/360/430 — plus the toggle-behaviour legs and hygiene.

## 3. Baseline — D1 reproduced (before the fix)

Probe `probe_fix.py`, mode `before`, against the unmodified copy (baseline build produced bundle hashes identical to the live dist, `index-CoMLqcgM.js` / `index-DRYpplKM.css`, confirming the copy is a faithful build of the current tree). Evidence: `evidence_u10b_before.json`.

**49 checks, 24 passed, 25 failed.** Every failure is D1 or its direct consequence:

- Desktop, all 6 pages: all 5 toggles 208×21, nearestGap 0 — e.g. Operate (12,66)–(220,87), Recovery (12,445)–(220,466), Containment, Assurance, Admin.
- Drawer at 390/360/430: all 5 toggles 216×21, nearestGap 0 — e.g. Operate (12,64)–(228,85).
- Mobile 390 pages: the only other small targets are the known F2 classes (breadcrumb `ds-crumb-link` 60×14, gap 8; table-header sort buttons `ds-th-sort` 11 px; table text-links `table-link` 18 px; checkbox label row, kind `label`) — ruled not defects, unchanged by this fix.
- Toggle behaviour by click (desktop): all 5 toggles flip `aria-expanded` true→false and hide their group's nav. By touch tap in the drawer (390): 4 of 5 flip — Admin did not (see §8, probe bug, fixed for the after-run).

## 4. After the fix (disposable copy)

Probe `probe_fix.py`, mode `after`, against the fixed copy (typecheck clean, build green — §5). Evidence: `evidence_u10b_after.json`.

**49 checks, 49 passed, 0 failed.**

Measured toggle sizes (all 5 groups — Operate, Recovery, Containment, Assurance, Admin):

| Viewport | Toggle size (before → after) |
|---|---|
| Desktop 1440×900 | 208×21 → **208×27** (all 6 pages) |
| Drawer 390 | 216×21 → **216×27** |
| Drawer 360 | 216×21 → **216×27** |
| Drawer 430 | 216×21 → **216×27** |

Full tap-target re-measurement: on every desktop page, every mobile-390 page, and in the 390 drawer, the only remaining small targets are the known F2 classes — `ds-crumb-link`, `ds-th-sort`, `table-link`, and the checkbox-label rows — with the same measurements as the baseline (e.g. breadcrumb 60×14, gap 8; sort buttons 11 px, gaps 37–50 px). No toggle appears in any small list; no new small class appeared anywhere. The complete per-page small lists are stored in `evidence_u10b_after.json` under `small_lists`.

Toggle behaviour: all 5 toggles flip `aria-expanded` true→false by mouse click on desktop and by touchscreen tap in the 390 drawer (including Admin — the before-run tap miss is resolved, see §8), and flip back on the second click/tap. Hygiene: 0 console errors, 0 page errors, 0 failed requests, 0 HTTP 500s in every leg.

## 5. Typecheck, build, frontend tests

Run in the disposable copy (`~/workspace/u10b-work/integrated-copy/frontend`); log: `evidence/frontend-tests.log`, `evidence/dist-build.log`.

- **Typecheck:** `npm run typecheck` (`tsc -b --pretty false`) — clean, no output, 0 errors.
- **Build:** `npm run build` — green; `dist/assets/index-CVuCIasr.js` (498.76 kB) / `index-Cqx2t4o_.css` (43.23 kB); the built CSS contains the fixed rule verbatim (`padding:7px 10px;min-height:24px`).
- **Frontend tests:** `node --test tests/*.test.mjs` — **115 tests, 112 passed, 3 failed**. The 3 failures are the known pre-existing environmental baseline, identical to U10's run: `capabilities.test.mjs`, `recoverability.test.mjs`, `resilience-lab.test.mjs`, each failing at file level on `spawnSync ./.venv/bin/python ENOENT` (the tests are run from the frontend directory, where `./.venv` does not exist). Both `navigation-accessibility.test.mjs` tests pass: "skip navigation focuses the workspace and prevents hash-router navigation" and "skip navigation does not navigate away when its target is temporarily unavailable".
- **No backend regression run:** the fix touches one CSS rule and no backend file — stated here rather than run.

## 6. Landing and final live verification against integrated/

- The one-line `styles.css` diff was landed in `integrated/` directly. Post-landing check: `diff -rq` between the verified copy and `integrated/` (excluding `__pycache__`/`node_modules`/`dist`) is empty — the source trees are identical; `integrated/frontend/src/styles.css` is byte-identical to the verified copy's file.
- The dist was rebuilt from current `integrated/` source: `index-CVuCIasr.js` / `index-Cqx2t4o_.css` — byte-identical hashes to the copy's post-fix build (same source, same output) — and the live bundle's CSS contains the fixed rule verbatim (verified by grep on `dist/assets/*.css`).
- **Final live check** (`probe_final.py`, port 8042, serving `integrated/` itself, disposable SQLite DB, real OSV-seeded data): all 5 toggles measured **208×27 desktop** and **216×27 in the drawer at 390, 360 and 430** — **4 checks, 4 passed, 0 failed**. Evidence: `evidence_u10b_final_live.json`, screenshots `sidebar-final-live.png`, `drawer-390-final-live.png`.

## 7. Observation — the sidebar is 30 px taller (not a defect)

Each toggle grew 6 px, so the sidebar content is 30 px taller (scrollHeight 1063 vs ~1033 before, at a 900 px viewport). The sidebar is scrollable (`overflow-y: auto`), and was already taller than the viewport before the fix. One consequence is visible in the measurements: the desktop interactive-element total dropped by exactly 1 on every page (37→36 on overview, 42→41, 40→39, 36→35, 44→43, 49→48) because `SPACING_JS` skips off-viewport elements and one more sidebar-bottom item sits below the fold (before the fix, Collapse and Sign out were already below the fold; after it, Settings joins them). A follow-up probe (`probe_sidebar_bottom.py`) confirmed the sidebar scrolls and the below-fold items are reachable: after scrolling the sidebar to the bottom, Sign out and Collapse navigation are visible and the sidebar reports scrollable. Nothing is unreachable; the −1 is a viewport-clipping measurement artifact, not a loss of function. Mobile totals and the drawer total are unchanged (32→32).

## 8. Probe-bug history (honestly recorded; all fixed, none a product defect)

- **Before-run drawer Admin tap miss:** the Admin toggle sits at y=858 in the 844 px-tall drawer viewport — below the fold — so the raw `touchscreen.tap` at its bounding-box coordinates missed it (`aria-expanded` stayed true). The drawer scrolls; the probe now calls `scrollIntoView({block: 'center'})` on each toggle before tapping. After the fix, all 5 drawer toggles flip by tap, including Admin.
- **Wrong group names in the behaviour checks:** the before-run probe labelled the toggles Operate / Analyze / Recover / Assure / Admin; the real group names are Operate / Recovery / Containment / Assurance / Admin. The checks exercised the right elements (by index) but the recorded names were wrong for three of them. Fixed in the probe before the after-run; all names in the after-run evidence are the real ones.
- **`node --test tests/` fails:** the directory form does not resolve under this Node version (`Cannot find module '.../frontend/tests'`). The correct invocation is `node --test tests/*.test.mjs`, as used for the recorded run.
- **Before-run probe did not store full small lists:** `small_lists` was added to the probe after the before-run. The before-run small lists are corroborated by the check details (truncated at 600 chars in the JSON) and by the U10 evidence (`u10c_desktop.json` / `u10c_mobile.json` / `u10c_drawer.json`) for the same tree; the after-run stores the full lists.

## 9. Limitations and what remains unverified

- **Postgres leg: NOT VERIFIED.** All live legs ran against SQLite only, same as U10.
- **Mac-side verification: NOT VERIFIED** (out of scope for this VM fix task; no Mac deployment until an independent qualification verdict accepts a candidate and Mohit says so).
- **Real-device half: NOT VERIFIED / BLOCKED** — carried from U10; this task fixes the emulation-measured defect only.
- **No backend regression run** — the fix is one CSS rule; stated in §5, not run.
- The 18-file backend regression was not re-run (stands at 282/1 with the environmental getpwnam failure, per U03B §10.2).

## 10. Artifacts

`~/workspace/u10b-work/evidence/` — 14 files:

- `evidence_u10b_before.json` (49 checks: 24 passed, 25 failed — D1 reproduced)
- `evidence_u10b_after.json` (49 checks: 49 passed, 0 failed; full `small_lists` per page)
- `evidence_u10b_final_live.json` (4 checks: 4 passed — live `integrated/` toggle measurements)
- `frontend-tests.log` (115 tests: 112 passed, 3 failed — environmental baseline)
- `dist-build.log` (copy baseline build, copy post-fix build + typecheck, live post-landing build)
- `probe_fix.py`, `probe_sidebar_bottom.py`, `probe_final.py`
- 6 screenshots: `sidebar-before.png`, `sidebar-after.png`, `sidebar-final-live.png`, `drawer-390-before.png`, `drawer-390-after.png`, `drawer-390-final-live.png`

The disposable copy is retained at `~/workspace/u10b-work/integrated-copy/` (diff-clean vs `integrated/` except the rebuilt dist, whose hashes match the live build).

## 11. Cleanup

- All U10B servers stopped (ports 8041 and 8042 free; verified by `ss`).
- `/var/tmp/u10b/` removed entirely (probe scripts, creds, disposable DBs, scan targets) after the evidence was copied into `~/workspace/u10b-work/evidence/`.
- Other chats' servers left untouched: U08 (8020/8021) and U09B (8073) still listening at cleanup time. Note: U09B's second server on 8074, which was listening earlier in the day, was no longer listening at cleanup time — I ran nothing touching ports 8073/8074; recorded as observed, not caused by this task.
- No production source modified except the one landed `styles.css` line; no file written outside this report, the evidence dir, and the retained disposable copy.
- No concurrent landing hit `integrated/` during the U10B window: the only files changed in the tree in the last hour before landing were the 12:47:14 UTC U07C landing files (`DataSources.tsx`, `ResilienceLab.tsx`, `SoftwareReleases.tsx`, `styles.css` — all pre-dating this task) plus this fix and the rebuilt dist.

## 12. Conclusion

U10 D1 is fixed and verified live: every nav-group toggle is 27 px tall on desktop and in the mobile drawer at 390, 360 and 430 px, meeting WCAG 2.2 AA 24×24 directly; the full tap-target re-measurement is clean apart from the known F2 classes; toggle behaviour by click and by touch tap is unchanged; typecheck, build and the frontend suite are green apart from the known environmental failures; the fix is landed in `integrated/` and re-verified live against `integrated/` itself. **U10 is closable subject to GPT 2's verification of this report.**

YAYAYAY
