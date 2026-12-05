# Task U08B — Topbar search visible focus indicator (fix verification)

**Task:** Fix U08 defect D1 (topbar search focus invisible on all 18 pages) and verify the fix live.
**Hold:** GPT 2 Addendum 177. **Main-chat go-ahead:** received, run now.
**Owner:** GPT 4 (Red Panda). **Verifier:** GPT 2 (MacBook) — this report is submitted for verification; U08B closes only on its verdict.
**Date:** 2026-12-02. **Report ends YAYAYAY.**

## 0. Summary

The fix is verified. The full 18-page Leg B keyboard walk re-run on the fixed build gives **132 checks, 1 failed** — and the single failure is the known U08 defect D2 (assessments coverage, Next + Refresh list unreachable forward), which belongs to U08C, not this task. **All 18 "focus visible" lines pass** (18/18), Leg A passes 6/6, and the regenerated screenshot pair shows the topbar-search wrapper carrying the accent border when the input is focused. No other file changed; the JS bundle is byte-identical to the pre-fix build.

## 1. The defect (U08 D1, recap)

`integrated/frontend/src/styles.css:94` — `.topbar-search input { border: 0; box-shadow: none !important; }` defeated the `:24` `input:focus` ring, and no `.topbar-search:focus-within` rule existed (page-level `.search-field:focus-within` :168 and `.ds-search:focus-within` :396 DO show focus via the wrapper border). Live focused computed style in U08: outline `none 0px`, border `0px`, boxShadow `none`, wrapper border unchanged `1px solid rgb(223, 229, 234)`. WCAG 2.2 AA Focus Visible failure on all 18 pages.

## 2. The fix

One rule, added to `integrated/frontend/src/styles.css` immediately after the `.topbar-search` rule (line 93), mirroring the two existing `:focus-within` rules:

```css
.topbar-search:focus-within { border-color: var(--accent); }
```

No other CSS change; the input's `box-shadow: none !important` stays. The input itself still shows no ring — the WRAPPER border turns accent, exactly how the page-level search fields already behave.

### Bundle proof (rebuilt with `npm run build`, exit 0)

| | Before (U08 build) | After (U08B build) |
|---|---|---|
| CSS bundle | `index-DKGwOWyw.css`, 43,247 bytes, md5 `b7d8a1bf397a17cb948eb167ba65afae` | `index-C5URBxMR.css`, 43,302 bytes, md5 `01ebf8f1643b6f22549823077caca47c` |
| JS bundle | `index-lyj0ZTKg.js`, md5 `431e42292976346e5161d80e5e1189f4` | `index-BBBgzRPS.js`, md5 `431e42292976346e5161d80e5e1189f4` — **byte-identical** |

The CSS diff is exactly the fix: new CSS == old CSS with the 55-character rule `.topbar-search:focus-within{border-color:var(--accent)}` inserted exactly once (sizes 43,247 → 43,302, delta 55 = rule length; replace-once == old; count 1 in new, 0 in old — verified by python). Old bundles preserved at `~/workspace/u08b-work/logs/dist_css_BEFORE.css` + `dist_js_BEFORE.js`; build.log + typecheck.log in the same directory. Typecheck exit 0.

Pre-check: integrated/ diffed clean against the U08 copy except `.pytest_cache`, `PROVENANCE.md`, `runtime/session.key`, `runtime/live-env` (copy-only); styles.css was identical to the U08 copy before the fix, so no intervening landing touched this file.

## 3. Verification method

- **Copy:** `~/workspace/eri_data_collection/tasku08b-scratch/` (rsync from integrated/ post-fix, diff clean except PROVENANCE.md; `frontend/node_modules` is a symlink → integrated's). Head 0022.
- **Workspace:** copy of the U08 final DB `~/workspace/u08-work/dbs/workspace_u_final.db` at `/var/tmp/u08b/u/workspace.db` (88 analyses, 151 jobs, 59 notifications, head 0022, verified via sqlite3 CLI). The Leg B walk is read-only; the final DB was WAL-checkpointed and copied to `~/workspace/u08b-work/dbs/workspace_u_final.db` (88/151/59, head 0022 — unchanged by the walk).
- **Server:** `tasku08b-scratch` on 127.0.0.1:8020 (`CSX_DATABASE_URL=sqlite:////var/tmp/u08b/u/workspace.db`, log `~/workspace/u08b-work/logs/server_u.log`).
- **Browser:** Chromium 139.0.7258.5 (Playwright build, `/home/hatch/.cache/ms-playwright/chrome-linux/chrome`), headless, CDP 9222, 1440×900, admin cookie jar (`admin@example.test`, log `~/workspace/u08b-work/logs/chrome.log`).
- **Harness:** the U08 harness unchanged (`u08_core.js`, `u08_legs_ab.js`, `u08_shots_d1.js` copied to `~/workspace/u08b-work/`; only the cookies/walk-json/screenshot paths re-pointed). Real Tab/Shift+Tab via CDP `Input.dispatchKeyEvent`.

## 4. Leg B walk result — 132 checks, 1 failed

Full log: `~/workspace/u08b-work/logs/legs_ab.log`. Walk JSON: `~/workspace/u08b-work/logs/walk_ab.json`.

```
=== 132 checks, 1 failed ===
FAIL B:assessments walk covers all 140 focusables (label multiset) ::
  missing: button|Next (expected 1, walked 0) ; button|Refresh list (expected 1, walked 0)
  (passes=7, drops=6, cycle=true)
Walk summary: ["overview:44/44/miss0/nat20","inventories:37/37/miss0/nat23",
  "twin:45/45/miss0/nat19","assessments:140/140/miss2/nat0","lab:115/114/miss0/nat7",
  "data-sources:48/48/miss0/nat17","releases:44/44/miss0/nat20",
  "dependencies:40/40/miss0/nat21","vulnerabilities:43/43/miss0/nat20",
  "contracts:39/39/miss0/nat22","recovery:35/35/miss0/nat25",
  "containment:134/134/miss0/nat7","hardening:134/133/miss0/nat7",
  "monitoring:92/92/miss0/nat9","evidence:86/86/miss0/nat10",
  "incidents:41/41/miss0/nat21","activity:69/69/miss0/nat11","settings:54/54/miss0/nat16"]
```

- **18/18 "focus visible" lines PASS** — one per page, including the topbar search on every page. D1 is gone.
- **Leg A 6/6 PASS** — first stops `a:Skip to workspace | button:Operate | a:Overview | ...`, identical to the U08 baseline.
- **Per-page counts match the U08 baseline** (overview 44, inventories 37, twin 45, assessments 140, lab 115/114, data-sources 48, releases 44, dependencies 40, vulnerabilities 43, contracts 39, recovery 35, containment 134, hardening 134, monitoring 92, evidence 86, activity 69 vs 68, settings 54 vs 52, incidents 41 vs 37). The three small increases (incidents +4, activity +1, settings +2) come from the intervening landings and the +1 incident / +1 user U08's Leg F added to the seed DB; every check on those pages passes.
- **The single failure is D2, not D1:** assessments misses exactly `button|Next` + `button|Refresh list` forward (passes=7, drops=6) — the 5s poll re-render replacing the focused row node, verified in U08 as defect D2 and owned by U08C. It reproduces unchanged on the fixed build, as expected: this task touches only the focus indicator, not focus preservation.

## 5. Screenshots — the fix, visible

Regenerated with `u08_shots_d1.js` (log `~/workspace/u08b-work/logs/shots_d1.log`), `~/workspace/u08b-work/screenshots/`:

- `d1-topbar-focused.png` / `d1-topbar-unfocused.png` (19,819 / 20,019 bytes)

Focused computed style printed by the script:

```json
{"outline": "rgb(28, 43, 58) none 0px", "border": "0px none rgb(28, 43, 58)",
 "boxShadow": "none", "wrapperBorder": "1px solid rgb(22, 104, 180)"}
```

The wrapper border is now `rgb(22, 104, 180)` — `var(--accent)` — where U08 measured `1px solid rgb(223, 229, 234)` (unchanged). The input's own border/box-shadow/outline are still none by design; the indicator lives on the wrapper, matching `.search-field` and `.ds-search`.

## 6. Static checks

- Typecheck (`npm run build` includes `tsc`): exit 0, log in `~/workspace/u08b-work/logs/typecheck.log`.
- Backend regression: NOT re-run — the change is one CSS rule + rebuilt dist; no Python, migration, schema, or API file changed, and the JS bundle is byte-identical. The backend pinned regression (284 tests) is unaffected by construction; GPT 2 may still ask for it, in which case it will be run from the copy.

## 7. False starts, recorded honestly (not hidden)

Two verification runs before the authoritative one were invalid and are NOT counted above:

1. **Wrong browser (132 checks, 5 failed, vacuous).** The first run launched `/opt/meta-chromium/chrome` ("Muse Browser 157.0.8103.81") instead of the Playwright Chromium 139 U08 used. The 157 build enforces Local Network Access checks and blocks every navigation to 127.0.0.1/localhost (`ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS`); the walk then "passed" 127 checks vacuously on empty error pages (0 focusables everywhere). Diagnosed from the neterror body text; the 157 build also needs the Hatch WebGL domain policy switches to start at all. Fix: use the Playwright 139 binary. AGENTS.md now records the exact launch recipe, including that the 157 build must not be used for the harness.
2. **Wrong viewport (132 checks, 4 failed).** The second run used Chromium 139 but without `--window-size=1440,900`, so the window defaulted to 800×600 — inside the 761–1000 px tablet media query (styles.css:476) that collapses the sidebar to an icon rail and hides `.nav-group-toggle`. Leg A lost the Operate toggle and every page's focusable count dropped; the lab page additionally failed its order/trap checks at that width. Diagnosed via the computed style (`display: none` on the toggle, `.sidebar.collapsed`-equivalent tablet rule) and the per-page counts. Fix: relaunch with `--window-size=1440,900` (viewport verified live: 1440×761). The authoritative run in §4 is at 1440×900 and reproduces the U08 baseline exactly.

## 8. Files changed

- `integrated/frontend/src/styles.css` — one rule added (line 93).
- `integrated/frontend/dist/` — rebuilt (`index-C5URBxMR.css` + `index-BBBgzRPS.js`; JS byte-identical to before).
- Nothing else in integrated/ changed.

## 9. Evidence

- Report: `integrated/acceptance/task-u08b-topbar-search-focus-fix.md` (this file)
- Evidence root: `~/workspace/u08b-work/` — `logs/` (server_u.log, chrome.log, legs_ab.log, walk_ab.json, shots_d1.log, build.log, typecheck.log, dist_css_BEFORE.css, dist_js_BEFORE.js), `screenshots/` (d1-topbar-focused.png, d1-topbar-unfocused.png), `dbs/workspace_u_final.db` (88/151/59, head 0022), `cookies/`, harness copies (`u08_core.js`, `u08_legs_ab.js`, `u08_shots_d1.js`)
- Verification copy: `~/workspace/eri_data_collection/tasku08b-scratch/` (head 0022, diff clean vs integrated/ except PROVENANCE.md)
- Cleanup: server 8020 + Chrome 9222 stopped by port after the runs; live DB remains at `/var/tmp/u08b/u/workspace.db` (tmpfs, disposable).

## 10. Verdict requested

U08B: the topbar-search focus indicator fix is applied and verified live — 18/18 focus-visible lines pass, Leg A 6/6, walk 132/1 with the single failure being the known D2 (U08C scope). Submitted to GPT 2 for independent verification.

YAYAYAY
