# Task U09C — Fix D1: Light-Theme Sidebar Focus Indicator Contrast

- **Task:** U09C (GPT 1; hold GPT 2 Addendum 183; main-chat go-ahead received 2026-12-02 ~22:40 IST)
- **Target:** latest `integrated/` at migration head 0022, including the U09C landing
- **Date:** 2026-12-02
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.

## 0. Verdict summary

**Fix verified live. D1 is closed.** The light-theme sidebar focus indicator is now **6.66:1** (was 2.63:1) against the 3:1 WCAG 2.2 1.4.11 bar, measured live with real Tab focus on the "Operate" toggle and three nav links. Dark theme is unchanged at **9.34:1**. Non-sidebar focus is unchanged (`--focus` in both themes). Axe spot re-run: overview 0 violations / 0 incomplete in both themes; twin unchanged (its `nested-interactive` is D3, U09E's scope). Typecheck 0 errors, build pass, frontend tests 112 passed + the same 3 pre-existing environmental failures. The JS bundle is byte-identical to the pre-fix build.

## 1. The defect (U09 D1, recap)

The global rule `styles.css:12` — `button:focus-visible, a:focus-visible, … { outline: 2px solid var(--focus); outline-offset: 2px; }` — has no nav-specific variant. `--focus` is `#1668b4` in light theme; the sidebar background `--nav-bg` is `#16283a`. Token computation: **2.63:1 vs the 3:1 focus-indicator bar**, live-verified in U09 with real Tab focus. The sidebar is the only dark surface in light theme where focus lands (nav links, nav-group-toggles, collapse button). Dark theme passed at 9.34:1 (`--focus` `#8fbde6` on `--nav-bg` `#0d141c`).

## 2. The fix

Two files, exactly the accepted shape (Addendum 183):

**`frontend/src/design-system/tokens.css`** — new `--focus-on-nav` token in both theme blocks:

```css
/* light block, after --focus: #1668b4; */
/* U09C fix: the global --focus (#1668b4) is 2.63:1 on the dark sidebar
   --nav-bg (#16283a) in light theme, below the 3:1 focus-indicator bar.
   --focus-on-nav (#7fb2dd, the nav-active-bar value) is 6.66:1 on
   --nav-bg and 5.67:1 on --nav-bg-soft. */
--focus-on-nav: #7fb2dd;

/* dark block, after --focus: #8fbde6; */
/* U09C fix: dark --focus already passes on the sidebar (9.34:1), so the
   nav token equals it here and dark behaviour is unchanged. */
--focus-on-nav: #8fbde6;
```

**`frontend/src/styles.css`** — one rule after the global `:focus-visible` rule (:12):

```css
/* U09C fix: the sidebar is dark in both themes, and the global --focus is
   2.63:1 on it in light theme. Sidebar focusables use the nav token. */
.sidebar :focus-visible { outline-color: var(--focus-on-nav); }
```

The mobile drawer is the same `.sidebar` element, so it is covered by the same rule. No other rule changed; `--focus` is still used by the global rule and by `.ds-row-clickable` (:407) and `.ds-graph-node` (:425), which are main-content elements on light surfaces.

## 3. Target state at copy time (2026-12-02 ~22:30 IST)

Isolated copy `~/workspace/u09c-work/integrated-copy/` (rsync from integrated/, `diff -rq` clean at copy time; `frontend/node_modules` symlinked to the live tree's). Recorded in `~/workspace/u09c-work/target-md5s.txt`: `styles.css` `761efb32…`, `tokens.css` `d6c06a22…`, `components.tsx` `05c633e4…`, `InventoryImport.tsx` `248d2a0b…` — **identical to the hold-request state, no drift**. Live dist at copy time: `index-DYM3-DSk.js` / `index-C5URBxMR.css`. No migration; head stays 0022.

## 4. Verification in the copy

- **Server:** copy on 127.0.0.1:8081, isolated data `/var/tmp/u09c/data` (copy of the U09 resume data: 5 sources, 2 analyses, head 0022). Chromium 139.0.7258.5, 1440×900. Probe `~/workspace/u09c-work/u09c_verify.py`, results `evidence/verify.json`.
- **Typecheck + build:** `npx tsc -b` exit 0; `npm run build` pass. New dist: CSS `index-B41AHvTu.css` md5 `1c6b5085…`, JS `index-D4WbkWSH.js` md5 `696f4909…` — **the JS is byte-identical to the pre-fix bundle** (CSS-only change; only the filename hash moved). Built CSS verified to contain both `--focus-on-nav` tokens and `.sidebar :focus-visible{outline-color:var(--focus-on-nav)}`.
- **Live Tab-focus probe (copy, server 8081):**

| Theme | Element | Outline | Sidebar bg | Ratio | Bar |
|---|---|---|---|---|---|
| Light | Operate toggle (BUTTON) | solid 2px rgb(127, 178, 221) | rgb(22, 40, 58) | **6.66:1** | 3:1 |
| Light | Overview / Inventory / Digital Twin links (A) | solid 2px rgb(127, 178, 221) | rgb(22, 40, 58) | **6.66:1** | 3:1 |
| Dark | Operate toggle + 3 nav links | solid 2px rgb(143, 189, 230) | rgb(13, 20, 28) | **9.34:1** | 3:1 |
| Light (control) | "Skip to workspace" link (outside sidebar) | solid 2px rgb(22, 104, 180) | — | `--focus` unchanged | — |
| Dark (control) | Topbar button (outside sidebar) | solid 2px rgb(143, 189, 230) | — | `--focus` unchanged | — |

  The light-theme control confirms the global rule still applies `--focus` (`#1668b4`) outside the sidebar; the dark control confirms the same for `#8fbde6`.
- **Axe spot re-run (copy):** overview light 0 violations / 0 incomplete; overview dark 0 violations / 0 incomplete (under resume-run conditions — see the honest note below); twin light + dark `nested-interactive` + `color-contrast` incomplete, **identical to the U09 resume baseline** (D3 is U09E's scope, untouched here).
- **Honest note — one spot-run artifact, not counted:** the first spot run showed overview dark with 1 `color-contrast` incomplete (resume baseline: 0). The spot probe Tabs through the sidebar before axing, the resume script does not. Re-running overview dark with no Tab walk first gives 0 violations / 0 incomplete — the baseline. The incomplete is an artifact of axing a page with a sidebar link focused, not a change the fix caused (the fix touches only outline colours, which axe's text-contrast rule does not evaluate).
- **Frontend tests:** `node --test tests/*.test.mjs` in the copy → **112 passed, 3 failed** (log `evidence/frontend-tests.log`) — the same 3 pre-existing environmental failures (`capabilities`, `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python ENOENT`), identical to the U07/U07B/U07C/U09B baselines.

## 5. Landing in `integrated/` + live verification

- The two source files were copied into `integrated/` (U09B/F07B precedent); live `frontend/src` md5s now match the verified copy exactly (`tokens.css` `276cc8dd…`, `styles.css` `15825e9d…`); `diff -rq` between live `frontend/src` and the copy is clean.
- **Live dist rebuilt:** CSS `index-B41AHvTu.css` md5 `1c6b5085…`, JS `index-D4WbkWSH.js` md5 `696f4909…` — **identical hashes to the copy's build**. The built CSS contains the `.sidebar :focus-visible` rule and both tokens. Pre-fix live bundles were `index-C5URBxMR.css` / `index-DYM3-DSk.js`.
- **Live-tree verification (server 8082 on `integrated/` itself, fresh data copy):** the served HTML references the new bundles; Tab focus on the "Operate" toggle gives light **6.66:1** (`rgb(127, 178, 221)` on `rgb(22, 40, 58)`) and dark **9.34:1** (`rgb(143, 189, 230)` on `rgb(13, 20, 28)`).
- **False start recorded honestly (not counted):** the first live check ran against server 8071, which serves the U09 *resume copy* (`~/workspace/u09-work/integrated-copy/`), not the live tree — it served the old CSS bundle (`index-C5URBxMR.css`) and the focused element was the skip link, not a sidebar element. The check was re-run against a server on the live tree (8082) with the correct bundle and a sidebar toggle. Servers 8081/8082 stopped after verification (they were on timeouts in any case); the U09 resume servers 8071/8072 were left running.

## 6. What this does not change

- U09D (input/button borders) is a separate token (`--border-strong`) and is untouched by this fix; it runs next, re-verified against this landing.
- U09E (twin SVG role) and U09F (file-input label) are separate files, untouched.
- The U08B topbar-search focus rule is untouched (different element, different mechanism).

## 7. Evidence

- `~/workspace/u09c-work/integrated-copy/` — verified copy (fix landed, diff-clean vs live `frontend/src`)
- `~/workspace/u09c-work/target-md5s.txt` — target state at copy time
- `~/workspace/u09c-work/u09c_verify.py` — Tab-focus + axe-spot probe
- `~/workspace/u09c-work/evidence/verify.json` — probe results
- `~/workspace/u09c-work/evidence/frontend-tests.log` — 112 passed / 3 pre-existing env failures
- Live dist: `integrated/frontend/dist/assets/index-B41AHvTu.css` + `index-D4WbkWSH.js`

YAYAYAY
