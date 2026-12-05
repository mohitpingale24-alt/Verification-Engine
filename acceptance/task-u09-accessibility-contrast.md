# Task U09 — Accessibility and Contrast (WCAG 2.2 AA)

- **Task:** U09 (GPT 1; hold GPT 2 Addendum 145)
- **Target:** latest `integrated/` at migration head 0022, live dist as built
- **Date:** 2026-12-02
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.

## 0. Verdict summary

**NOT COMPLETE — 4 genuine defects found.**

| # | Defect | Criterion | Scope |
|---|--------|-----------|-------|
| D1 | Light-theme sidebar focus indicator 2.63:1 vs 3:1 | WCAG 2.2 1.4.11 | All 18 pages, light theme only (dark 9.34:1 passes) |
| D2 | Default-state input/button borders 1.53:1 light / 1.74:1 dark vs 3:1 | WCAG 2.2 1.4.11 | All pages with inputs / default buttons, both themes |
| D3 | Twin SVG `role="img"` contains 3 focusable graph-node buttons | WCAG 2.2 4.1.2 (axe `nested-interactive`) | Populated twin, both themes |
| D4 | Import-inventory dialog file input has no accessible name | WCAG 2.2 1.3.1 / 4.1.2 (axe `label`) | Import dialog, both themes (markup, theme-independent) |

**What is clean.** 96 pages axe'd, 3 violations total (D3 ×2, D4 ×1). Zero `target-size` violations anywhere in the resume run — the first pass's 9 pages of nav-toggle violations are gone (U10B's fix, verified by re-measurement, §3). Zero axe `color-contrast` violations. ARIA sweep: 0 unnamed buttons, 0 unlabelled inputs (except D4), 0 images without alt, 0 unnamed links, 0 positive tabindex; landmarks and skip link present on every app page; no skipped heading levels. The 8 axe `incomplete` results were all closed by hand and pass (§5). The assessments-detail crash that blocked the first pass is gone (U09B fix verified in the resume run — the empty-result page renders the ErrorBanner, 0 violations, app stays mounted).

**No source file was modified by U09**, so no regression run is owed for this task. The tree changed underneath it (U07C, U07D, U08B, U08C, U10B landings) — each with its own verification; §1 records the exact tree the resume run measured.

## 1. Target state (resume run, 2026-12-02 ~21:10 IST)

- **Copy:** `~/workspace/u09-work/integrated-copy/`, rsynced from `integrated/` ~21:00 IST after the second VM replacement, `diff -rq` clean (excluding `runtime`, `__pycache__`, `node_modules`, `.venv`); `frontend/node_modules` symlinked to the live tree's.
- **Build:** copy build byte-identical to the live dist — JS `index-DYM3-DSk.js` md5 `696f49097894effff76fdf8fb695408f`, CSS `index-C5URBxMR.css` md5 `01ebf8f1643b6f22549823077caca47c`.
- **Source md5s:** `styles.css` `761efb32…` (includes U07B, U07C, U07D, U08B, U10B fixes), `design-system/tokens.css` `d6c06a22…`, `Assessments.tsx` `8947fa87…` (U09B fix), `main.py` `acb42c6f…`. Head 0022.
- **Servers:** copy on 127.0.0.1:8071 (populated) and 8072 (empty), `timeout 7200` uvicorn, same env as the U-series legs.
- **Data:** populated rebuilt from the U01 snapshot `~/workspace/u01-work/evidence/workspace.db` (5 sources, 2 inventories, 1 contract, the empty-result analysis `34ab5be3…`) + the healthy U04 analysis `c4adae8a…` transplanted (full detail render) + 1 incident seeded via API (`695e170f…`, "U09 axe probe incident"). Empty rebuilt from `~/workspace/u01-work/evidence/empty-workspace.db` (0/0/0, head 0022).
- **Resume history (honest):** the first axe pass (2026-12-02 ~11:19 IST, `evidence/axe_results.json`) ran against the pre-U07C/D, pre-U08B, pre-U10B tree and died at the assessments-detail crash — its 10 valid pages are superseded by the resume run except where §3 says otherwise. The first resume attempt (~18:09 IST) was wiped by the VM replacement at ~18:54 IST (`/tmp` + servers gone); the second resume re-ran the full matrix from durable workspace paths and is the authoritative result.

## 2. Method

- **axe-core** (`~/workspace/u09-work/axe/node_modules/axe-core/axe.min.js`) injected per page via `page.evaluate(AXE_SRC + "; axe.run(...)")` — the app's CSP is `script-src 'self'`, so `add_script_tag` with inline content is refused. Config: `runOnly` tags `wcag2a/wcag2aa/wcag21aa/wcag22aa`, `resultTypes` violations + incomplete. Script `~/workspace/u09-work/u09_axe_resume.py`, results `evidence/axe_results2.json`, log `~/workspace/u09-work/axe_resume.log`.
- **Matrix (96 pages):** auth (light) × populated/empty; 23 routes (the 22 app routes + `assessments-detail-healthy`) × light/dark × populated/empty = 92; 2 dialog states (Add data source, Import inventory), populated light. Chromium 139.0.7258.5 (Playwright binary), 1440×900.
- **ARIA sweep** on the same visits: landmarks, heading order, icon-only buttons without accessible names, unlabelled inputs, images without alt, links without names, `tabindex > 0`, skip-link presence.
- **Contrast:** 82 token pairs computed from `tokens.css` (`evidence/contrast_results.json`); the 7 below-threshold pairs resolved individually (§4, §6). Live verification script `~/workspace/u09-work/u09_live_contrast2.py`, results `evidence/live_contrast.json`. The v1 live probe is VOID and not cited: programmatic `.focus()` never engages `:focus-visible` in Chromium (measured `outlineStyle: none`, width 0px), and it measured the topbar search input (`border: 0`, styles.css:95) and a `.primary` button (filled `--accent-fill`). v2 uses real Tab key presses, reads `.sidebar`'s background (the `<nav>` itself is transparent), and measures the `.search-field` wrapper, a plain dialog input, and a `.button:not(.primary)`.
- **Close-out probe** (`~/workspace/u09-work/u09_closeout.py`, `evidence/closeout.json`): twin focusables + SVG text contrast, lab `th` inspection, dialog text contrast, error-state page structure, import-dialog file-input wiring.
- **Boundaries (GPT 2, Addendum 145):** U08 owns the full tab-order walk (U09 stays on contrast + semantics + aria + focus visibility); U10 owns VoiceOver/real-device (U09 does none); zero axe violations alone is not a full-compliance claim.

## 3. Axe results

**Resume run: 96 pages, 3 violations, 8 incompletes (all closed, §5).** 0 failed requests, 0 HTTP 500s. 14 console errors, all `Failed to load resource: 404` — explained in §6 (empty-workspace detail URLs; not a defect).

| Workspace / theme | Pages | Violations |
|---|---|---|
| Populated light | auth + 23 | twin `nested-interactive` (D3) |
| Populated dark | 23 | twin `nested-interactive` (D3) |
| Empty light | auth + 23 | 0 |
| Empty dark | 23 | 0 |
| Dialogs (populated light) | 2 | import-inventory `label` (D4) |

**Target-size is closed.** First pass (pre-U10B tree): 9 pages with `target-size` violations, and the node detail shows every one was the 5 `.nav-group-toggle` buttons (21 px tall) — exactly U10's D1. Resume run (post-U10B tree, padding 7px + `min-height: 24px`): **zero `target-size` violations on any page in any theme or workspace.** The fix is verified by re-measurement, not by reading the diff.

**Crash is closed.** First pass: every page after assessments recorded 0 violations on BLANK pages (the `TypeError: Cannot read properties of undefined (reading 'mode')` white-screen). Resume run: assessments-detail (empty-result) renders the ErrorBanner with 0 violations and the app stays mounted; assessments-detail-healthy renders fully with 0 violations, both themes.

**No axe `color-contrast` violation anywhere.** The two contrast defects (D1, D2) are outside axe's text-contrast rule — focus indicators and component boundaries are not covered by it — which is why the token computation + live verification in §4 is the operative evidence, not the axe pass.

## 4. Defects

### D1 — Light-theme sidebar focus indicator 2.63:1 (WCAG 2.2 1.4.11)

The global rule `styles.css:12` — `button:focus-visible, a:focus-visible, … { outline: 2px solid var(--focus); outline-offset: 2px; }` — has no nav-specific variant. `--focus` is `#1668b4` in light theme; the sidebar background `--nav-bg` is `#16283a`. Token computation: **2.63:1 vs the 3:1 focus-indicator bar.**

Live verification (real Tab focus, light theme): the "Operate" nav-group toggle shows `outline: solid 2px rgb(22, 104, 180)` on sidebar `rgb(22, 40, 58)` = **2.63:1**. Dark theme: outline `rgb(143, 189, 230)` (`#8fbde6`) on `rgb(13, 20, 28)` (`#0d141c`) = **9.34:1 — passes.** The same `--focus` color on light surfaces passes (e.g. `#1668b4` on white ≈ 5.9:1), so the defect is specific to focused elements on the dark sidebar. Scope: all 18 pages, light theme. (U08B's topbar-search fix is a different element and is not implicated — it changes the search wrapper border, not the outline.)

### D2 — Default-state input/button borders 1.53:1 light / 1.74:1 dark (WCAG 2.2 1.4.11)

`styles.css:21` (`input, select, textarea { border: 1px solid var(--border-strong); background: var(--surface); … }`) and `styles.css:40` (`.button { border: 1px solid var(--border-strong); background: var(--surface); … }`) put a `--border-strong` border on a `--surface` background. Token computation: **1.53:1 light** (`#c9d2da` on `#ffffff`), **1.74:1 dark** (`#35495f` on `#16222e`) vs the 3:1 component-boundary bar.

Live verification, both themes: a plain dialog input (`Add data source` dialog) and a default button ("Stop") both measure **1.53:1 light / 1.74:1 dark**. The input's background equals the card background, so the border is its only boundary cue. Hover (`border-color: var(--faint)`) and focus (`--accent` + ring) states pass — the failure is the default state only. Scope: every page with a text input or a default button, both themes.

### D3 — Twin SVG `role="img"` with focusable descendants (WCAG 2.2 4.1.2)

Axe `nested-interactive`, populated twin, both themes. The node is `<svg width="520" height="176" … role="img" aria-label="3 nodes · 2 relationships">`; axe: "Element has focusable descendants." The descendants are the 3 graph nodes — `<g tabindex="0" role="button">` with proper `aria-label`s ("srcfiles, local_directory. local · local", "alpha.txt, local_file…", "beta.txt, local_file…"). The nodes are intentionally keyboard-focusable and operable (U08 leg E verified them) — the defect is the container's `role="img"`, which must not contain focusable content. The empty twin has no graph, so no violation there. Fix shape: drop `role="img"` (e.g. `role="group"` keeping the `aria-label`), or move the focusables outside the labelled image.

### D4 — Import-inventory file input has no accessible name (WCAG 2.2 1.3.1 / 4.1.2)

Axe `label`, populated Import inventory dialog (light; the input markup is theme-independent). The node is `<input type="file" class="sr-only" accept=".json,application/json">` — `tabIndex` 0 (keyboard-focusable), no `aria-label`, no `aria-labelledby`, not wrapped in a `<label>`. Its visible trigger is a button, "Choose an inventory export / JSON · up to 20 MB", which opens the file picker via JS — but the input itself, which a keyboard/AT user can tab to, has no name. The ARIA sweep independently flags the same input (1 unlabelled input, only one in the whole matrix). Fix shape: `aria-label` on the input, or `aria-labelledby` pointing at the trigger button.

## 5. Axe `incomplete` results — all closed by hand

| Incomplete | Pages | Resolution |
|---|---|---|
| `color-contrast` (twin) | populated light + dark, 8 nodes | SVG text fills vs the graph panel bg `rgb(248, 250, 251)`: edge labels "contains" 4.75:1, type labels 5.24:1, node names 16.12:1 — all ≥ 4.5:1. **Pass.** Axe cannot resolve backgrounds inside SVG. |
| `th-has-data-cells` (lab) | populated + empty, light + dark, 1 node | The advisories table has 0 rows (no advisories in this data); its 6 headers (Advisory, Severity, Dependency, Installed, Reported fixes, Affected releases) have no data cells because the table is legitimately empty. **Not a defect.** |
| `color-contrast` (dialogs) | add-source + import-inventory, 24 nodes each | Dialog text measured live: 5.48–16.88:1, all ≥ 4.5:1. **Pass.** Axe cannot resolve backgrounds through the modal scrim. |

## 6. Non-defects and explained observations

- **nav-ink-dim on nav-bg-soft 4.02:1 light / 4.14:1 dark** (below the 4.5:1 text bar): only realized by hovered nav **icons** — non-text content, 3:1 bar, passes. Not a defect.
- **`--border` on surface 1.27:1 light / 1.33:1 dark:** decorative separation between panels, not a component boundary. Not a defect.
- **tokens.css B9 claims independently verified:** nav-active-bar worst case 4.77:1 on nav-active-bg (matches the comment); dark `--accent` on `--surface` 6.34:1 (matches).
- **14 console 404s:** all on the empty server — the axe script visits the populated detail IDs there, and the API correctly 404s (`GET /api/data-sources/b425…`, `/api/inventories/9f27…`, `/api/analyses/34ab…`, `/api/contracts/aced…`). The app handles them with its not-found/error states. Expected probe behaviour, not a defect. 0 failed requests, 0 5xx anywhere.
- **Error-state assessments-detail (empty-result) has no `<h1>`:** the page renders only the banner "This assessment does not contain an evidence result. Try again" + back link. Observation, not a defect — the banner text is present and descriptive. (Empty-workspace detail pages DO render the page `<h1>` plus the not-found message.)
- **Auth page has an `<h2>` and no `<h1>`:** standalone login form. Observation, not a defect.
- **Skip link:** present on every app page; absent only on the auth pages (standalone login, no app shell). Expected.

## 7. ARIA sweep (all 96 pages)

Landmarks (`main`/`nav`/`header`) present on every app page. 0 unnamed buttons, 0 unlabelled inputs (except D4), 0 images without `alt`, 0 unnamed links, 0 positive `tabindex`. No skipped heading levels anywhere. The auth pages are the only ones without a skip link or an `<h1>` (§6).

## 8. Limitations

- No screen-reader or real-device testing — U10's domain (Addendum 145 boundary).
- Axe + manual contrast is not a full WCAG 2.2 AA compliance claim; it is the U09 scope as briefed.
- Dialogs axe'd in light theme only (D4 is markup, theme-independent; dialog text contrast verified live in light only — the dark-theme dialog text uses the same tokens, all passing at ≥ 4.5:1 in the token computation).
- The healthy assessments-detail page uses a transplanted U04 analysis row (`c4adae8a…`, 51 findings) — the U01 seed's own analyses are the empty-result one; no healthy analysis exists in the U01 data (the reassess route fails on the empty `contract_snapshot`).

## 9. Evidence

- `~/workspace/u09-work/evidence/axe_results2.json` — full 96-page resume matrix (75,481 bytes)
- `~/workspace/u09-work/evidence/axe_results.json` — first pass (superseded; kept for the target-size comparison)
- `~/workspace/u09-work/evidence/contrast_results.json` — 82 token pairs
- `~/workspace/u09-work/evidence/live_contrast.json` — v2 live measurements (D1, D2)
- `~/workspace/u09-work/evidence/closeout.json` — twin/lab/dialog/error-state close-out
- `~/workspace/u09-work/u09_axe_resume.py`, `u09_live_contrast2.py`, `u09_closeout.py` — the three probes
- `~/workspace/u09-work/axe_resume.log` — resume run log (96 lines)
- `~/workspace/u09-work/shots/u09-overview-light.png`, `u09-overview-dark.png` — populated overview screenshots
- Servers 8071/8072 (copy) + data in `/var/tmp/u09/` — ephemeral; the DBs are rebuildable from the U01 snapshots + the transplant + the incident seed recorded in §1.

YAYAYAY
