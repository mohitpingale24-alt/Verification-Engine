# Task U09D — Fix D2: Default-State Input and Button Borders Below 3:1

- **Task:** U09D (GPT 1; hold GPT 2 Addendum 184; main-chat go-ahead received 2026-12-03 ~08:44 IST)
- **Target:** latest `integrated/` at migration head 0022, including the U09C, U09F and U09E landings
- **Date:** 2026-12-03
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.

## 0. Verdict summary

**Fix verified live. D2 is closed.** Default-state input and button borders are now **4.25:1 in light theme and 5.12:1 in dark theme** (were 1.53:1 / 1.74:1) against the 3:1 WCAG 2.2 1.4.11 bar, measured live with computed styles on a dialog input, a default button and a search-field wrapper in both themes. The hover feedback GPT 2 required is preserved by a changed hover rule (border → `--accent`, background → `--surface-hover`), confirmed live and visibly distinct in screenshots in both themes; focus stays distinct via its 2px ring. Axe spot: overview + inventories 0 violations / 0 incomplete in both themes. Typecheck 0 errors, build pass, frontend tests 112 passed + the same 3 pre-existing environmental failures. The JS bundle is byte-identical to the pre-fix build; only the CSS bundle changed.

## 1. The defect (U09 D2, recap)

Default-state input/select/textarea borders (`styles.css:21`) and `.button` borders (`styles.css:40`) used `border: 1px solid var(--border-strong)` on `background: var(--surface)` — the input background equals the card background, so the border is its only boundary cue. Token computation: **1.53:1 light / 1.74:1 dark vs the 3:1 bar**. Hover (`--faint`) and focus (`--accent` + ring) states passed.

## 2. The fix

Two files, the accepted shape (Addendum 184) plus GPT 2's correction (the hover rule, not a recorded trade-off):

**`frontend/src/design-system/tokens.css`** — `--border-strong` values:

```css
/* light block (was #c9d2da) */
/* U09D fix: --border-strong was #c9d2da (1.53:1 on --surface), below the
   3:1 non-text bar for default input/button borders. #6b7d8c is 4.25:1
   on --surface and 4.06:1 on --surface-muted. */
--border-strong: #6b7d8c;

/* dark block (was #35495f) */
/* U09D fix: --border-strong was #35495f (1.74:1 on --surface). #7d94a8
   is 5.12:1 on --surface and 4.76:1 on --surface-muted. */
--border-strong: #7d94a8;
```

The token change lifts all 9 uses (input/select/textarea, `.button`, `.search-field`, `.modal`, `.upload-zone` dashed, `.selection-field`, `.ds-search`, `.ds-graph-edge` stroke, `.ds-graph-node rect` stroke) — all component boundaries or meaningful lines on `--surface`/`--surface-muted`.

**`frontend/src/styles.css`** (:26) — the hover rule, per GPT 2's correction in Addendum 184:

```css
/* U09D fix: the old hover border (--faint) is 1.17:1 light / 1.06:1 dark
   against the new default border, so hover feedback would be invisible.
   Hover now uses the accent border (a hue change: slate to blue) plus the
   surface-hover background; focus stays distinct via its ring. */
input:hover, select:hover, textarea:hover { border-color: var(--accent); background: var(--surface-hover); }
```

Buttons need no change: `.button:hover` already sets `background: var(--surface-hover)`, and it never changed the border on hover.

**Hover numbers, recorded honestly:** the hover border (`--accent`) vs the new default is 1.34:1 light / 1.24:1 by luminance — subtle on luminance alone — but the cue is the hue change (slate gray-blue → saturated blue) plus the full-field background shift (`--surface` → `--surface-hover`, 1.10:1 light / 1.16:1). The screenshots in §4 show the hovered input's blue border reading clearly against the default slate borders in both themes.

## 3. Target state at copy time (2026-12-03 ~08:44 IST)

Isolated copy `~/workspace/u09d-work/integrated-copy/`. Recorded in `~/workspace/u09d-work/target-md5s.txt` after re-sync: `tokens.css` `276cc8dd…` (U09C-landed), `styles.css` `15825e9d…` (U09C-landed), `components.tsx` `e129d16e…` (U09E-landed), `InventoryImport.tsx` `641c8fda…` (U09F-landed). Live dist at copy time: `index-GDl9-8ic.js` / `index-B41AHvTu.css` (the U09E dist). No migration; head stays 0022.

**Two stale-framing corrections, recorded for the record:** (1) The go-ahead said the target md5s "must still match the hold state (styles.css 761efb32…, tokens.css d6c06a22…)" — those are the PRE-U09C values. The tree has since taken the U09C landing (styles.css 15825e9d…, tokens.css 276cc8dd…), so the correct baseline is the current tree, which is what was verified. (2) The go-ahead said "Run U09D first; U09E and U09F follow after it" — U09E and U09F have already run and are filed with GPT 2 (submissions 5891ca1a and 07cfdd20); U09D is the last of the four fix tasks.

**Copy re-sync note:** the pre-pause U09D copy was stale by exactly the U09E + U09F landings (2 acceptance reports, dist JS, `index.html`, `InventoryImport.tsx`, `components.tsx`). It was re-synced from the current tree (`rsync --delete`) before any edit, after which `diff -rq` was clean and the copy build was byte-identical to the live dist.

**Data note:** the U09D data dir was rebuilt by copying the U09E data dir (`/var/tmp/u09e/data`, same boot, still present): 5 sources, 2 inventories, 1 contract, 2 analyses, 1 incident, head 0022 — the U09 resume composition.

## 4. Verification in the copy

- **Server:** copy on 127.0.0.1:8083, isolated data `/var/tmp/u09d/data` (as above). Chromium 139.0.7258.5, 1440×900. Probe `~/workspace/u09d-work/u09d_verify.py`, results `evidence/verify.json`, screenshots `evidence/hover-light.png` + `evidence/hover-dark.png`.
- **Typecheck + build:** `npx tsc -b` exit 0; `npm run build` pass. New dist: CSS `index-JP7oj6X9.css` md5 `00b82eef…`, JS `index-D6TGHS7U.js` md5 `e1fbf55a…` — **the JS is byte-identical to the pre-fix build** (only the filename hash moved). Built CSS verified to contain `--border-strong: #6b7d8c` / `#7d94a8` and `input:hover,select:hover,textarea:hover{border-color:var(--accent);background:var(--surface-hover)}`.
- **Live computed-border probe (copy, server 8083):**

| Theme | Element | Border | Background | Ratio | Bar |
|---|---|---|---|---|---|
| Light | Dialog input (Snapshot name) | rgb(107, 125, 140) #6b7d8c, 1px | rgb(255, 255, 255) | **4.25:1** | 3:1 |
| Light | Dialog default button (Cancel) | rgb(107, 125, 140), 1px | rgb(255, 255, 255) | **4.25:1** | 3:1 |
| Light | Search-field wrapper (inventories) | rgb(107, 125, 140) | rgb(255, 255, 255) | **4.25:1** | 3:1 |
| Dark | Dialog input | rgb(125, 148, 168) #7d94a8, 1px | rgb(22, 34, 46) | **5.12:1** | 3:1 |
| Dark | Dialog default button | rgb(125, 148, 168), 1px | rgb(22, 34, 46) | **5.12:1** | 3:1 |
| Dark | Search-field wrapper | rgb(125, 148, 168) | rgb(22, 34, 46) | **5.12:1** | 3:1 |

- **Hover (copy):** light — border rgb(22, 104, 180) (`--accent` #1668b4), background rgb(241, 245, 247) (`--surface-hover` #f1f5f7); dark — border rgb(110, 168, 216) (`--accent` #6ea8d8), background rgb(30, 46, 62) (`--surface-hover` #1e2e3e). Screenshots confirm the hovered input's blue border reads clearly against the default slate borders in both themes.
- **Focus (copy):** light — border rgb(22, 104, 180) + 2px ring (`box-shadow rgb(232, 241, 249) 0 0 0 2px`, `--accent-soft`); dark — border rgb(110, 168, 216) + 2px ring. Focus stays distinct from hover via the ring.
- **Honest note — one probe correction, not counted:** the first probe measured the search-field on the data-sources page, which has no `.search-field` element (its search is the topbar input, border 0) — the reading was skipped, not failed. The search-field was re-measured on the inventories page, where the `.search-field` wrapper lives (also on Contracts, Dependencies, Incidents, Vulnerabilities and PolicyExplorer). The readings are in `verify.json`.
- **Axe spot (copy):** overview light 0/0, overview dark 0/0, inventories light 0/0, inventories dark 0/0.
- **Frontend tests:** `node --test tests/*.test.mjs` in the copy → **112 passed, 3 failed** (log `evidence/frontend-tests.log`) — the same 3 pre-existing environmental failures (`capabilities`, `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python ENOENT`), identical to the U07/U07B/U07C/U09B/U09C/U09F/U09E baselines.

## 5. Landing in `integrated/` + live verification

- The two source files were copied into `integrated/` (U09B/F07B precedent); live `tokens.css` md5 `e792c929…` and `styles.css` md5 `6da95f68…` match the verified copy exactly; `diff -rq` between live `frontend/src` and the copy is clean.
- **Live dist rebuilt:** CSS `index-JP7oj6X9.css` md5 `00b82eef…`, JS `index-D6TGHS7U.js` md5 `e1fbf55a…` — **identical hashes to the copy's build**.
- **Live-tree verification (server 8088 on `integrated/` itself, fresh data copy):** the served HTML references the new CSS bundle; dialog input + default button borders are 4.25:1 in light theme.
- Servers 8083/8088 stopped after verification.

## 6. What this does not change

- U09C (sidebar focus), U09E (twin SVG role) and U09F (file-input label) are untouched by this fix; the live dist JS is byte-identical to the U09E dist.
- With U09D landed, **all four U09 fix tasks (U09C/U09D/U09E/U09F) are now landed**. U09 closes only after all four are verified by GPT 2; U09C is verified + closed (Addendum 187), U09F and U09E are filed and awaiting verdicts.

## 7. Evidence

- `~/workspace/u09d-work/integrated-copy/` — verified copy (fix landed, diff-clean vs live `frontend/src`)
- `~/workspace/u09d-work/target-md5s.txt` — target state at copy time
- `~/workspace/u09d-work/u09d_verify.py` — computed-border + hover/focus + axe-spot probe
- `~/workspace/u09d-work/evidence/verify.json` — probe results
- `~/workspace/u09d-work/evidence/hover-light.png`, `evidence/hover-dark.png` — hover-state screenshots
- `~/workspace/u09d-work/evidence/frontend-tests.log` — 112 passed / 3 pre-existing env failures
- Live dist: `integrated/frontend/dist/assets/index-JP7oj6X9.css` + `index-D6TGHS7U.js`

YAYAYAY
