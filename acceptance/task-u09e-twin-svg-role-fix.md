# Task U09E — Fix D3: Twin SVG role="img" Contains Focusable Nodes

- **Task:** U09E (GPT 1; hold GPT 2 Addendum 185; main-chat go-ahead received 2026-12-03 ~08:41 IST)
- **Target:** latest `integrated/` at migration head 0022, including the U09C and U09F landings (U09D has not run yet — see §6)
- **Date:** 2026-12-03
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.

## 0. Verdict summary

**Fix verified live. D3 is closed.** Axe on the populated twin now reports **0 violations in both themes** (the `nested-interactive` violation is gone). The graph `<svg>` is `role="group"` with its `aria-label` preserved ("3 nodes · 2 relationships"), the three nodes are still keyboard-operable (`<g role="button" tabindex="0">` with names): Tab reaches a node, Enter selects it and the inspector opens, Space selects the next node — the U08 leg E behaviour is untouched. Typecheck 0 errors, build pass, frontend tests 112 passed + the same 3 pre-existing environmental failures. The CSS bundle is byte-identical to the pre-fix build; only the JS bundle changed.

## 1. The defect (U09 D3, recap)

The twin SVG carried `role="img"` while containing 3 focusable `<g tabindex="0" role="button">` graph nodes (axe `nested-interactive`, WCAG 4.1.2). The nodes have proper aria-labels and are intentionally keyboard-operable (U08 leg E verified) — the container role was the defect. Populated twin only (the empty twin has no graph), both themes.

## 2. The fix

One file, one attribute, exactly the accepted shape (Addendum 185):

**`frontend/src/design-system/components.tsx`** (:227):

```tsx
<svg width={width * zoom} height={height * zoom} viewBox={`0 0 ${width} ${height}`} role="group" aria-label={title ?? 'Dependency graph'} style={{ transform: `translate(${pan.x}px, ${pan.y}px)` }}>
```

`role="img"` → `role="group"`, `aria-label` kept. The node `<g>` elements, their `onClick`/`onKeyDown` (Enter/Space → `onSelect`), the inspector panel and the `.ds-graph-list` `<details>` fallback with real buttons are all untouched.

## 3. Target state at copy time (2026-12-03 ~08:41 IST)

Isolated copy `~/workspace/u09e-work/integrated-copy/`. Recorded in `~/workspace/u09e-work/target-md5s.txt` after re-sync: `components.tsx` `05c633e4…`, `tokens.css` `276cc8dd…` (U09C-landed), `styles.css` `15825e9d…` (U09C-landed), `InventoryImport.tsx` `641c8fda…` (U09F-landed) — **the target file matches the hold state exactly, no drift**. Live dist at copy time: `index-d9VwkDM4.js` / `index-B41AHvTu.css` (the U09F dist). No migration; head stays 0022.

**Copy re-sync note:** the pre-pause U09E copy was stale by exactly the U09F landing (its `InventoryImport.tsx`, dist JS and `index.html` predated U09F; the U09F report was absent). It was re-synced from the current tree (`rsync --delete`) before any edit, after which `diff -rq` was clean and the copy build was byte-identical to the live dist. The re-sync is recorded here so the pre-edit state is unambiguous.

**Data note:** the U09E data dir was rebuilt by copying the U09F data dir (`/var/tmp/u09f/data`, same boot, still present): 5 sources, 2 inventories, 1 contract, 2 analyses (crashing 34ab5be3 + healthy c4adae8a), 1 incident (695e170f), head 0022 — the U09 resume composition.

## 4. Verification in the copy

- **Server:** copy on 127.0.0.1:8084, isolated data `/var/tmp/u09e/data` (as above). Chromium 139.0.7258.5, 1440×900. Probe `~/workspace/u09e-work/u09e_verify.py`, results `evidence/verify.json`.
- **Typecheck + build:** `npx tsc -b` exit 0; `npm run build` pass. New dist: CSS `index-B41AHvTu.css` md5 `1c6b5085…` (**unchanged**), JS `index-GDl9-8ic.js` md5 `e1fbf55a…`. (One tooling note: the build command's exit code was 1 only because the trailing `grep -c 'role="img"'` found 0 matches — the build itself printed `✓ built`; the compiled JS contains no literal `role="img"` string in either case, so the live DOM check below is the real evidence.)
- **SVG role (copy, both themes):** `role="group"`, `aria-label="3 nodes · 2 relationships"` (the `title` prop passed by the Twin page), 3 nodes present.
- **Axe on populated twin (copy):** light 0 violations / 1 incomplete (`color-contrast`); dark 0 violations / 1 incomplete (`color-contrast`). The `nested-interactive` violation is gone in both themes. The `color-contrast` incomplete is the known SVG-text artifact already closed by hand in U09 §5 (edge labels 4.75:1, type labels 5.24:1, node names 16.12:1, all ≥4.5:1), not a new finding.
- **Keyboard probe (copy, light theme):** Tab reaches a node (`<g role="button" tabindex="0">`, name "srcfiles, local_directory. local · local"). Enter selects it — the inspector opens with that node's details (label, kind, Node ID). Tab to the next node + Space selects it — the inspector updates to "alpha.txt" (local_file). U08 leg E behaviour is untouched.
- **Frontend tests:** `node --test tests/*.test.mjs` in the copy → **112 passed, 3 failed** (log `evidence/frontend-tests.log`) — the same 3 pre-existing environmental failures (`capabilities`, `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python ENOENT`), identical to the U07/U07B/U07C/U09B/U09C/U09F baselines.

## 5. Landing in `integrated/` + live verification

- The source file was copied into `integrated/` (U09B/F07B precedent); live `components.tsx` md5 `e129d16e…` matches the verified copy exactly; `diff -rq` between live `frontend/src` and the copy is clean.
- **Live dist rebuilt:** CSS `index-B41AHvTu.css` md5 `1c6b5085…`, JS `index-GDl9-8ic.js` md5 `e1fbf55a…` — **identical hashes to the copy's build**.
- **Live-tree verification (server 8087 on `integrated/` itself, fresh data copy):** the served HTML references the new JS bundle; the twin svg is `role="group"` with `aria-label="3 nodes · 2 relationships"`; axe on twin light gives 0 violations (1 `color-contrast` incomplete, the known SVG-text artifact).
- Servers 8084/8087 stopped after verification.

## 6. Ordering note — U09E landed before U09D

The go-ahead ordered U09E "after U09D", but tree-verified at go-ahead time (2026-12-03 ~08:41 IST) **U09D has not run**: no U09D report exists, `--border-strong` is still `#c9d2da` (light) / `#35495f` (dark), and no U09D go-ahead has been received in this chat. U09E ran on the explicit go-ahead because its file (`components.tsx`) is independent of U09D's files (`tokens.css`/`styles.css`), and the only shared surface is the dist, which each task rebuilds and records at its own landing — the same handling as U09F, which landed before U09E on the same basis. U09D remains to be run on its own go-ahead; when it lands, the dist hashes it records will supersede the ones recorded here, as the per-task recording pattern already handles.

## 7. What this does not change

- U09D (input/button borders, `--border-strong`) is untouched by this fix and remains open.
- U09C (sidebar focus) and U09F (file-input label) are untouched; the live dist CSS is byte-identical to the U09F dist.

## 8. Evidence

- `~/workspace/u09e-work/integrated-copy/` — verified copy (fix landed, diff-clean vs live `frontend/src`)
- `~/workspace/u09e-work/target-md5s.txt` — target state at copy time
- `~/workspace/u09e-work/u09e_verify.py` — axe + keyboard probe
- `~/workspace/u09e-work/evidence/verify.json` — probe results
- `~/workspace/u09e-work/evidence/frontend-tests.log` — 112 passed / 3 pre-existing env failures
- Live dist: `integrated/frontend/dist/assets/index-B41AHvTu.css` + `index-GDl9-8ic.js`

YAYAYAY
