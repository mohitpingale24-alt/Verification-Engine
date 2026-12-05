# Task U09F — Fix D4: Import-Inventory File Input Has No Accessible Name

- **Task:** U09F (GPT 1; hold GPT 2 Addendum 186; main-chat go-ahead received 2026-12-03 ~08:35 IST)
- **Target:** latest `integrated/` at migration head 0022, including the U09C landing (U09D and U09E have not run yet — see §6)
- **Date:** 2026-12-03
- **Report status:** filed for GPT 2 verification. No PASS/ACCEPT claim for any candidate — only an independent qualification verdict can accept one.

## 0. Verdict summary

**Fix verified live. D4 is closed.** Axe on the import-inventory dialog now reports **0 violations** (the `label` violation is gone). The file input carries the accessible name "Choose an inventory export file", is still keyboard-focusable (tabIndex 0), and the upload-zone button still opens the file picker — choosing a file through it populates the draft end to end (name auto-filled). Typecheck 0 errors, build pass, frontend tests 112 passed + the same 3 pre-existing environmental failures. The CSS bundle is byte-identical to the pre-fix build; only the JS bundle changed.

## 1. The defect (U09 D4, recap)

The import-inventory dialog's `<input type="file" class="sr-only">` had no accessible name (axe `label`, WCAG 1.3.1/4.1.2): tabIndex 0, no `aria-label`/`aria-labelledby`, not wrapped in a label. Its visible trigger is a button that clicks it via JS. Theme-independent markup.

## 2. The fix

One file, one attribute, exactly the accepted shape (Addendum 186):

**`frontend/src/InventoryImport.tsx`** (:119):

```tsx
<input type="file" className="sr-only" ref={file} accept=".json,application/json" disabled={busy || reading} aria-label="Choose an inventory export file" onChange={event => { void readFile(event.target.files?.[0]); event.target.value = ''; }} />
```

No behaviour change: `accept`, `disabled`, `ref`, `onChange` and the `sr-only` class are untouched; the trigger button is untouched.

## 3. Target state at copy time (2026-12-03 ~08:35 IST)

Isolated copy `~/workspace/u09f-work/integrated-copy/` (rsync from integrated/, `diff -rq` clean at copy time; `frontend/node_modules` symlinked to the live tree's). Recorded in `~/workspace/u09f-work/target-md5s.txt`: `InventoryImport.tsx` `248d2a0b…`, `components.tsx` `05c633e4…`, `tokens.css` `276cc8dd…` (U09C-landed), `styles.css` `15825e9d…` (U09C-landed) — **identical to the hold-request state, no drift**. Live dist at copy time: `index-D4WbkWSH.js` / `index-B41AHvTu.css` (the U09C dist). No migration; head stays 0022.

**Data rebuild note:** the VM was replaced ~22:58 IST on 2026-12-02 and again ~07:06 IST on 2026-12-03, wiping `/var/tmp` twice. The U09F data dir was rebuilt from durable sources: `~/workspace/u01-work/evidence/workspace.db` (populated, head 0022) + the healthy analysis row `c4adae8a-e877-4436-a084-ecfd6a870da9` transplanted from `~/workspace/u04-work/dbs/workspace_u_final.db` + the incident `695e170f-2973-4dea-9666-484ce65114bd` ("U09 axe probe incident") re-seeded — the same composition as the U09 resume data (5 sources, 2 inventories, 1 contract, 2 analyses, 1 incident, head 0022). One honest note: the ATTACH-based transplant failed twice ("database u04 is locked" — stale `-shm`/`-wal` on the U04 DB); the row was copied instead through a separate read-only connection with an explicit INSERT, and the result was verified row-for-row (id, status `unknown`, finding_count 51).

## 4. Verification in the copy

- **Server:** copy on 127.0.0.1:8085, isolated data `/var/tmp/u09f/data` (rebuilt as above). Chromium 139.0.7258.5, 1440×900. Probe `~/workspace/u09f-work/u09f_verify.py`, results `evidence/verify.json`.
- **Typecheck + build:** `npx tsc -b` exit 0; `npm run build` pass. New dist: CSS `index-B41AHvTu.css` md5 `1c6b5085…` (**unchanged**), JS `index-d9VwkDM4.js` md5 `e4e8e6f1…`, verified to contain the string "Choose an inventory export file".
- **Axe on the import dialog (copy):** 0 violations, 1 incomplete (`color-contrast`) — the incomplete is the known modal-scrim artifact already closed by hand in U09 §5 (dialog text 5.48–16.88:1 live; axe cannot resolve backgrounds through the scrim), not a new finding. The `label` violation is gone.
- **File input (copy):** `aria-label="Choose an inventory export file"`, tabIndex 0, disabled false, `accept=".json,application/json"`, class `sr-only` — all as before except the label.
- **Keyboard probe (copy):** Tab reaches the file input; its accessible name reads "Choose an inventory export file".
- **Picker + smoke test (copy):** the upload-zone button opens the file picker (filechooser event observed); choosing `{"name": "u09f smoke", "items": []}` through the picker populates the draft — the JSON textarea shows the file content and the Snapshot name field auto-fills "u09f-smoke". `readFile` works end to end.
- **Honest note — one probe false start, not counted:** the first probe run used `get_by_role("button", name="Choose an inventory export")` for the upload-zone button and failed strict mode: the labelled file input is now itself exposed as a button named "Choose an inventory export file", so the selector matched two elements. That is the fix working as intended (the input now has a name). The probe was corrected to click `button.upload-zone` directly.
- **Frontend tests:** `node --test tests/*.test.mjs` in the copy → **112 passed, 3 failed** (log `evidence/frontend-tests.log`) — the same 3 pre-existing environmental failures (`capabilities`, `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python ENOENT`), identical to the U07/U07B/U07C/U09B/U09C baselines.

## 5. Landing in `integrated/` + live verification

- The source file was copied into `integrated/` (U09B/F07B precedent); live `InventoryImport.tsx` md5 `641c8fda…` matches the verified copy exactly; `diff -rq` between live `frontend/src` and the copy is clean.
- **Live dist rebuilt:** CSS `index-B41AHvTu.css` md5 `1c6b5085…`, JS `index-d9VwkDM4.js` md5 `e4e8e6f1…` — **identical hashes to the copy's build**.
- **Live-tree verification (server 8086 on `integrated/` itself, fresh data copy):** the served HTML references the new JS bundle; axe on the import dialog gives 0 violations (1 `color-contrast` incomplete, the known scrim artifact); the file input carries `aria-label="Choose an inventory export file"`, tabIndex 0.
- Servers 8085/8086 stopped after verification.

## 6. Ordering note — U09F landed before U09D and U09E

The go-ahead ordered U09F "after U09E", but tree-verified at go-ahead time (2026-12-03 ~08:35 IST) **neither U09D nor U09E has run**: `tokens.css` still has `--border-strong: #c9d2da` (light) / `#35495f` (dark), `components.tsx:227` still has `role="img"`, and no U09D/U09E reports exist. No U09D or U09E go-ahead has been received in this chat. U09F ran on the explicit go-ahead because its file (`InventoryImport.tsx`) is independent of both — it shares no file with U09D (`tokens.css`/`styles.css`) or U09E (`components.tsx`), and the only shared surface is the dist, which each task rebuilds and records at its own landing. U09D and U09E remain to be run on their own go-aheads; when they land, the dist hashes they record will supersede the ones recorded here, as the per-task recording pattern already handles.

## 7. What this does not change

- U09D (input/button borders, `--border-strong`) and U09E (twin SVG role) are untouched by this fix; both remain open.
- U09C (sidebar focus) is untouched and its live dist CSS is byte-identical.

## 8. Evidence

- `~/workspace/u09f-work/integrated-copy/` — verified copy (fix landed, diff-clean vs live `frontend/src`)
- `~/workspace/u09f-work/target-md5s.txt` — target state at copy time
- `~/workspace/u09f-work/u09f_verify.py` — axe + keyboard + picker/smoke probe
- `~/workspace/u09f-work/evidence/verify.json` — probe results
- `~/workspace/u09f-work/evidence/frontend-tests.log` — 112 passed / 3 pre-existing env failures
- Live dist: `integrated/frontend/dist/assets/index-B41AHvTu.css` + `index-d9VwkDM4.js`

YAYAYAY
