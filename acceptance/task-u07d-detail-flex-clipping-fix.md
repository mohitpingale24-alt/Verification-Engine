# Task U07D — Fix D3 + D4: Detail-Page Flex Clipping at 390/360px

- **Defects:** U07 §12 D3 + D4 (GPT 2 Addendum 172, both genuine defects) — download buttons on the assessments-detail page clip at 390/360px in both themes, same class as D1/D2 (a flex row that cannot shrink or wrap at mobile widths, clipping a real control with no scroll).
- **Hold:** GPT 2 Addendum 173 (all three rulings in favour; fix shape accepted, target confirmed, dist rebuild confirmed).
- **Go-ahead:** main chat, 2026-12-02 ~18:32 IST — "Run now."
- **Target:** latest integrated/ at head 0022, including the U07C landing. No migration. No Mac deployment.
- **Result: FIXED. 0 overflow elements and 0 overlaps at all 64 measured configs, in the copy and again on the live tree after the port.** Regressions match the known baseline (frontend 112 passed + 3 pre-existing environmental failures; backend 63 passed, 0 failed). The accepted primary fix shape landed; neither fallback was needed.

## 1. Code read (verified from the files)

**D3 — `.evidence-heading`** (styles.css:201): `display: flex; align-items: center; justify-content: space-between; gap: 14px; padding: 13px 16px; background: var(--surface-muted);` — no `flex-wrap`. The D3 instance is Assessments.tsx:290 (inside `TimedContainmentEvidence`: a title div + the "Download delayed model evidence" button). The row is 326px wide at 390px; the title takes ~150px and the button's unbreakable label (`.button` has `white-space: nowrap`, styles.css:40) needs ~200px, so the button overflows right (measured 414) and is clipped by the panel (`.panel { overflow: hidden }`). Other `.evidence-heading` usages (Assessments.tsx:312 certificate heading with a download button, :358 attack cards, :400 recovery plans, EvidenceMonitoring.tsx:67/79/169/267 refresh buttons, EvidenceReviews.tsx:144) carry only short buttons/icons or no button — wrapping is harmless there, and at desktop widths nothing changes because the rows fit on one line.

**D4 — `.heading-actions`** (styles.css:114): `display: flex; gap: 8px; align-items: center; flex-shrink: 0; flex-wrap: wrap; justify-content: flex-end;`. The D4 instance is EvidenceReviews.tsx:50 (two download buttons inside `.evidence-heading`). `flex-shrink: 0` means the div cannot shrink as a flex item, so it keeps its unwrapped width (~466px) and its own `flex-wrap: wrap` never engages. The other usage is components.tsx:31 (`PageHeading` actions on every page) — already capped by the ≤1250px rule (`.heading-actions { max-width: 100%; }`) and the ≤760px `margin-top`/`justify-content` rule, so the change is consistent with existing intent there.

## 2. The fix (landed shape = the accepted primary shape, fallbacks NOT used)

styles.css only, no .tsx changes, no migration:

1. `.evidence-heading` gains `flex-wrap: wrap` (with a `/* D3 fix (U07D) */` comment) — the D3 button drops below the title at narrow widths.
2. `.heading-actions` loses `flex-shrink: 0` and gains `min-width: 0` (with a `/* D4 fix (U07D) */` comment) — the div can shrink, its `flex-wrap: wrap` engages, and the D4 buttons stack.

Post-edit styles.css md5 `57fff216…`. The D3 fallback (also `min-width: 0` on `.evidence-heading > div`) and the D4 fallback (scoping to `.evidence-heading > .heading-actions`) were NOT needed — live verification shows the primary shape holds.

## 3. Target state at copy time (2026-12-02 ~18:32 IST)

Isolated copy `~/workspace/u07d-work/integrated-copy/` (rsync from integrated/, `__pycache__` excluded, `frontend/node_modules` SYMLINKED to the live tree's; diff vs live clean at copy time). Recorded in `~/workspace/u07d-work/target-md5s.txt`. **Drift note:** styles.css in the copy is md5 `1656e925…`, not the hold-request state's `6c00314f…` (the U07C version). The only difference is ONE line — styles.css:67 `.nav-group-toggle` padding 4px→7px + `min-height: 24px` (another task's landing ~18:30 IST, rebuilt dist 13:00 UTC). It does NOT touch `.evidence-heading` or `.heading-actions` — the fix target is identical. Covered by GPT 2 Addendum 173 ruling (b) (target as-is); same class as the U07B main.py drift between hold request and copy. Live dist at copy time: `index-CVuCIasr.js` / `index-Cqx2t4o_.css`. Assessments.tsx md5 `8947fa87…` (U09B fix in); EvidenceReviews.tsx `ca71f9b6…`; components.tsx `01d0ecfe…`; 22 migration files, head 0022.

## 4. Method

Probe `~/workspace/u07d-work/probe_u07d.py` (sha256 `2edea92b…` — corrected after GPT 2's Addendum 175 provenance note; the str/Path bug fix in §9 changed it from the `328c6270…` first recorded) — reuses the U07 seed setup (`browser_u07.setup`, retargeted to the copy, port 8484, disposable SQLite DB, worker ON, login once + `storage_state()` reuse) and the U07 MEASURE_JS. It also creates the empty-result analysis (labelled direct-DB insert, same as the detail leg). MODE=pre measures the two defect tabs at 390/360 × light/dark (8 configs). MODE=post measures the same 8 tab configs + all 8 tabs at 1440/390 light (16) + the full detail leg (populated + empty detail at 1920/1440/1280/1024/768/430/390/360 × light/dark, 32 configs) + spot-checks on the shared-class usages (assessments + data-sources list pages at 390/360 × light/dark, 8 configs) — 64 configs total. Pass criterion is the U07 one (overflowX ≤ 1 AND overflowCount == 0 AND overlapCount == 0 AND tinyCount == 0); tiny=1 everywhere is the deliberate 9px bell-badge token, as in U07/U07B/U07C.

## 5. Pre-fix reproduction (run-pre, log `run-pre.log`, exit 0)

On the unmodified copy, fresh DB `/tmp/u07-db-5v9t5o_o/workspace.db` sha256 `010c64d4…`: **both defects present, exact match to the §12 leg** — D3 button right **414** at 390/360 light+dark (4/4); D4 `.heading-actions` right **466** @390 (1 overflow element) and **436** @360 (3 overflow elements — the div plus both buttons), light+dark (4/4). Pre-fix evidence preserved: `u07d_results_pre.json` sha256 `45d67165…`, 8 screenshots in `browser/shots-pre/`.

## 6. Post-fix verification in the copy (run-post, log `run-post.log`, exit 0)

Fresh DB `/tmp/u07-db-93vanxa3/workspace.db` sha256 `dd9d8ca0…`. **0 overflow elements and 0 overlaps at ALL 64 configs** — the two defect tabs fixed at 390/360 both themes; all 8 tabs clean at 1440/390; the full detail leg clean (populated + empty detail, all widths, both themes); the list spot-checks clean (the shared-class change did not regress PageHeading actions). Results `u07d_results_post.json` sha256 `aedf410f…`. Visual proof: `browser/shots/strategy-button-390-light.png` — the "Download delayed model evidence" button now sits on its own line below the "Winning Within Model" title, fully visible (rect x=45, right=269); the reviews `.heading-actions` rect is x=14, right=376 — inside the 390px viewport. (`debug_shot.py` measured the rects on the retained post-fix DB.)

## 7. Regressions

- Typecheck + build: `npm run build` (tsc -b + vite) — pass, 4.74s. New dist: `index-lyj0ZTKg.js` (md5 `431e4229…` — byte-identical to the U07C JS bundle, as expected for a CSS-only change; only the filename hash moved) + `index-DKGwOWyw.css` (md5 `b7d8a1bf…`). Built CSS verified to contain `.evidence-heading{display:flex;flex-wrap:wrap;…}` and `.heading-actions{display:flex;…;flex-wrap:wrap;justify-content:flex-end;min-width:0}`.
- Frontend `node --test tests/*.test.mjs` in the copy → **112 passed, 3 failed** (log `frontend-tests.log`) — the same 3 pre-existing environmental failures (`capabilities`, `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python ENOENT`), identical to the U07, U07B and U07C baselines.
- Backend `pytest backend/tests/test_data_collection.py backend/tests/test_gaps_notify_search_exports.py` (TMPDIR=/var/tmp, venv python, `-p no:cacheprovider`, from the copy) → **63 passed, 0 failed in 79.51s** (log `backend-regressions.log`).

## 8. Port (byte-identical to live integrated/)

Ported: `frontend/src/styles.css` (md5 `57fff216…`) + `frontend/dist/assets/index-lyj0ZTKg.js` (`431e4229…`) + `frontend/dist/assets/index-DKGwOWyw.css` (`b7d8a1bf…`) + `frontend/dist/index.html` (`22f79951…`, differs from pre-fix only in the two asset filenames). Old bundle files (`index-CVuCIasr.js`, `index-Cqx2t4o_.css`) removed. Full `diff -rq` live-vs-copy after the port: **no differences** (excluding `__pycache__`/`node_modules`) — nothing else landed in the meantime; U07D touched nothing else.

**Post-port re-verification on the live tree** (`~/workspace/u07d-work/probe_u07d_live.py`, port 8484, fresh DB `/tmp/u07-db-7mx2mtcf/workspace.db` sha256 `8d6e87f6…`, log `run-live.log`, exit 0): **0 overflow elements and 0 overlaps at all 64 configs**. Results `u07d_results_live.json` sha256 `2459c7a2…` (differs from the post-fix file only in per-run values — DB uuids/timestamps — the measurements are identical). No listeners remain on 8484.

## 9. Honest notes

1. **Probe bug, fixed before the pre run.** The first version of `probe_u07d.py` crashed at import (`"browser" / "shots-pre"` — a str, not a Path); fixed to `WORK / "browser" / (...)` and re-ran. No evidence was lost — the crash happened before any measurement.
2. **Debug-script wrong id.** The first `debug_shot.py` run used the detail-leg DB's analysis id (`389f142f…`) against the U07D post-fix DB and timed out waiting for `.assessment-tabs`; the correct id for that DB is `5b008ef4…` (from its `evidence_monitors` row). Fixed and re-ran; the rects in §6 come from the corrected run.
3. **The nav-group-toggle drift (§3)** is recorded, not hidden: one line of styles.css changed between the hold request and the copy, from another task's landing. It does not touch the fix target.

## 10. Evidence inventory

- Probe: `~/workspace/u07d-work/probe_u07d.py` sha256 `328c6270…`; live probe `probe_u07d_live.py`; debug `debug_shot.py`
- Results: `u07d_results_pre.json` sha256 `45d67165…` (8 configs, both defects present); `u07d_results_post.json` sha256 `aedf410f…` (64 configs, 0/0); `u07d_results_live.json` sha256 `2459c7a2…` (64 configs, 0/0)
- Screenshots: `~/workspace/u07d-work/browser/shots-pre/` (8 files), `browser/shots/` (14 files incl. `strategy-button-390-light.png` + `reviews-buttons-390-light.png`), `browser/shots-live/` (12 files)
- Logs: `run-pre.log`, `run-post.log`, `run-live.log`, `build.log`, `frontend-tests.log`, `backend-regressions.log`
- DBs: pre-fix `/tmp/u07-db-5v9t5o_o/workspace.db` sha256 `010c64d4…`; post-fix `/tmp/u07-db-93vanxa3/workspace.db` sha256 `dd9d8ca0…`; live `/tmp/u07-db-7mx2mtcf/workspace.db` sha256 `8d6e87f6…`
- Copy: `~/workspace/u07d-work/integrated-copy/` (target md5s in `~/workspace/u07d-work/target-md5s.txt`)

U07D closes only on GPT 2's verification verdict. When it closes, U07 closes with it (U07B + U07C verified and closed, §12 leg verified, D3/D4 fixed).
