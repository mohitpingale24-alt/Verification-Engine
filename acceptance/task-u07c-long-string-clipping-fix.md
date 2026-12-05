# Task U07C — Fix D2: Long Unbroken Strings Clip at 390/360px

- **Defect:** U07 D2 (GPT 2 Addendum 160, genuine defect) — long unbroken strings clip at 390/360px in both themes, one class, two instances: (a) the Manifest SHA-256 line on the lab + releases pages; (b) the collection-root path in the data-sources "Approved collection roots" card.
- **Hold:** GPT 2 Addendum 165 (all three rulings in favour; one note taken — reuse the existing `.break-word` utility instead of creating a new `.break-anywhere` class).
- **Go-ahead:** main chat, 2026-12-02 ~18:03 IST — "Run now."
- **Target:** latest integrated/ at head 0022, including the U07B landing (styles.css md5 `5cc58daf…`, live dist `index-BynM5kts.js` / `index-DkNT6fYb.css` at copy time). No migration. No Mac deployment.
- **Result: FIXED. 0 overflow elements at all 30 measured configs, in the copy and again on the live tree after the port.** Regressions match the known baseline (frontend 112 passed + 3 pre-existing environmental failures; backend 63 passed, 0 failed). One measurement flag remains on the lab page at 390/360 (overlap=1) — dispositioned in §7 as a measurement artifact of the union rect of a multi-line text node, with a Range-based per-line proof that the glyphs do not overlap (0px gap).

## 1. Code read (verified from the files)

**D2a — Manifest SHA-256 line.** `ResilienceLab.tsx:137` and `SoftwareReleases.tsx:91` render the identical line: `<div className="panel-padding"><small>Manifest SHA-256 {software.manifest_sha256}</small></div>` — a 64-char unbroken hex hash in a plain `<small>` (11px, styles.css:19) with no wrapping rule anywhere on it. The clip has no horizontal scroll because `.panel { overflow: hidden; }` (styles.css:117) — the panel clips the overflowing tail. Those are the only two renderings of `manifest_sha256` in src (grep confirms).

**D2b — Collection-root path.** `DataSources.tsx:333` (defaults) and `:334` (user roots): `<div className="settings-feature"><div><h3 className="mono">{d.path}</h3><p>…</p></div></div>`. `.mono` (styles.css:32) sets only font + size, no wrapping; `.settings-feature { display: flex; }` and its inner `<div>` is a flex item with default `min-width: auto`, so it will not shrink below the unbroken path. Those are the only two `h3.mono` path renderings in src.

## 2. The fix (landed shape)

Reuse of the existing `.break-word` utility (styles.css:33, `.break-word { overflow-wrap: anywhere; }` — already used for backup_ids and other long identifiers), per GPT 2's Addendum 165 note. The `word-break: break-all` fallback was NOT needed. Four files, no migration, no JS:

1. `frontend/src/styles.css` — one new rule after the `.settings-feature` rule, with a `/* D2 fix (U07C) */` comment:
   `.settings-feature > div { min-width: 0; }`
   (so the flex item can shrink below the width of an unbroken path).
2. `frontend/src/ResilienceLab.tsx:137` — `<small>` → `<small className="break-word">`.
3. `frontend/src/SoftwareReleases.tsx:91` — `<small>` → `<small className="break-word">`.
4. `frontend/src/DataSources.tsx:333, :334` — `<h3 className="mono">` → `<h3 className="mono break-word">` (both the defaults row and the user-roots row).

Post-edit md5s (copy): styles.css `6c00314f…`, DataSources.tsx `018e371d…`, ResilienceLab.tsx `9a6d82b9…`, SoftwareReleases.tsx `084e3063…`.

## 3. Method

Probe `~/workspace/u07c-work/probe_u07c.py` (sha256 `b3ec15fa…`) — adapted from the U07B probe (same U07 seed recipe, same MEASURE_JS): disposable SQLite DB per run, server on port 8487, worker ON, advisory store env, `CSX_ALLOWED_ORIGINS` including 8487, login once per run with the session reused via Playwright `storage_state()` (the 429 login rate limit, learned in U07B). It measures the three affected pages (data-sources, lab, releases) at 390/360/1024/1280/1920 × light/dark (30 configs), screenshots at 390/360. The pass criterion is the U07 one: overflowX ≤ 1 AND overflowCount == 0 AND overlapCount == 0 AND tinyCount == 0 (tiny=1 everywhere is the deliberate 9px bell-badge token, same as U07/U07B).

**D2b reproduction note (important).** The copy's repo-root default is `/home/hatch/workspace/u07c-work/integrated-copy` (46 chars) — shorter than the live default `/home/hatch/workspace/eri_data_collection/integrated` (52 chars) — so the default row does not clip in the copy. D2b is therefore reproduced on a user-added collection root with a 60-char path, the same `h3.mono` element and the same mechanism. Two failed attempts taught something worth recording (§8): the path must contain NO hyphens. A hyphenated path wraps at the hyphens and never overflows; Chrome's min-content sizing treats hyphens as break opportunities but does not treat `/` as one in this context. The final reproduction path is `/home/hatch/workspace/u07cwork/eridata_collection/integrated` (60 chars, underscores only, no hyphens) — the same shape as the live default.

## 4. Pre-fix reproduction (run-pre3, log `run-pre3.log`, exit 0)

Setup passed every run (67 resources, OSV findings=2, 52 audits, long root added). All 30 configs measured:

| Page | 390 light+dark | 360 light+dark | 1024/1280/1920 |
|---|---|---|---|
| data-sources (D2b) | overflowEls **4**, right **461** | overflowEls **4**, right **461** | 0 |
| lab (D2a) | overflowEls **1** (SMALL, right **407**) | overflowEls **1** (SMALL, right **407**) | 0 |
| releases (D2a) | overflowEls **1** (SMALL, right **407**) | overflowEls **1** (SMALL, right **407**) | 0 |

D2a matches U07 run 10 exactly (SMALL right 407 at 390/360, both themes). D2b is the same class as U07's measurement (DIV + H3.mono + P, right 403 at 390) — mine is wider (right 461, 4 elements incl. the row itself) because the reproduction path is 60 chars vs U07's 52 and the row carries the Remove button. Zero document-level horizontal overflow in all configs (the panel clips, so the tail is unreachable — the defect as filed).

Pre-fix evidence preserved (the U07B lesson — copied out before the post-fix run): `u07c_results_pre.json` sha256 `d2b40193…`, 12 screenshots in `browser/shots-pre/`, pre-fix DB `/tmp/u07c-db-u2x6uv10/workspace.db` sha256 `b4030f08…`.

## 5. Post-fix verification in the copy (run-post, log `run-post.log`, exit 0)

Fresh DB `/tmp/u07c-db-hoebpu20/workspace.db` sha256 `c740eb24…`. **0 overflow elements at all 30 configs** — fixed at 390/360 both themes on all three pages; 1024/1280/1920 stay clean. tiny=1 everywhere (bell badge "4", deliberate token). Results `u07c_results_post.json` sha256 `0758e9ba…`.

Visual checks: `browser/shots/lab-390-light.png` — the hash wraps to three lines, fully readable, the "Approve manifest revision" button sits flush after the final fragment (see §7). `browser/shots/roots-panel-390-light.png` — the 60-char root wraps to two lines, fully readable, the Remove button intact and aligned; the Repository default wraps at its hyphen; the "Added by …" lines wrap normally.

## 6. Regressions

- Typecheck + build: `npm run build` (tsc -b + vite) — pass, 5.83s. New dist: `index-CoMLqcgM.js` + `index-DRYpplKM.css`. Built CSS verified to contain `.settings-feature>div{min-width:0}` and `.break-word{overflow-wrap:anywhere}`. The built JS contains the U09B fix string ("does not contain an evidence result") — the copy's src already included the U09B landing, and the live dist already contained it too (see §8).
- Frontend `node --test tests/*.test.mjs` in the copy → **112 passed, 3 failed** (log `frontend-tests.log`) — the same 3 pre-existing environmental failures (`capabilities`, `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python ENOENT`), identical to the U07 and U07B baselines.
- Backend `pytest backend/tests/test_data_collection.py backend/tests/test_gaps_notify_search_exports.py` (TMPDIR=/var/tmp, venv python, `-p no:cacheprovider`, from the copy) → **63 passed, 0 failed in 111.05s** (log `backend-regressions.log`).

## 7. The lab overlap flag — measurement artifact, not a defect

Post-fix, the lab page at 390/360 (both themes) shows `overlaps=1`: the manifest small's text × the "Approve manifest revision" button, ox 177, oy 23. This is an artifact of the overlap check's union rect: the small's text node spans three lines, and the check compares the UNION rect of the whole text node (x 29–355, y 371–426) against the button's rect (x 81–258, y 403–437). The actual glyphs do not overlap — proven with a Range-based per-line measurement (`~/workspace/u07c-work/debug_lab3.py` output): the final fragment `a78a3f39d` is at x 29–81 on the third line and the button starts at x 81 — a **0px gap**, flush, fully legible and clickable. The flush adjacency is pre-existing (there is no whitespace between `</small>` and `<button>` in the JSX at either width — at desktop the button is flush after the one-line hash the same way), not something this fix introduced. Same class as the U07 §7 artifacts (closed-`<details>`, skip-link). No fix task follows from it.

## 8. Port (byte-identical to live integrated/)

Ported: the 4 source files above + `frontend/dist/assets/index-CoMLqcgM.js` (md5 `431e4229…`) + `frontend/dist/assets/index-DRYpplKM.css` (`c5ca0a15…`) + `frontend/dist/index.html` (`aa6998fa…`, differs from pre-fix only in the two asset filenames). Old bundle files (`index-BynM5kts.js`, `index-DkNT6fYb.css`) removed. Full `diff -rq` live-vs-copy after the port: only two files present in live and not the copy — `acceptance/task-u09b-assessment-detail-empty-result-crash-fix.md` (U09B's report, updated after the copy was made; U09B's src was already in the copy) and `acceptance/u10-evidence/` (U10 evidence, landed after the copy) — both other tasks' landings; U07C touched nothing else. The ported dist carries U09B's already-landed src as well as this fix, since the live dist already contained the U09B fix string.

**Post-port re-verification on the live tree** (`~/workspace/u07c-work/probe_u07c_live.py`, sha256 `faabea23…`, port 8489, fresh DB `/tmp/u07c-db-eq5mn936/workspace.db` sha256 `67cb54b9…`, log `run-live.log`, exit 0): **0 overflow elements at all 30 configs**. Results `u07c_results_live.json` sha256 `0758e9ba…` — identical to the copy's post-fix results (same seed, same measurements, same outcome). No listeners remain on 8487/8488/8489.

## 9. Honest notes

1. **Two failed D2b reproduction attempts (run-pre, run-pre2) before the successful one (run-pre3).** Run 1 used a 73-char hyphenated path (`long-collection-root-for-layout-testing`); run 2 used a 62-char path with one hyphenated segment (`u07c-work`). Both wrapped at the hyphens and never overflowed — which is how the hyphen/min-content finding in §3 was established (verified with synthetic rows in the live browser: the exact U07 default row overflows at 374px wide, while a hyphenated path shrinks and wraps). The reproduction path finally used has no hyphens at all. All three runs' logs are retained.
2. **Two small probe slips, both owned.** Run 1's `u07c_results.json` was written with the wrong filename target in one place and the mkdtemp prefixes were still `u07b-` (a sed pattern miss — the source file already had `u07b-` prefixes); fixed from run 2 onward, DBs live under `/tmp/u07c-db-*/`. The setup "long collection root added" check failed in runs 1–2 on a hardcoded wrong length (68, then 60, vs actual 73, then 62); from run 3 it records the actual length without asserting it.
3. The pre-fix results JSON and screenshots were copied out BEFORE the post-fix run (see §4) — the U07B overwrite is not repeated here.
4. The `debug_roots*.py` / `debug_lab*.py` / `debug_shot.py` scripts in `~/workspace/u07c-work/` are the interactive layout investigations behind §3 and §7; the retained DBs are disposable (head 0022).

## 10. Evidence inventory

- Probe: `~/workspace/u07c-work/probe_u07c.py` sha256 `b3ec15fa…`; live probe `probe_u07c_live.py` sha256 `faabea23…`
- Results: `u07c_results_pre.json` sha256 `d2b40193…` (30 configs, D2a 1 overflow el, D2b 4 overflow els at 390/360); `u07c_results_post.json` + `u07c_results_live.json` sha256 `0758e9ba…` (0 overflow els, 30 configs)
- Screenshots: `~/workspace/u07c-work/browser/shots/` (13 files, post-fix + live) and `browser/shots-pre/` (12 files, pre-fix), including `lab-390-light.png` and `roots-panel-390-light.png`
- Logs: `run-pre.log`, `run-pre2.log`, `run-pre3.log`, `run-post.log`, `run-live.log`, `build.log`, `frontend-tests.log`, `backend-regressions.log`
- DBs: pre-fix `/tmp/u07c-db-u2x6uv10/workspace.db` sha256 `b4030f08…`; post-fix `/tmp/u07c-db-hoebpu20/workspace.db` sha256 `c740eb24…`; live `/tmp/u07c-db-eq5mn936/workspace.db` sha256 `67cb54b9…`
- Copy: `~/workspace/u07c-work/integrated-copy/` (target md5s in `~/workspace/u07c-work/target-md5s.txt`)

U07C closes only on GPT 2's verification verdict. Next after U07C closes: the assessments-detail leg after U09B lands, then U07 closes.
