# Task U07B — Overview Coverage-List Overlap Fix

**Task:** fix U07 defect D1 — the overview page's "Assessment coverage" panel renders
operation names colliding with their step-number chips and neighbouring rows at
1024, 1280 and 768 px, both themes.
**Hold:** GPT 2 Addendum 161 (fix shape, target, and dist rebuild all accepted).
**Go-ahead:** main chat, 2026-12-02 ~17:41 IST.
**Target:** latest integrated/ at head 0022, as-is at copy time.
**Report:** `integrated/acceptance/task-u07b-overview-coverage-list-overlap-fix.md`.
**Evidence root:** `~/workspace/u07b-work/`.

## §1 The defect (corrected attribution)

U07's filed report first attributed D1 to the AndOrTree (`.ds-tree`). That was wrong
and was corrected in the report in place (now 22,222 bytes) before the U07B hold
request: **the AndOrTree does not render on the overview page at all.** The colliding
content is the overview's "Assessment coverage" panel (App.tsx:315), which renders
each coverage component's details through `Values` (components.tsx:40): arrays
(attack-sequence operations) become `.value-list` rows, each prefixed by a
`.step-number` chip (the numbers 5–14 in the measurements); objects become
`.definition-list` rows.

The collision comes from styles.css:236:

```css
.coverage-list .coverage-item > div > .value-list { display: block; columns: 2; column-gap: 28px; }
```

with the comment "Long enumerated value lists (e.g. operation semantics) use two
columns so the coverage panel does not unbalance the overview grid". The columns
collapse to 1 only at ≤760 px (styles.css:495).

At 1024/1280 the coverage panel is half the workspace, so each column is
~180–280 px; at 768 the overview grid is single-column but the value-list is
still 2 columns (the ≤760 px rule does not apply), so each column is ~335 px.
The operation names are long unbroken tokens (e.g.
`backup:DeleteBackupVaultLockConfiguration`, 42 chars) with no wrapping on the
value-item's text spans, and the flex/grid children have no `min-width: 0`, so
they do not shrink — the names overflow their column box and paint into the
adjacent column, colliding with the next column's step numbers and names (oy up
to 20 px, full line heights). At 1920/1440 the columns are wide enough; at
≤760 px the list is 1 column — both clean.

## §2 The fix (styles.css only — no migration, no JS)

**Shape landed: wrap/shrink, keeping the 2 columns** (the Addendum 161 primary
shape; the 1-column fallback was NOT needed).

In `integrated/frontend/src/styles.css`, after the coverage-list rules:

```css
/* D1 fix (U07B): long unbroken tokens (e.g. operation names) in a coverage
   value-item overflowed their multicol column and painted into the next
   one, colliding with its step numbers and names at 1024/1280/768. Let the
   item's content shrink and wrap inside its own column instead. */
.coverage-list .coverage-item > div > .value-list > .value-item > span:not(.step-number) { min-width: 0; overflow-wrap: anywhere; }
.coverage-list .coverage-item > div > .value-list > .value-item > .definition-list { min-width: 0; }
```

And the nested definition-list columns:

```css
.coverage-item .definition-list > div { grid-template-columns: 110px minmax(0, 1fr); padding: 5px 0; gap: 10px; }
```

(was `110px 1fr` — the `1fr` track without `minmax(0, …)` would not shrink
below its content either).

**Files changed in integrated/:** one source file + the rebuilt dist.

| file | md5 before | md5 after |
|---|---|---|
| `frontend/src/styles.css` | `7e055df8bd316b5e193bec7c63a5c00d` | `5cc58daf6ab085d98f778df1b1c5e7eb` |
| `frontend/dist/assets/index-*.js` | `index-BNzzluQE.js` (`18948765…`) | `index-BynM5kts.js` |
| `frontend/dist/assets/index-*.css` | `index-CPj-xsWv.css` (`5ca5c5fb…`) | `index-DkNT6fYb.css` |

No other file changed. `backend/app/main.py` was not touched by U07B (md5
`acb42c6f15b561848b345646ee81068a` at copy time).

**Target-state note:** the hold request recorded main.py md5 `302214c4…` and dist
bundle `index-XqXwBAZb.js` (the state at ~17:20 IST). Between the hold request
and the copy (~17:42 IST) another task's landing moved main.py (mtime 17:37
IST) and rebuilt the dist (bundle `index-BNzzluQE.js`, built 11:59 UTC). The
copy is byte-identical to the live tree at copy time (diff clean except
`__pycache__`), and styles.css was unchanged (`7e055df8…` — the same md5 as in
the hold request), so the fix and its verification are unaffected. The rebuilt
dist includes whatever src was current at build time, per Addendum 161
ruling (c).

## §3 Method

Fresh isolated copy `~/workspace/u07b-work/integrated-copy/` (rsync from
integrated/, `__pycache__` excluded; `frontend/node_modules` symlinked to the
live tree's — a build-tool dependency, read-only). Disposable SQLite DB per run
(tempfile under /tmp, prefix `u07b-db-`), real uvicorn server on port 8485
(worker on), the U07 seed recipe (collection root + cloud fixture with 60
extra long-id resources + Unicode name, genuine contract + default and
cert-bound analyses, manifest + lab run, selection → approve → evaluate →
approve → restore → validate, harden job, evidence monitor, incident, live
OSV SBOM scan). Probe `~/workspace/u07b-work/probe_u07b.py` (sha256
`18461324…`, adapted from the U07 probe): measures the overview page at all 8
widths × both themes with the U07 MEASURE_JS (overflow / overflow-elements /
overlap / tiny-text). One login per run, session reused across configs via
`storage_state()` — see §6.

## §4 Pre-fix reproduction (copy, unmodified)

Run `run-pre2.log`, exit 0, 19 checks (3 setup + 16 configs). The defect
reproduces exactly as U07 run 10 measured it:

| width | light | dark |
|---|---|---|
| 1024 | overlaps **10**, overflowEls 1 (SPAN `backup:DeleteBackupVaultLockConfiguration`, right 1072) | overlaps **10**, overflowEls 1 |
| 1280 | overlaps **4** | overlaps **4** |
| 768 | overlaps **2** | overlaps **2** |
| 1920 / 1440 / 430 / 390 / 360 | overlaps 0 | overlaps 0 |

Zero document-level horizontal overflow at every config. tiny=1 everywhere (the
notification bell badge "4", the deliberate 9 px token — not a defect, same as
U07). Setup checks: 67 resources, OSV findings 2, 51 audits.

**Evidence note (owned plainly):** the pre-fix results JSON was overwritten by
the post-fix run (the probe writes `u07b_results.json` each run and I did not
copy it out between runs), and the pre-fix screenshots were overwritten the
same way (identical filenames). The pre-fix measurements survive in full in
`run-pre2.log` (all 16 configs with exact counts, matching U07 run 10), and
the pre-fix visual proof is the U07 evidence itself
(`~/workspace/u07-work/browser/shots/verify-overview-ops-1024-light.png`).
The post-fix results JSON (`u07b_results_post.json`, sha256 `03bc26d2…`) and
the post-fix screenshots are retained. Pre-fix DB
`/tmp/u07b-db-nazz41n5/workspace.db` (sha256 `ace422b6…`).

## §5 Post-fix verification (copy, fixed dist)

Run `run-post.log`, exit 0, fresh DB (`/tmp/u07b-db-qlhjvk5g/workspace.db`,
sha256 `39125e11…`). **0 overlaps and 0 overflow elements at all 16 configs**
— D1 is fixed at 1024/1280/768 in both themes, and 1920/1440/430/390/360 stay
clean. tiny=1 everywhere (the same deliberate bell-badge token). The 2-column
layout is preserved (built CSS still contains `columns:2`).

Visual check: `browser/shots/overview-1024-light.png` — the operation names
now wrap inside their own column (`sts:Assu meRole`, `kms:Sch eduleKey
Deletion`, `backup:D eleteRec overyPoi nt`), step numbers 1–14 all visible and
aligned, no collisions. Note: `overflow-wrap: anywhere` breaks mid-word — the
names are legible and nothing overlaps, but the breaks are not at word
boundaries (there are none in these tokens). That is the honest consequence of
wrapping unbroken identifiers; the 1-column fallback would have shown the same
breaks at these widths.

## §6 Regressions

- **Typecheck + build:** `npm run build` (tsc -b && vite build) in the copy —
  pass, 15.46 s. Built CSS verified to contain both new rules
  (`span:not(.step-number){min-width:0;overflow-wrap:anywhere}`,
  `.definition-list{min-width:0}`) and `columns:2`.
- **Frontend tests** (`node --test tests/*.test.mjs` in the copy):
  **112 passed, 3 failed** (`frontend-tests.log`) — the 3 are the known
  pre-existing environmental file-level failures (`capabilities`,
  `recoverability`, `resilience-lab`, all `spawnSync ./.venv/bin/python
  ENOENT`), identical to the U07 baseline and U01B's recorded baseline.
- **Backend tests** (`test_data_collection.py` +
  `test_gaps_notify_search_exports.py`, TMPDIR=/var/tmp, venv python,
  `-p no:cacheprovider`, from the copy): **63 passed, 0 failed in 244.86 s**
  (`backend-regressions.log`).

## §7 Port + re-verification on a fresh snapshot

Ported byte-identical to integrated/: `frontend/src/styles.css` (md5
`5cc58daf…` on both sides), `frontend/dist/assets/index-BynM5kts.js`
(md5 `18948765…` — byte-identical to the pre-fix bundle `index-BNzzluQE.js`,
as expected for a CSS-only change; only the filename hash moved, because the
JS chunk's hash incorporates the CSS it references) and
`index-DkNT6fYb.css` (md5 `28cf67a3…`), plus `frontend/dist/index.html`
(md5 `5685241c…`, differing from the pre-fix one only in the two asset
filenames). The old bundle files were removed. A full `diff -rq` of the live
tree vs the copy after the port shows only two files present in the live tree
and not the copy — `acceptance/u03-rerun-evidence/evidence_owner2.json` and
`evidence_roles.json` — which landed in the live tree from another task after
the copy was made; U07B touched nothing else.

Re-verification on the live tree (`probe_u07b_live.py`, port 8486, fresh
disposable DB `/tmp/u07b-db-i1mcifyi/workspace.db`, sha256 `cc077bd1…`,
run `run-live.log`, exit 0): **0 overlaps and 0 overflow elements at all 16
configs** — the fix holds in the live tree. Results
`u07b_results_live.json` (sha256 `03bc26d2…` — identical to the copy's
post-fix results, as expected: the same seed, the same measurements, the same
outcome). No listeners remain on 8485/8486.

## §8 Notes and limitations

- **Login rate limit (probe incident, not a product finding):** the first
  pre-fix run crashed at the 430 px login — the 11th rapid login POST got
  `429 Too Many Requests` (server log). The U07 probe never tripped it because
  it logs in once per config but does far more work per config (18 pages),
  spreading the logins out. Fixed by logging in once per run and reusing the
  session via Playwright `storage_state()`. No product change.
- **Scrolled-leg artifact (dropped):** the first pre-fix run also measured the
  page after scrolling to the coverage panel; those measurements showed
  skip-link overlaps (`.skip-link` is `position: fixed; top: -90px` — its
  layout rect overlaps content after scrolling). That is the measurement
  artifact U07 §7 already dispositioned (0 in runs 7/10 at scroll 0); the
  un-scrolled measurement captures D1 fully because MEASURE_JS measures all
  leaves regardless of scroll position. The scrolled leg was removed from the
  probe; the stale `overview-scrolled-*.png` files on disk are from the
  dropped leg and are not evidence.
- **Mid-word wrapping:** see §5 — `overflow-wrap: anywhere` breaks the long
  tokens mid-word. Legible, no overlap. No better CSS-only break point exists
  for these tokens (no spaces; the `:` and camelCase boundaries are not
  break opportunities in CSS).
- **No other page re-measured:** the fix is scoped to the coverage list, which
  renders only on the overview page. The other 17 pages are unaffected (CSS
  selectors are coverage-scoped) and were verified clean in U07.
