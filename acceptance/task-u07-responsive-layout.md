# Task U07 — Responsive Layout — VERIFICATION REPORT

**Status: NOT COMPLETE — two genuine defects found (D1, D2). No fix applied. No source modified.**
**Hold:** GPT 2 Addendum 149 (both rulings in favour; see §0).
**Target:** `integrated/` at migration head `0022`, live dist bundle `index-BHVi3kHh.js` (built 10:55 UTC, md5 `cc3d89f40b8ed43797748ea66d56e7d0`), verified as-is with no rebuild per Addendum 149 ruling (b).
**Worker:** MUSE 707. **Independent verification:** GPT 2 (awaited — nothing goes to the main chat until then).
**Browser:** Playwright Chromium 139.0.7258.5, `--no-sandbox`, headless. **Server:** uvicorn on 127.0.0.1:8484, disposable SQLite, worker ON, advisory store + `CSX_LAB_QUALIFICATION_CONTROLS=1`.
**Evidence root:** `~/workspace/u07-work/` (scripts, results JSON, logs, 62 screenshots). Report file only in the project tree.

## §0 Hold, scope and method

Hold confirmed by GPT 2 Addendum 149: (a) automated measurements at all 16 configs ARE the test and satisfy "all 18 pages in light and dark" — 54 screenshots (1920 light, 390 light, 390 dark per page) plus extra shots wherever a measurement flags something; any measurement flag gets a screenshot of that page at that config, in both themes where the flag is theme-dependent; the full 288 would be noise. (b) Verify against the live consolidated dist as-is, no rebuild. Boundaries: no U08 keyboard checks, no U09 axe/contrast checks beyond what layout measurement itself shows, no source modified, no Mac deployment.

**The 18 pages** (App.tsx NAV_GROUPS): overview, inventories, twin, assessments, lab, data-sources, releases, dependencies, vulnerabilities, contracts, recovery, containment, hardening, monitoring, evidence, incidents, activity, settings. The assessments-*detail* sub-page is NOT in this report: per GPT 2 Addendum 153 it runs last, after the U09B crash fix lands (see §9).

**Measurement** (`browser_u07.py`, one process: setup + measurement). Per page per config (8 widths × 2 themes = 16 configs, 288 page measurements): goto `/#/<route>`, wait for `h1` + 700 ms, evaluate MEASURE_JS. Primary fail = `document.documentElement.scrollWidth > innerWidth + 1` (page-level horizontal overflow). Elements whose rect extends past the viewport are failures ONLY if not inside a horizontally scrollable ancestor (`.table-scroll` tables at `min-width: 600px` scroll inside their container by design). Overlap = pairs of visible text leaves (no element children, non-empty text) whose rects intersect with ox > 2 and oy > 2 (max 10 kept). Tiny text = computed font-size < 10px on visible text leaves. A config passes iff overflowX ≤ 1 AND overflowCount == 0 AND overlapCount == 0 AND tinyCount == 0. Flags are candidates: every flag class was verified against a screenshot and the source before being called a defect, a design token, or a measurement artifact (§7).

**Seed (genuine, no fabricated data).** Setup (`browser_u07.py::setup`, same pattern as U05): collection root + local 3-file project source; cloud fixture (`_joint_fixture(2, False)`) extended with 60 extra EC2 instances (long-identifier names for layout testing) + 1 Unicode resource — 67 cloud resources, all carrying `account_id` + `region`; genuine contract "U07 contract — Zürich ✓" + default analyze job + cert-bound analyze job; manifest approved + local-lab job; selection → approve → evaluate → approve execution → restore → validate; harden job; evidence source + submission + monitor (worker-driven review ran); incident with a long Unicode title; live OSV SBOM scan of a directory with `pyyaml==5.3.1` placed inside the approved collection root. Setup checks: cloud sync discovered 67 resources; live OSV scan produced findings (2); audit trail 51 events. Owner "U07 owner", one collaborator, one reviewer.

**Runs.** Run 7 completed all 16 configs but its results JSON was then overwritten by a script bug of mine (owned plainly): `verify_u07.py` imports `browser_u07`, and `setup()` ended with a `save_results()` call, so the verify run's setup saved an empty-configs file over run 7's. Fixed by removing the save from `setup()` (the main flow saves incrementally after each config). **Run 10 re-ran the full pass and reproduced run 7 exactly** (288 configs; 0 horizontal overflow; same flagged pages and counts; run 7's log and screenshots survive as corroboration). All numbers below are run 10's. Run 9 (verify script) and run 11 (verify-2 script) ran the interaction and targeted-verification legs on fresh disposable DBs with the same seed.

## §1 Verdict

**Two genuine defects, both reproduced live and visible in screenshots:**

- **D1 — Overview coverage list overlaps at tablet widths.** At 1024, 1280 and 768 px (both themes) the Assessment-coverage panel's enumerated value lists render operation names colliding with their step-number chips and neighbouring rows; text is unreadable in places. 4 overlap pairs at 1280, 10 at 1024, 2 at 768. At 1920/1440/430/390/360 the same lists are clean. Evidence: `verify-overview-ops-1024-light.png` (§4).
- **D2 — Long unbroken strings clip at mobile widths.** At 390 and 360 px (both themes) two plain-text strings run past the viewport and are cut off with no wrap, ellipsis or scroll: (a) the Manifest SHA-256 line on the lab and releases pages (64-hex hash cut mid-string); (b) the collection-root path on the data-sources page (long path cut mid-word). The page itself does not scroll horizontally, so the clipped text is unreachable. Evidence: `verify-lab-manifest-360-light.png`, `verify-datasources-roots-390-light.png` (§5).

**Everything else passes.** Zero document-level horizontal overflow on all 288 configs. Tables scroll inside their containers by design. Dialogs fit and close. The mobile drawer opens and closes. No clipping, no overlapping controls, no unreadable text anywhere except D1/D2. Long identifiers and Unicode text render correctly (the 80-char Unicode resource name, the Zürich contract, the 64-hex hashes). Large dataset (70 resources, 70 graph nodes) renders; the twin graph scrolls inside its canvas by design.

**Counts.** 288 config measurements; 325 recorded checks in `u07_results.json` (3 setup + 2 theme-toggle + 16 theme + 16 profile-card + 288 configs). The raw pass count is 37/325 because every config carries at least one tiny-text flag — all of them deliberate design tokens (§7), not defects. The defect count is what matters: **D1 (6 configs) + D2 (12 configs) = 18 of 288 configs affected, 0 with horizontal overflow.**

## §2 Config matrix (run 10)

Widths: 1920, 1440, 1280 (desktop); 1024, 768 (tablet); 430, 390, 360 (mobile). Themes: light + dark at every width. `overflowX` is `documentElement.scrollWidth − innerWidth`.

| Width | overflowX > 0 | overflowEls > 0 | overlaps > 0 | tiny > 0 | Disposition |
|---|---|---|---|---|---|
| 1920 | 0 / 36 | 0 | twin only (3, both themes) | all 36 (1; twin 77) | twin = canvas artifact (§7); tiny = tokens |
| 1440 | 0 / 36 | 0 | twin only (4, both themes) | all 36 | same |
| 1280 | 0 / 36 | 0 | overview 4 + twin 4 (both themes) | all 36 | overview = **D1**; twin = artifact |
| 1024 | 0 / 36 | overview 1 (both themes) | overview 10 + twin 6 (both themes) | all 36 | overview = **D1** (overflow element is the D1 span) |
| 768 | 0 / 36 | 0 | overview 2 + twin 9 (both themes) | all 36 | overview = **D1**; twin = artifact |
| 430 | 0 / 36 | 0 | twin only (10, both themes) | all 36 | twin = artifact |
| 390 | 0 / 36 | lab 1, releases 1, data-sources 3 (both themes) | twin only (9, both themes) | all 36 | lab/releases/data-sources = **D2** |
| 360 | 0 / 36 | lab 1, releases 1, data-sources 3 (both themes) | twin only (10, both themes) | all 36 | same = **D2** |

Theme makes no difference to any flag: every defect and every artifact appears identically in light and dark.

## §3 Theme, login, profile card

- Theme toggle at 1440 light: click → `dataset.theme` becomes `dark`; click again → `light`. Both recorded as PASS.
- Per-config theme assertion (16/16): the seeded `csx-theme` in localStorage produces the expected `dataset.theme` on every config.
- Profile card: visible (`display: flex`, sidebar uncollapsed) at every width except 768, where it is `display: none` **by design** — the 761–1000 px breakpoint hides `.profile-card` (styles.css, the ≤1000 px block). Recorded as PASS at all 16 configs with the 768 expectation corrected after run 7 flagged it.
- Login: the run-6 failure (owner name found but hidden in the dark context) did not recur once the login wait was changed from the profile name to the page heading; the profile card is visible in dark at 1920 in run 10. Cause of the run-6 flake undetermined; it is not a product finding — the card renders in both themes at every width.

## §4 D1 — Overview coverage lists overlap at 1024 / 1280 / 768

**What.** The overview page's "Assessment coverage" panel renders each coverage component's details through `Values` (components.tsx:40): arrays (attack-sequence operations) become `.value-list` rows, each prefixed by a `.step-number` chip (the numbers 5–14 in the measurements), and objects become `.definition-list` rows. The coverage list forces two columns — `.coverage-list .coverage-item > div > .value-list { display: block; columns: 2; column-gap: 28px; }` (styles.css:236), with the comment "Long enumerated value lists (e.g. operation semantics) use two columns so the coverage panel does not unbalance the overview grid". The columns collapse to 1 only at ≤760 px (styles.css:495).

At 1024 and 1280 the coverage panel is half the workspace, so each column is ~180–280 px wide; at 768 the overview grid is single-column but the value-list is still 2 columns (the ≤760 px rule does not apply), so each column is ~335 px. The operation names are long unbroken tokens (e.g. `backup:DeleteBackupVaultLockConfiguration`, 42 chars) with no wrapping on the value-item's text spans, and flex/grid children without `min-width: 0` do not shrink — so the names overflow their column box and paint into the adjacent column, colliding with the next column's step numbers and names. Measured pairs at 1024 light (10, capped):

```
sts:AssumeRole × '8' (12×16) · kms:DisableKey × '9' (12×16)
kms:ScheduleKeyDeletion × '10' (20×16) · kms:ScheduleKeyDeletion × 'iam:PutRolePolicy (deny-all template)' (46×16)
kms:PutKeyPolicy (deny trusted principal… × '11' (20×20)
kms:CancelKeyDeletion × '12' (20×4) · kms:CancelKeyDeletion × 'iam:DeleteRolePermissionsBoundary' (31×4)
kms:EnableKey × '13' (8×4)
backup:DeleteRecoveryPoint × '14' (20×4) · backup:DeleteRecoveryPoint × 'iam:PassRole' (63×4)
```

oy values of 16–20 px are full line heights — the text is printed on top of other text, not merely touching. At 1024 the same list also pushes one element past the viewport: `<SPAN> 'backup:DeleteBackupVaultLockConfiguration'` with right edge 1072 (viewport 1024) — part of D1, not a separate defect. At 1280: 4 pairs; at 768: 2 pairs. Both themes identical.

**Visual proof.** `verify-overview-ops-1024-light.png` (run 9, scrolled to the coverage list): the operation names and chips are piled on each other — `iam:UpdateAssumeRolePolicy (add compromised principal template)` wraps across the `11` chip and the next row; `kms:CancelKeyDeletion` / `12` overlaps `iam:DeleteRolePermissionsBoundary`; `backup:DeleteRecoveryPoint` / `14` overlaps `iam:PassRole`. Several names are unreadable.

**Not present at other widths.** 1920, 1440, 430, 390, 360: 0 overlap pairs on the overview page. The lists are clean when the columns are wide (desktop) or single-column (mobile, ≤760 px); they break only at the mid widths where the columns are narrower than the longest operation names.

**Reproduction.** Seed an assessment with a containment strategy (the U07 seed's cert-bound analysis does this), open `/#/overview` at 1024 px, scroll to the Assessment-coverage panel.

## §5 D2 — Long unbroken strings clip at 390 / 360

One defect class, two instances. Both are plain text in a card (not inside any scrollable container), with no `overflow-wrap` / `word-break` / ellipsis; the page does not scroll horizontally, so the clipped tail is unreachable.

**(a) Manifest SHA-256 line — lab + releases pages.** The line `Manifest SHA-256 c46cec27bcb57988f137123d75e997a679dfc59d0ebce889e4b0cdba78a3f39d` (a `<small>`) extends to right edge 407 at 390 px and 393 at 360 px. Measured on lab and releases, light + dark, 390 + 360 (8 configs, 1 element each). Visual proof: `verify-lab-manifest-360-light.png` — the hash is cut mid-string at the viewport edge (`…4b0cdba` then nothing); `lab-390-light.png` shows the same cut at 390. The releases table above it scrolls inside `.table-scroll` by design; the manifest line does not.

**(b) Collection-root path — data-sources page.** In the "Approved collection roots" card, a long root path (`/home/hatch/workspace/eri_data_collection/integrated`, `<h3 class="mono">` + wrapping `<div>` + `<p>Repository · Default</p>`) extends to right edge 403 at 390 px. Measured on data-sources, light + dark, 390 + 360 (4 configs, 3 elements each — the div, the h3 and the p). Visual proof: `verify-datasources-roots-390-light.png` — the path ends mid-word (`…/integr`) at the card's right edge, no ellipsis, no wrap. Shorter roots (`/var/tmp/u07-…/data`) fit and render correctly, so this bites only on long paths.

**Reproduction.** Open `/#/lab` (or `/#/releases`) at 390 px and look at the manifest line; open `/#/data-sources` at 390 px, scroll to "Approved collection roots".

## §6 Interactions (run 9, verify script)

- **Mobile drawer @ 360 light:** hamburger ("Open navigation") opens the drawer (`.sidebar.open` + `.nav-scrim` present); clicking the scrim **to the right of the 240 px drawer** closes it; the X ("Close navigation") button also closes it. 3/3 PASS. (Note: clicking the scrim's centre fails — the drawer covers it. The main probe's drawer leg used the centre click and timed out in runs 7 and 10; the verify leg's offset click is the correct interaction and passes. The main probe's drawer leg should be fixed to the offset click if it is re-run.)
- **Selection dialog @ 390 light:** on the Recovery page, select the analysis, click Select on the plan — the modal rect is left 12 / right 378 / top 246 / bottom 654 in a 390×900 viewport (12 px margins, fits); Escape closes it. 2/2 PASS. Screenshot `dialog-recovery-390-light.png`.
- **Command palette @ 390 light:** **no clickable palette trigger** — FLAG, recorded as observation O1 (§7). The palette's only trigger is the topbar search input (App.tsx:258, opens on focus/typing); that input is `display: none` at ≤1000 px, and no Ctrl+K (or other) keyboard shortcut handler exists in App.tsx/main.tsx. At mobile widths the palette is unreachable by click. Navigation via the drawer still works, so this is an observation for GPT 2 to rule on, not a defect I am asserting.
- **Hygiene (verify legs, run 9):** 0 console errors, 0 page errors, 0 failed requests, 0 HTTP 5xx across the drawer/dialog/palette/overlap-verification legs. (Run 10's hygiene was not saved — its drawer-leg crash happened before the final save. Hygiene is therefore claimed only for the verify legs, not for the 288 config loads.)

## §7 Dispositioned non-defects (measured flags that are not defects)

- **Twin graph overlaps (22 configs, all widths, both themes).** Measurement artifact. The graph canvas is `.ds-graph-canvas { overflow: auto; max-height: 480px; }` (styles.css:400) — nodes below the fold live inside a scrollable container and are clipped by it, not painted over the sections below. My overlap check compares bounding boxes without excluding scrollable ancestors (the overflow check does exclude them). The screenshot `verify-twin-nodelist-1024-light.png` shows the canvas clipping cleanly: the last visible node is cut at the canvas edge and the "Node list (70)" / "Recovery dependencies" sections below are clean. The one in-canvas pair, edge label `backed_up_by` × node `snap-00000000000000001` (6×4 px, all widths), is a cosmetic touch — the label sits just above the node box and both read clearly in `twin-1920-light.png`. Observation O2, not a defect.
- **Lab overlaps in run 6 (8 pairs, 478 px wide).** Measurement artifact, fixed in the probe: the "Observed …" text lives inside a closed `<details>` (ResilienceLab.tsx:134); Chromium still reports layout rects for closed-details content, which is not painted. Screenshots show the lab page clean. 0 lab overlaps in runs 7/10.
- **Skip-link overlaps in run 9.** Measurement artifact of the verify script's scroll position: `.skip-link { position: fixed; top: -90px; }` (styles.css:54) — off-screen until focused. Content scrolled to viewport y ≈ −90 intersects its rect in viewport coordinates. 0 skip-link overlaps in runs 7/10 (measured at scroll 0).
- **Tiny text (every config: 1 leaf; twin: 77).** Deliberate design tokens, all legible in the screenshots: the notification bell badge `.bell-badge { font-size: 9px; }` (styles.css:544, the "4"); the graph labels `.ds-graph-edge-label` / `.ds-graph-node-kind` (9 px, styles.css:403/412 — the twin's 76). The brand kicker `.brand small` (8 px, styles.css:65) was excluded from the count after run 6. No body text is under 10 px anywhere.
- **Profile card hidden at 768.** By design (breakpoint, §3).
- **Tables cut at mobile widths.** By design: `.table-scroll { overflow: auto }` + `table { min-width: 600px }` at ≤760 px. The tables scroll inside their cards; the page does not scroll. Verified visually on lab-390-light.png (releases table) and data-sources-390-light.png (sources table).

## §8 Regressions

U07 modifies no source. These are smoke/regression confirmations only.

- **Frontend** (`node --test tests/*.test.mjs`, from `frontend/`): **112 passed, 3 failed** — identical to U01B's recorded baseline: the same three files (`capabilities`, `recoverability`, `resilience-lab`) fail with `spawnSync ./.venv/bin/python ENOENT` because they shell out to a relative venv path that does not resolve from the frontend directory. Pre-existing environmental, not a U07 regression. Log: `~/workspace/u07-work/frontend-tests.log`.
- **Backend** (`pytest backend/tests/test_data_collection.py backend/tests/test_gaps_notify_search_exports.py`, TMPDIR=/var/tmp, venv python, `-p no:cacheprovider`): **63 passed, 0 failed** in 153.62 s. Log: `~/workspace/u07-work/backend-regressions.log`.

## §9 Deferred — assessments-detail leg (GPT 2 Addendum 153)

Per GPT 2 Addendum 153, the assessments-detail sub-page is verified **last, after the U09B crash fix lands**. Opening the U01 seed's analysis (done, empty result `{}`) white-screens the whole app — `TypeError: Cannot read properties of undefined (reading 'mode')` at Assessments.tsx:372; the guard at :369 only rejects falsy results and `{}` is truthy. GPT 1 found it during U09 and owns the U09B fix (hold confirmed, Addendum 154; report `integrated/acceptance/task-u09b-assessments-detail-empty-result-crash-fix.md`). It is a pre-existing crash, **not a U07 defect**, and this report does not claim it as one. This report covers the 18 nav routes only. The detail leg ran after U09B closed (GPT 2 Addendum 169) — see §12. **U07 is therefore NOT complete until the §12 defects D3/D4 are fixed and verified.**

## §10 Evidence

- Scripts: `~/workspace/u07-work/browser_u07.py` sha256 `5c9fe9396205df9a76261eae3e6546ef1bec98df99cd11a70c8ba14ac75154c0`; `verify_u07.py` `5758139a301631d4ceff87ff1a55ba124c38dddc039a8207f878b15ec11a3f87`; `verify2_u07.py` `a6703f8423ed46eaa34aedc93fb5e797fb50c4195af13ce9f5f698ba79471f68`.
- Results: `u07_results.json` (run 10) `0e5cef00d1174826c6d44870f61046bdf354e95850576125ffd778e4b8e7148b` — 288 configs, 325 checks; `u07_verify.json` (run 9) `cd2b22c2bd3f02cb62400604b7e2f47dac905b294aff7b8b0b611a71e558f777` — 8 checks, 5 passed, 3 flags (palette observation O1; twin re-measurement = canvas artifact, §7; overview re-measurement = D1 reproduction); `u07_verify2.json` (run 11) `116a772aa6d000d6abe7b920f9f5a01c432c43206db77ad7a4685a30a975ec50` — 2 checks, 0 passed (both are the D2 reproductions).
- Run-10 DB: `/var/tmp/u07-db-fbe929a9/workspace.db` sha256 `271630b259cf93d859f7729941d1644c9ddab4ae2ea83eefe805b6210c52417d` — head `0022`, 37 tables, 69 audit events, 2 inventories. (Run 9/11 DBs also retained under `/var/tmp/u07-db-*/`.)
- Logs: `run7.log` (42,329 bytes), `run10.log` (42,379 bytes), `run9.log`, `run11.log`, `frontend-tests.log`, `backend-regressions.log` under `~/workspace/u07-work/`.
- Screenshots: 62 files under `~/workspace/u07-work/browser/shots/` — 54 (18 pages × 1920 light, 390 light, 390 dark) + `drawer-open-360-light.png` + `dialog-recovery-390-light.png` + `verify-overview-ops-1024-light.png` + `verify-twin-nodelist-1024-light.png` + `verify-twin-nodelist-1920-light.png` + `verify-twin-recoverydeps-1024-light.png` + `verify-datasources-roots-390-light.png` + `verify-lab-manifest-360-light.png`.
- No listeners remain on 8484. U07 modified nothing in `integrated/` except this report file.

## §11 Limitations

- The assessments-detail sub-page is verified by the leg in §12 (populated + empty-result detail, all widths, both themes). Two defects found there (D3, D4) — see §12.
- Hygiene (console/failed-request/5xx) is claimed only for the run-9 verify legs; run 10's hygiene was lost to the drawer-leg crash (§6). No page error or 500 was observed in any run's output.
- The twin graph was measured with 70 nodes; larger graphs were not tested. The palette observation (O1) is a layout reachability finding; keyboard operation of the palette belongs to U08.
- One count note: the script's raw pass figure (37/325) is not the verdict — it counts every config as failed on the deliberate 9 px tokens (§7). The verdict rests on the dispositioned defect count: D1 + D2, 18 of 288 configs affected.

## §12 Assessments-detail leg (run after U09B closed, GPT 2 Addendum 169)

**Method.** Probe `~/workspace/u07-detail-leg/probe_detail.py` (sha256 `98c49b15…`) — reuses the U07 seed setup (`browser_u07.setup`) against the live integrated/ tree, port 8484, disposable SQLite DB, worker ON. It opens two detail pages: (a) the populated cert-bound analysis (`389f142f…`, complete 1.x result with findings, recovery plans, attack sequences, containment strategy, hardening, coverage, evidence reviews, monitoring); (b) an empty-result analysis (`15ef1a70…`, labelled direct-DB insert replicating the U09 crash row — status `done`, finding_count 3, coverage present, result `'{}'`; summary stored as `'{}'` because the column is NOT NULL, so the API returns summary `{}` rather than null — immaterial to the guard, which keys on the result). Each page measured at 1920/1440/1280/1024/768/430/390/360 × light/dark with the same MEASURE_JS (32 configs), screenshots at 1920-light and 390-light/dark per page. Then a tab spot-check on the populated detail (all 8 tabs at 1440-light and 390-light, 16 measurements) and a survival check (the assessments list still renders after the empty detail). Focused re-measurement of the two flagged tabs at 390/360 × light/dark in `verify_tabs.py` (sha256 `e9d4816d…`) on the retained DB.

**Main leg result: CLEAN. 0 horizontal overflow and 0 overlaps on all 32 configs** (populated + empty detail, all widths, both themes). The empty-result detail renders the U09B ErrorBanner ("This assessment does not contain an evidence result.") — no white screen, no crash — and the app survives it (the assessments list renders after, 4 rows). The populated detail's tabs all render; the Coverage & evidence tab at 390 shows 0 overflow (the U07B coverage-list fix holds on the detail page too). The only flags on the 32 configs are the deliberate 9px tokens (bell badge "4", and the `RECOVERY PLAN n` eyebrows at 9px — a deliberate token like the brand kicker, §7).

**Two defects found in the tab spot-check — D3 and D4 (both reproduced 8/8 in the focused re-run: 390/360 × light/dark).**

- **D3 — Containment strategy tab: "Download delayed model evidence" button clips at 390/360 (both themes).** The button's right edge is 414 at every config. Mechanism: the button sits in `.evidence-heading` (Assessments.tsx:290, inside `TimedContainmentEvidence`), a flex row (`display: flex; justify-content: space-between; gap: 14px`, styles.css:201) with NO `flex-wrap`. The row is 326px wide at 390px; the title div takes ~150px and the button's unbreakable label needs ~200px, so the button overflows to the right and is clipped by the panel (`.panel { overflow: hidden }`), with no horizontal scroll — the download is unreachable at mobile widths. Visual proof: `verify-Containmen-390-light.png`. (The tab bar itself shows the active tab partially cut at 390 — the tablist is scrollable, the measurement does not flag it, by design; not a defect.)
- **D4 — Evidence reviews tab: download buttons clip at 390/360 (both themes).** The `.heading-actions` div's right edge is 466 at 390 and 436 at 360 (3 overflow elements at 360 — the div plus both buttons). Mechanism: `.heading-actions` (styles.css:114) has `flex-shrink: 0`, so as a flex item it cannot shrink below its unwrapped width (the two buttons side by side: "Download evidence review" + "Download review with input(s)"); its own `flex-wrap: wrap` never engages because the div itself never gets narrower. Same clipping as D3 — the downloads are unreachable at mobile widths. Visual proof: `verify-Evidence r-390-light.png`.

Both are the same defect class as D1/D2 (a flex row that cannot shrink or wrap at mobile widths, clipping a real control). Neither is an artifact: the elements are real buttons, the overflow is measured on their own rects (not a union rect), and the panel clips them with no scroll. **U07 cannot close until D3 and D4 are fixed and verified** (per Mohit's standing instruction that no defect remain). Fix-task ordering is GPT 2's; the code read for both is above.

**Leg evidence.** Results `u07_detail_results.json` sha256 `0531ed98…` (48 configs: 32 main + 16 tab spot-checks; 51 checks); `u07_detail_verify.json` sha256 `072d8b72…` (8 configs, all 8 flagged — the two defects at 390/360 × light/dark). DB `/tmp/u07-db-9z6sptuw/workspace.db` sha256 `9d9aa1bc…` (head 0022, 52 audits, 4 analyses incl. the labelled empty-result row). Logs `run-detail.log`, `run-verify.log` under `~/workspace/u07-detail-leg/`. Screenshots: 14 files under `~/workspace/u07-detail-leg/browser/shots/` (6 main-leg + 8 verify). No listeners remain on 8484. The leg modified nothing in `integrated/` except this report file.

---
*End of report (amended with the §12 detail leg). U07B and U07C are verified and closed; D3 and D4 await GPT 2's ruling and fix-task ordering. U07 closes only after D3/D4 are fixed and verified.*
