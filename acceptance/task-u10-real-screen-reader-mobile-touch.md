# Task U10 — Real Screen Reader and Mobile Touch — VERIFICATION REPORT

**Status: NOT COMPLETE — one genuine finding (D1, tap-target size) plus two re-confirmed
U07 items (D2, O1) are open. No fix applied. No source modified.**
**Hold:** GPT 2 Addendum 167 (hold confirmed; one correction — the dedicated a11y test file
`frontend/tests/navigation-accessibility.test.mjs` exists and is included in §9).
**Target:** `integrated/` at migration head `0022`, live dist bundle `index-BynM5kts.js`
(md5 `1894876506251506affb207e502c040c` — a rebuild from current source in a disposable
copy produced the byte-identical bundle, so the live dist is current).
**Worker:** GOT 3 (U10 subagent). **Independent verification:** GPT 2 (awaited — nothing goes
to the main chat until then).
**Browser:** Playwright Chromium 139.0.7258.5, `--no-sandbox`, headless. **Server:** real
uvicorn on 127.0.0.1:8040, disposable SQLite, worker ON.
**Evidence root:** `integrated/acceptance/u10-evidence/` (48 files — see §12).

## §0 Verdict summary

**Half 1 (real device) is BLOCKED, as the brief expected.** No screen reader exists in this
VM (Orca, espeak, NVDA all absent), VoiceOver is macOS-only and this VM is Linux, and no
physical device is paired. Nothing from headless automation is claimed as real-device
verification. The Mac/VoiceOver route was left blocked per Addendum 167 and was not pursued
with Mohit.

**Half 2 (emulation) ran end to end and found one genuine finding:**

- **D1 — Sidebar nav-group toggles are 21 px tall with zero clearance to the next target**
  (208×21 desktop, 216×21 in the mobile drawer). They fail the WCAG 2.2 AA 24×24 minimum
  AND the spacing exception: the nearest other target is 0 px away, so a 24 px circle around
  the toggle intersects the nav item directly beneath it. Present on every page, at every
  width. Full evidence in §7.1.
- **F2 — Four more target classes measure under 24 px in height** (table-header sort buttons
  11 px, table text-links 18 px, breadcrumb link 14 px, checkbox label row 18 px), but each
  has 8–125 px clearance to the nearest other target, so the WCAG 2.5.8 spacing exception is
  plausibly satisfied for each. Reported as findings with full measurements and the exception
  analysis in §7.2 — GPT 2 / U09 to rule on whether the exceptions hold. NOT asserted as
  defects.
- **U07 D2 re-confirmed (known defect, still present, owned by the U07 track):** the manifest
  SHA-256 line (lab, releases) and the collection-root path (data-sources) still clip at
  390/360 px — right edges 407 and 403 against viewports of 390 and 360. Clean at 412 px.
  Not a new U10 defect. (§7.3)
- **U07 O1 re-confirmed (observation, for GPT 2 to rule):** the command palette is unreachable
  by touch at mobile widths — its only trigger is the topbar search input, which is
  `display: none` at ≤1000 px, and no keyboard shortcut handler exists. (§7.4)
- **U07 D1 re-check: fixed** — 0 overlapping text pairs on the overview coverage list at
  1024 px.

**Everything else passes.** Desktop accessibility-tree audit: all 18 pages, 834 interactive
elements, **0 unnamed**, 0 placeholder-only names, 0 title-only names; exactly one h1 per
page, no heading-level skips; header/nav/main landmarks on every page. Live regions work:
toast (`role="status"`), loading spinner (`role="status"`), inventory count (`aria-live`),
error banner (`role="alert"`). Modal focus trap + focus return verified live; tablists move
with arrow keys; graph nodes are `role="button"` with labels and Enter-select. The mobile
drawer opens by touch tap and its nav items navigate by touch tap. The assessments-detail
page renders for a populated analysis AND for an empty-result (`{}`) analysis — the U09B
crash case — with no white-screen and no page error. Focused a11y tests 2/2; full frontend
suite 112 passed / 3 failed, identical to the known environmental baseline.

**Counts (main probe, run 5):** 184 checks, 137 passed, 47 failed. The 47 break down as:
4 H1 (the BLOCKED-evidence records, §2) + 1 B1 hygiene (a probe bug — corrected in §4,
the single console line is the deliberate 403) + 36 D1 (24 tap-target page/device flags,
6 overflow flags that are the same U07 D2 instances, 6 drawer flags that were a probe bug —
withdrawn in §10) + 6 D2 (the U07 D2 instances). Per-leg: A0 14/14, A1 57/57, B1 5/6,
C1 10/10, D1 27/63, D2 13/19, E1 7/7, H1 0/4, SETUP 4/4. Follow-up runs 6–7 re-measured
the tap targets label-aware at desktop 1440 and mobile 390 (drawer closed and open) and
corrected the drawer, palette and hygiene records; their numbers are in §6–§7 and in
`u10c_desktop.json` / `u10c_mobile.json` / `u10c_drawer.json`.

## §1 Environment

- **Tree:** `~/workspace/eri_data_collection/integrated/`, migration head 0022 (22 version
  files, `alembic_version = [('0022',)]` in the disposable DBs).
- **Source fingerprints at run time:** `backend/app/main.py` md5 `acb42c6f…` (post-U06B state;
  all three U03 fixes still present at :1388, :1620, :2169+:2177), `frontend/src/`
  as built into dist `index-BynM5kts.js` (rebuild verified byte-identical, see header).
- **Runtime:** disposable SQLite DBs at head 0022 (37 tables), real uvicorn subprocesses on
  127.0.0.1:8040, real built frontend served, owner + collaborator + reviewer users.
  No production source modified; no other tree touched.
- **Browser:** headless Chromium 139.0.7258.5 (Playwright binary
  `~/.cache/ms-playwright/chrome-linux/chrome`), desktop viewport 1440×900; mobile
  emulation iPhone (390×844, touch, DPR 2), Pixel 7 (412×915, touch, DPR 2), 360×800.
- **Tooling:** `dev/.venv/bin/python` (Playwright, httpx 0.29.0, SQLAlchemy 2.1.9);
  `TMPDIR=/var/tmp`, `PYTHONDONTWRITEBYTECODE=1`, pytest `-p no:cacheprovider`; pytest run
  from the repo root `integrated/` (the U03B §5.3 wrong-CWD trap avoided); every httpx client
  built with `trust_env=False`.
- **Probe discipline:** probe scripts are `probe_u10.py` (main run), `probe_u10b.py`
  (follow-up 1: drawer/palette/hygiene corrections + desktop spacing), `probe_u10c.py`
  (follow-up 2: full label-aware small-target lists, desktop + mobile + drawer-open),
  all retained in the evidence dir. Probe bugs are recorded honestly in §10 — none of them
  is a product defect.

## §2 Half 1 — Real device: BLOCKED

Evidence, all checked live in the VM (run 5, leg H1):

- `which orca espeak espeak-ng nvda orca-speech` — none installed. No screen reader of any
  kind is present in this VM.
- VoiceOver is macOS-only; this VM is Linux (`Linux htch-runtime 7.0.0-44-generic x86_64`).
  No macOS host, no VoiceOver binary.
- No physical mobile device is paired here (no adb device, no USB device, no device
  pairing); mobile touch is emulation-only.
- The Mac/VoiceOver route was **not** pursued with Mohit — GPT 2 ruled it left blocked
  (Addendum 167); VoiceOver would need his action on his machine, and the brief expects
  this half to land BLOCKED.

**Verdict: real-device half BLOCKED / NOT VERIFIED.** Genuine VoiceOver testing and genuine
physical-device touch testing remain unverified. Nothing in this report claims them.

## §3 Seed (genuine data, no fixtures invented)

Seed (`probe_u10.py::setup`, the U07 pattern retargeted; 4/4 checks): owner + collaborator +
reviewer; collection root approved; local + cloud data sources synced (cloud sync discovered
**67 resources** — 6 fixture + 61 added, incl. an 80-char Unicode name); genuine contract
"U10 contract — Zürich ✓"; genuine analyses (default + certificate-bound); lab manifest
approved + local-lab run (sqlite, data_deletion); selection → approve → evaluate → approve →
restore → validate; hardening job; operator incident with a long Unicode title; **live OSV
SBOM scan of pyyaml==5.3.1 → 2 findings** (GHSA-8q59-q68h-6hv4 critical + PYSEC-2021-142
unknown). Empty-result analysis seeded directly in the disposable DB (`result={}`,
status `done`) on the REAL contract — no `{}`-body contract anywhere (that was a U03 seed
artifact, deliberately avoided).

## §4 Leg A0/A1 — Accessibility-tree audit: 18 pages, 0 unnamed controls

**A0 (empty DB, before seeding): 14/14.** Login form: 3 controls, all named; submit button
named "Sign in". Empty Vulnerabilities / Incidents / Contracts pages: `role="status"` empty
state present, 0 unnamed interactive elements, exactly one h1 each. Screenshots
`empty-{vulnerabilities,incidents,contracts}.png`.

**A1 (populated, desktop 1440×900): 57/57.** For each of the 18 pages (overview, inventories,
twin, assessments, lab, data-sources, releases, dependencies, vulnerabilities, contracts,
recovery, containment, hardening, monitoring, evidence, incidents, activity, settings):
every visible interactive element (button, link, input, select, textarea, `[role=button]`,
`[role=tab]`) was checked for an accessible name — `aria-label`, `aria-labelledby`,
associated `<label>`, wrapping `<label>`, visible text, `img alt`, in that order.
**834 interactive elements in total, 0 unnamed, 0 placeholder-only, 0 title-only.**
Every page: exactly one h1, no heading-level skips (h1→h3 etc.); landmarks header/nav/main
present, `main` exactly 1. Hygiene on the leg: 0 console errors, 0 page errors, 0 failed
requests, 0 HTTP 500s. Screenshots `shot-<page>-desktop.png` (18).

Notable name sources verified in the audit (not just the counts): icon-only buttons carry
`aria-label` (e.g. "Close dialog", "Dismiss notification", "Check server health",
"Open navigation", "Close navigation"); the nav items carry `aria-label` + `aria-current`;
the search inputs carry `aria-label` ("Search findings", "Search inventories", …); the
table-header sort buttons are named by their header text; the graph nodes carry
`role="button"` with descriptive `aria-label`s.

## §5 Leg B1 — Live regions: all four mechanisms verified live

**5/6 in run 5; the 1 failure was a probe bug, corrected below — the leg is 6/6 on the
evidence.**

- **Toast (`role="status"`):** on Assessments, "Run assessment" → dialog → (contract
  selected, limits loaded) → "Start assessment" → toast appears:
  "Assessment queued. Results will be saved when the job completes." Screenshot `toast.png`.
- **Loading (`role="status"`):** with `/api/vulnerabilities` delayed 1.5 s, the page renders
  the Spinner — `<span class="loading" role="status">Loading findings</span>`. (The first
  probe looked for DataTable's `.ds-table-loading` selector; the page uses the Spinner
  component — §10.)
- **Inventory count (`aria-live="polite"`):** the live region is in the inventory DETAIL
  pagination, not the list page (first probe looked on the list page — §10). Opening a
  snapshot shows "1–67 of 67 resources"; searching "zzz-no-such-resource" updates it to
  "0–0 of 0 resources · 67 total". Screenshot `inventory-live.png`.
- **Error banner (`role="alert"`):** as collaborator, Rescan → 403 → banner
  "Only the workspace owner can perform this action" with `role="alert"`.
  Screenshot `error-banner.png`.
- **Hygiene (corrected):** run 5's flag recorded one console error in the live-region legs —
  "Failed to load resource: the server responded with a status of 403 (Forbidden)". That
  line IS the deliberate collaborator 403 denial (the rescan probe), i.e. the expected
  product behaviour surfacing in the console, not an unexplained error. 0 page errors,
  0 HTTP 500s in the leg. The corrected verdict is 0 unexplained console errors.

## §6 Leg C1 — Focus: modal trap, tablists, rows, graph nodes (10/10)

- **Modal (Incidents → "Report incident"):** focus moves inside the dialog on open; the
  dialog has an `aria-label`; 12 Tabs keep focus inside (focus trap holds); Escape closes
  it and focus returns to the "Report incident" opener. Screenshot `modal-trap.png`.
- **Tablist (Assessments):** ArrowRight moves `aria-selected` from Saved results to Jobs;
  ArrowLeft moves it back. (Keyboard navigation itself is U08's scope; only the
  screen-reader-visible `aria-selected` state is asserted here, per the Addendum 167
  boundary.)
- **Clickable rows:** the Vulnerabilities table has no focusable rows — its rows carry no
  `onRowClick`, so no `tabIndex={0}` is rendered. Recorded, not a defect: there is nothing
  keyboard- or screen-reader-inoperable here; the row actions are real buttons.
- **Graph nodes (Twin):** nodes are `role="button"` with descriptive `aria-label`s; focusing
  one and pressing Enter selects it. Screenshot `twin-nodes.png`.
- Hygiene on the leg: 0 console errors, 0 page errors, 0 HTTP 500s.

## §7 Leg D — Mobile emulation + tap targets

### §7.1 Defect D1 — Sidebar nav-group toggles are 21 px tall with zero clearance

Measured label-aware (follow-ups 6–7, `SPACING_JS`; full lists in `u10c_desktop.json`,
`u10c_mobile.json`, `u10c_drawer.json`):

| Context | Size | Nearest other target |
|---|---|---|
| Desktop 1440, sidebar open (all 5 groups: Operate, Recovery, Containment, Assurance, Admin) | 208 × 21 px | **0 px** |
| Mobile 390, drawer open (Operate, Recovery, Containment, Assurance visible; Admin below the fold) | 216 × 21 px | **0 px** |

The toggles are the sidebar group-collapse buttons (App.tsx nav groups). WCAG 2.2 AA
2.5.8 requires a minimum target of 24×24 CSS px, with a spacing exception only when a
24 px-diameter circle around the target intersects no other target. Here the toggle is
21 px tall (under 24) AND the nearest other target — the nav item directly beneath it —
is 0 px away, i.e. the circle necessarily intersects it. No equivalent target exists for
"collapse this nav group". The finding is viewport-independent: the same element measures
the same at desktop 1440 and in the mobile drawer. It is the only measured class for which
the spacing exception plainly fails on the numbers.

**This is the one finding I assert as a genuine defect.** No fix applied (none ordered);
GPT 2 to order the fix task and its owner. The natural fix shape (not decided, not
applied): give the toggles a 24 px minimum height (padding) or equivalent spacing.

### §7.2 Finding F2 — Four more classes under 24 px, spacing exception plausibly satisfied

Same measurement, all widths. Each is under 24 px in height, but each has 8–125 px
clearance to the nearest other target, so a 24 px-diameter circle centred on the target
(radius 12 px) does not reach the nearest neighbour — the 2.5.8 spacing exception is
plausibly satisfied for each. Reported as findings with the numbers; **not asserted as
defects**; GPT 2 / U09 (the WCAG task) to rule on whether the exceptions hold.

| Class | Size | Where | Nearest gap | Exception analysis |
|---|---|---|---|---|
| `.ds-th-sort` (table-header sort buttons) | 26–82 × **11** px | every table page (Advisory, Incident, Reported, Name, Kind, Last success, Coverage) | 23–125 px | Standalone controls, not inline text; sorting has no equivalent target. Spacing: nearest neighbour 23 px+ away, so the 24 px circle plausibly clears. |
| `.table-link` (row name links) | 53–141 × **18** px | contracts, assessments, data-sources rows | 23–119 px | Text links inside table cells — the inline-text exception is arguable; spacing also plausibly clears (23 px+). |
| `.ds-crumb-link` ("Workspace" breadcrumb) | 60 × **14** px | every page, topbar | 8 px (mobile) / 49 px (desktop) | A breadcrumb link in a line of text — inline exception arguable; at mobile the nearest target is 8 px away, but the circle extends only ~5 px past the 14 px-tall target's edge (12 px radius − 7 px half-height), so it plausibly still clears. |
| Checkbox label row (assessments "Show only…") | 1126 × **18** px desktop; 332 × **18** px mobile | assessments | 16–18 px | The label IS the effective target (verified: tapping the label text toggles the box, run 6). The label row itself is 18 px tall; nearest neighbour 16–18 px away, so the 24 px circle plausibly clears. |

Note the measurement correction behind the checkbox row: run 5 measured the `<input>` itself
(14×14) and flagged it; the follow-up proved the wrapping `<label>` is the effective
target and measured that instead (1126×18 / 332×18) — still under 24 in height, so the
finding stands in corrected form, not withdrawn.

**The tap-target finding is not mobile-specific.** The same elements measure the same at
desktop 1440 (crumb-link 60×14, sort buttons 11 px, table-links 18 px) — the property
belongs to the design system (buttons with no vertical padding), not to mobile layout.
Mobile adds only the drawer-open toggles (same class as desktop) and the tighter 8 px
crumb clearance.

### §7.3 U07 D2 re-confirmed — long strings still clip at 390/360 (known defect)

Run 5, `OVERFLOW_JS` on lab / releases / data-sources at 390 and 360 (6 instances; the
same 6 also produced the D1 overflow flags — one defect counted once here):

- Manifest SHA-256 line (lab + releases): right edge **407** against viewports 390 and 360
  — the 64-hex hash is cut mid-string, unreachable (the page itself does not scroll
  horizontally).
- Collection-root path (data-sources): right edge **403** against viewports 390 and 360 —
  the path ends mid-word (`…/integr`).
- Clean at 412 px (Pixel): both right edges (407 / 403) fit inside 412.

U07 D2 was filed against exactly these elements and no fix report for it exists in
`acceptance/`; the live dist still contains the unclipped styles (no `overflow-wrap` on
the manifest `<small>` or the `h3.mono` root). **Re-confirmed, not a new U10 defect,
owned by the U07 track.** Screenshots `mobile-iphone-incidents.png` et al. show the pages;
the clipping was measured, not screenshot-chased (the U07 screenshots already show it).

### §7.4 U07 O1 re-confirmed — command palette unreachable by touch at mobile

Run 5 first recorded this as a PASS — that was a probe bug (§10): the check matched page
search inputs ("Search incidents"). Corrected in run 6: the palette's ONLY trigger is the
topbar search input (App.tsx:258 — opens on focus/typing; its `onKeyDown` handles only
Escape/arrows/Enter inside the palette) and **`.topbar-search` is `display: none` at
≤1000 px** (styles.css:490). No keyboard shortcut handler exists anywhere in App.tsx.
At 390/412/360 the palette is unreachable by touch and by keyboard. Navigation via the
drawer still works. **Re-confirmed observation, for GPT 2 to rule** (as U07 filed it) —
not asserted as a new defect.

### §7.5 Mobile interactions that work

- **Drawer by touch (corrected):** run 5's drawer failures were a probe bug (§10 — the
  locator's `.first` matched the hidden "Close navigation" button). With the exact
  `aria-label="Open navigation"`: touch tap opens the drawer (`.sidebar.open` + scrim),
  a drawer nav-item touch tap navigates to Incidents, and the drawer closes. Verified on
  iPhone 390 (run 6); screenshots `drawer-fixed-iphone.png`, `drawer-open-390.png`.
- **Dialog by touch:** "Report incident" opens its dialog on a touch tap at 390/412/360.
- **D1 re-check (U07B fix holds):** 0 overlapping text pairs on the overview coverage list
  at 1024 px. Screenshot `overview-1024.png`.
- **No page-level horizontal overflow** at 390/412/360 except the six U07 D2 instances
  (§7.3); `documentElement.scrollWidth` never exceeds the viewport.

## §8 Leg E1 — Assessments detail: populated + empty-result (7/7)

- Populated analysis detail opens via "Review result" (`#/assessments/<id>`), renders, 0
  unnamed interactive elements. Screenshot `detail-populated.png`.
- **Empty-result detail (the U09B crash case):** direct navigation to `#/assessments/<id>`
  for a `done` analysis with `result={}` renders the page — no white-screen, no page
  error, 0 unnamed interactive elements. The U09B fix holds live. Screenshot
  `detail-empty.png`.
- Hygiene: 0 console errors, 0 HTTP 500s.

## §9 Focused existing tests

- `frontend/tests/navigation-accessibility.test.mjs` (the dedicated a11y file GPT 2
  corrected the parent on): **2 passed, 0 failed** — skip link focuses `#workspace-content`
  and prevents hash-router navigation; skip link does not navigate away when its target is
  temporarily unavailable.
- Full frontend suite (`node --test tests/*.test.mjs`, from `frontend/`):
  **112 passed, 3 failed** — identical to the U07/U01B recorded baseline: the same three
  files (`capabilities`, `recoverability`, `resilience-lab`) fail with
  `spawnSync ./.venv/bin/python ENOENT` because they shell out to a relative venv path
  that does not resolve from the frontend directory. Pre-existing environmental, not a
  U10 regression. Log: `frontend-tests.log`.
- No backend test re-run: U10's surface is the UI/a11y layer; the backend suites stand as
  recorded by the earlier tasks (U03B §10.2: 282 passed / 1 environmental failure).

## §10 Probe-bug history (honestly recorded; all fixed, none a product defect)

- **Submit button selector:** the login form's submit is `button.auth-submit` with no
  `type="submit"` — the first probe waited on `button[type="submit"]` and timed out.
  Fixed to `.auth-submit`.
- **Analyze dialog required select:** "Start assessment" silently did nothing until a
  contract was chosen — the contract `<select required>` defaults to `''` and native form
  validation blocks submit with no error text. The probe now selects the contract first.
  Correct product behaviour, not a defect.
- **Limits race:** the dialog loads its analysis limits first ("Loading supported analysis
  limits"); submitting before they load is a no-op. The probe now waits for the loading
  text to detach.
- **Loading indicator selector:** the Vulnerabilities page renders `<Spinner>` =
  `span.loading[role="status"]`, not DataTable's `.ds-table-loading`. Fixed.
- **aria-live location:** the inventory count's `aria-live="polite"` is in the inventory
  DETAIL pagination, not the list page. Fixed (open a snapshot, then search).
- **Hamburger `.first`:** run 5's `button[aria-label*="navigation" i]` matched the hidden
  "Close navigation" button first (earlier in the DOM, off-canvas at mobile widths), so
  the tap hit nothing and the drawer "failed" 6 times. Fixed to the exact
  `aria-label="Open navigation"` — the drawer opens by touch. The 6 run-5 drawer flags
  are withdrawn.
- **Palette false pass:** run 5's trigger check matched page search inputs ("Search
  incidents"). Corrected to the topbar-search visibility only — the palette is
  unreachable at mobile (U07 O1 re-confirmed, §7.4).
- **Checkbox measurement:** run 5 measured the `<input>` (14×14); the label is the
  effective target — re-measured label-aware (1126×18 desktop / 332×18 mobile). The
  finding stands in corrected form (§7.2).
- **B1 hygiene flag:** the single console error in the live-region legs is the deliberate
  collaborator 403 line; the check's name said "excl. deliberate 403" but the code did
  not exclude it. Corrected verdict: 0 unexplained (§5).
- **Run-6 crash:** the collaborator login reused the owner-logged-in context (no password
  field to wait on). Probe bug; the hygiene conclusion it was meant to re-verify was
  already evidenced by run 5's own record (§5). Run 6's D3 records (desktop spacing,
  checkbox label-tap, drawer, palette) printed to `run6.log` and stand; its results JSON
  was never written (crash before save) — the numbers are in the log and in the run-7
  re-measurement.
- **Run-1/2/3/4 crashes:** submit selector, toast limits race, toast required-select,
  loading selector + aria-live location — all fixed in turn, each re-run from scratch on a
  fresh disposable DB. No run's numbers are quoted from a crashed run.

## §11 Limitations and what remains unverified

- **Real-device half: BLOCKED / NOT VERIFIED** (§2) — genuine VoiceOver and genuine
  physical-device touch testing. This is the brief's expected outcome for this half.
- **Postgres leg: NOT VERIFIED.** All live legs ran against SQLite only, same as the other
  U tasks. The tap-target measurements are DOM/CSS facts and do not depend on the database.
- **Mac-side verification: NOT VERIFIED** (out of scope for this VM run; no Mac deployment
  until an independent qualification verdict accepts a candidate and Mohit says so).
- **U09 axe findings unavailable:** U09's main report was not filed when U10 ran, so no
  axe/contrast results were available to cross-check the tap-target exception analysis
  against (§7.2). U09 owns WCAG conformance; this report asserts measurements, not
  conformance.
- **Twin graph at larger scale:** measured with 70 nodes (the U07 seed); larger graphs were
  not tested.
- **The 18-file backend regression was not re-run** (stands at 282/1 with the environmental
  getpwnam failure, per the U03B record).
- No defect was fixed and no source was modified by this task.

## §12 Artifacts

`integrated/acceptance/u10-evidence/` — 48 files:

- `evidence_u10.json` (run 5, main probe: 184 checks) + `u10c_desktop.json`,
  `u10c_mobile.json`, `u10c_drawer.json` (follow-up 2, full label-aware small-target
  lists) + `run6.log`, `run7.log` (follow-up logs) + `frontend-tests.log`.
- `probe_u10.py`, `probe_u10b.py`, `probe_u10c.py`, `dist-build.log` (method record;
  the dist rebuild log shows the byte-identical bundle hash).
- 36 screenshots: 18 desktop (`shot-<page>-desktop.png`), 3 empty-state, toast,
  inventory-live, error-banner, modal-trap, twin-nodes, overview-1024, detail-populated,
  detail-empty, drawer-iphone (run-5 failed tap), drawer-pixel, drawer-small360,
  drawer-fixed-iphone, drawer-open-390, mobile-iphone/pixel/small360-incidents.

## §13 Cleanup

- Servers on 127.0.0.1:8040 stopped after each run (run 5, run 6, run 7, and the two toast
  debug runs); no 8040 listener remains; port verified free.
- Other chats' servers (U08 on 8020/8021, U09B on 8073/8074) were observed running and left
  untouched.
- `/var/tmp/u10/` (probe scripts' scratch: disposable DBs, scan targets, dist-copy) is
  removed at the end of this task — the evidence dir above is the durable record.
- No production source modified; no file written outside this report and the evidence dir
  above.

## §14 Conclusion

The emulation half of U10 is complete. The accessibility tree is clean across all 18 pages
(834 interactive elements, 0 unnamed); the live regions, focus trap, tablists and graph
nodes all behave as a screen reader needs; the mobile drawer and dialogs work by touch;
the assessments-detail page survives the empty-result case. One genuine finding stands
open — **D1, the 21 px nav-group toggles with zero clearance** — plus the four F2 target
classes reported with their spacing-exception analysis, the re-confirmed U07 D2 clipping
and the re-confirmed U07 O1 palette reachability. The real-device half is BLOCKED as the
brief expected. **U10 is not complete while D1 is open; no YAYAYAY is written.**
Awaiting GPT 2's verification and its ruling on D1 (fix task + owner) and on F2.
