# Step 5 — Usability + Accessibility Report (CloudSentinel-X, dev/ only)

**Scope:** `~/workspace/eri_data_collection/dev/` only. `qual-r4/` untouched (verified by
drift check: 0 qual-r4 mismatches). Nothing written to the Mac. No security policy
weakened, no test modified to obtain a pass, no data fabricated. No backend code was
changed — all fixes are frontend-only.

**Method:** Playwright 1.65.2 + headless Chromium (same binary as Step 4), driven by
`dev/acceptance/step5-test.py` against the Step 4 seeded workspace
(`dev/acceptance/step4-work/data`, server on :8044, SQLite path). No live Muse
browser task was used. 21 routes (18 nav pages + inventory detail + assessment
detail + contract detail) × 3 viewports (1440 / 820 / 390) × 2 themes, plus a
CDP `Accessibility.getFullAXTree` audit (ground truth for accessible names),
keyboard walk-throughs, dialog/focus-trap tests, and WCAG contrast ratios computed
from the actual token values in `tokens.css`.

**Final result: 627 tests, 627 pass, 0 fail** — audit 539 + interaction 52 +
contrast 36. Frontend suite **111/111 pass** (`node --test tests/*.mjs`),
production build green (`tsc -b && vite build`).

- Harness: `dev/acceptance/step5-test.py`
- Merged results: `dev/acceptance/step5-work/step5-results-final.json`
  (also copied to `~/workspace/eri_data_collection/acceptance/step5-results-final.json`)
- Evidence screenshots + manifest: `dev/acceptance/step5-evidence/` (60 PNGs)
- Logs (also under `~/workspace/eri_data_collection/acceptance/` with `step5-` prefix):
  `step5-frontend-tests.log`, `step5-frontend-build.log`, `step5-drift-check.log`,
  `step5-results-audit-final.json`, `step5-results-interact-final.json`,
  `step5-results-contrast.json`

## 1. Per-page results

Counts are final-run tests per page (audit names/layout/headings × 6 viewport/theme
combos + CDP AX names + keyboard/interaction where the page has the control).
Contrast is token-level (36 pairs), not per-page.

| Page | Total | Pass | Fail | Notes |
|---|---|---:|---:|---:|---|
| Overview | 36 | 36 | 0 | Skip link, palette, account menu, theme toggle all keyboard-verified |
| Inventory | 32 | 32 | 0 | Import dialog + validation; search empty state |
| Inventory detail | 25 | 25 | 0 | Tabs converted to shared `Tabs` (roles + arrows) |
| Digital Twin | 29 | 29 | 0 | Graph zoom/reset, keyboard node select, node-list select; tablet overflow fixed |
| Assessments | 36 | 36 | 0 | List + detail tabs now real tablists; dialogs trap/Escape/return focus |
| Assessment detail | 25 | 25 | 0 | 8-tab tablist via shared `Tabs` |
| Resilience Lab | 25 | 25 | 0 | |
| Data Sources | 25 | 25 | 0 | |
| Software Releases | 29 | 29 | 0 | Reject dialog trap/Escape/return focus |
| Dependencies | 27 | 27 | 0 | Search, sort headers, pagination |
| Vulnerabilities | 32 | 32 | 0 | Search, severity filter, pagination Next/Previous, API-failure error UI + recovery |
| Recovery Contracts | 25 | 25 | 0 | |
| Contract detail | 25 | 25 | 0 | Delete dialog trap/Escape/return focus |
| Recovery Selection | 29 | 29 | 0 | Assessment-picker → Select dialog trap/Escape/return focus |
| Containment | 26 | 26 | 0 | Clickable row: Space now navigates (was Enter-only) |
| Hardening | 25 | 25 | 0 | |
| Monitoring | 25 | 25 | 0 | |
| Evidence | 25 | 25 | 0 | |
| Incidents | 32 | 32 | 0 | Report dialog: empty submit blocked, valid submit succeeds, `role=status` announcement verified live |
| Audit Logs | 25 | 25 | 0 | |
| Settings | 26 | 26 | 0 | Empty password change blocked by native validation, no sign-out |
| App shell | 1 | 1 | 0 | Live-region mechanisms (toast `role=status`, `ErrorBanner role=alert`, `Spinner role=status`, `aria-live` sections) |
| Tokens (contrast) | 36 | 36 | 0 | All pairs ≥ 4.5:1 after fix; see §3 |
| **Total** | **627** | **627** | **0** | |

### By check kind (final runs)

| Kind | Pass | Fail |
|---|---:|---:|
| `names` (innerText/textContent audit, 21 pages × 6 combos) | 126 | 0 |
| `ax-names` (CDP accessibility tree, desktop light + tablet icon rail) | 22 | 0 |
| `layout` (horizontal overflow, 21 pages × 6 combos) | 126 | 0 |
| `sr` (single h1, heading order, live regions) | 254 | 0 |
| `keyboard` (tab order, skip link, focus indicator, dialogs, menus, palette, tabs, rows) | 36 | 0 |
| `interaction` (dialogs, forms, graph, pagination, search/filters, error/empty states) | 27 | 0 |
| `contrast` (token pairs, both themes) | 36 | 0 |

## 2. Interaction results (detail)

- **Dialogs (7 tested: Import inventory, Report incident, Run assessment,
  2.0 recoverability, Delete contract, Reject artifact, Select alternative):**
  every dialog opens on its trigger, focus enters the dialog, 12 Tabs stay
  trapped inside, Escape closes it, and focus returns to the trigger.
  The shared `Dialog` already had this behaviour; the tests prove it on every
  dialog rather than assuming it.
- **Forms:** Import submit is disabled on an empty draft; pasting invalid JSON
  and validating shows the honest error report (no save). Incident empty submit
  is blocked (dialog stays open); a valid incident submits and appears in the
  list. Password empty submit is blocked by native `required`/`minLength`
  validation (2 `:invalid` inputs, URL stays `#/settings`, no sign-out).
- **Graph (Twin):** Zoom in 100% → 120%, Reset view restores 100%, keyboard
  (Tab to node, Enter) selects a node and shows the inspector; the node-list
  link selects a node after opening the disclosure.
- **Pagination / search / filters / sort:** Vulnerabilities (98 findings):
  search narrows, gibberish search shows the empty state, Next advances rows,
  Previous returns, severity filter changes rows. Dependencies: search narrows,
  sortable header reorders + sets `aria-sort`. Inventory gibberish search shows
  "No matching snapshots".
- **Error states:** with `/api/vulnerabilities*` aborted, the page shows an
  honest error UI (not blank/silent) and recovers fully once the API returns.

## 3. Contrast (WCAG AA, normal text ≥ 4.5:1)

Computed from the actual token values with the WCAG relative-luminance formula,
both themes, on surface / page-bg / soft backgrounds.

**Failures found and fixed (3):**

| Pair | Before | After |
|---|---|---|
| Light `--muted` on page bg `#f4f6f8` | 4.20:1 | **4.99:1** (`#66788a` → `#5a6b7c`) |
| Light `--faint` on card `#ffffff` | 2.85:1 | **4.97:1** (`#8b9bab` → `#5f7284`) |
| Dark `--faint` on card `#16222e` | 3.96:1 | **5.41:1** (`#6d8093` → `#8498a9`) |

`--faint` is real text, not decoration (placeholders, topbar path, footer,
metric sub-labels, gap-card notes), so the Step 4 "low-contrast by design"
call was not carried over. Hierarchy is preserved (faint still less prominent
than muted in both themes). All other 33 pairs already passed (body 12.5–16.9:1,
muted 4.55–7.13:1, accent/good/warn/bad/info 5.0–8.3:1, nav 4.55–13.1:1);
final run: **36/36 pass**.

## 4. Fixes made (frontend only)

### F1 — Contrast tokens (Step 5's only token change)
- `frontend/src/design-system/tokens.css:15` `--muted: #66788a` → `#5a6b7c`
- `frontend/src/design-system/tokens.css:16` `--faint: #8b9bab` → `#5f7284`
- `frontend/src/design-system/tokens.css:57` (dark) `--faint: #6d8093` → `#8498a9`
- Regression: contrast re-run 36/36 pass (was 33/36).

### F2 — Nav links had no accessible name on the tablet icon rail
At 761–1000 px the sidebar collapses to a 60 px icon rail and
`.sidebar .nav-item span { display: none }`, so all 18 nav links were unnamed
to assistive tech (desktop passed because the text was visible; mobile passed
because the sidebar is hidden). Before-fix evidence:
`step5-evidence/names-*-tablet-{light,dark}.png` (42 files).
- `frontend/src/App.tsx:174` — added `aria-label={item.name}` to every nav link.
- Regression: CDP AX audit at 820 px — 18/18 links named; names audit 126/126.

### F3 — Account menu did not close on Escape
- `frontend/src/App.tsx:86` — new `accountButton` ref.
- `frontend/src/App.tsx:87-94` — `useEffect` while the menu is open: Escape
  closes it and returns focus to the avatar button.
- `frontend/src/App.tsx:190` — `ref={accountButton}` on the avatar button.
- Before-fix evidence: `step5-evidence/fail-account-menu-escape.png`.
- Regression: keyboard audit passes (Escape closes, focus returns).

### F4 — Command palette could not find pages; no arrow-key navigation
Typing a page name ("vulnerabilities") matched only saved records, so the
palette returned nothing and Enter did nothing — the first-run "pass" for this
was a harness false positive (it checked body text, which contains the nav
label). Before-fix evidence: `step5-evidence/fail-palette-enter.png`.
- `frontend/src/App.tsx:163` — palette results now also match navigation pages
  (kind `Page`, after the more specific record matches).
- `frontend/src/App.tsx:84` — new `paletteActive` state.
- `frontend/src/App.tsx:183` — ArrowDown/ArrowUp move the active option,
  Enter navigates to the active option (was always the first).
- `frontend/src/App.tsx:184` — `aria-selected={i === paletteActive}` +
  `onFocus` sync; options remain focusable buttons.
- `frontend/src/styles.css:106` — `.account-menu-panel button[aria-selected="true"]`
  gets the hover background, so the keyboard-active option is visible.
- Regression: palette Enter navigates to `#/vulnerabilities`; ArrowDown moves
  `aria-selected` (verified with query `recovery`, 4 results).

### F5 — Tabs had no tab semantics and no arrow-key support (3 inline sites)
The shared `Tabs` component had `role=tablist` but no arrow keys, and three
sites used plain `<div class="tabs"><button>` with no roles at all
(Assessments list, Assessment detail, Inventory detail).
- `frontend/src/design-system/components.tsx:90-105` — new exported
  `tabListKeyDown` (APG: arrows move focus + activate, Home/End jump).
- `frontend/src/design-system/components.tsx:106-107` — `Tabs` uses it; added
  optional `className` prop (default `"tabs"`) so the detail tabs keep
  `tabs assessment-tabs` styling.
- `frontend/src/Assessments.tsx:35` — list tabs: `role="tablist"`,
  `role="tab"`, `aria-selected`, `onKeyDown={tabListKeyDown(...)}`
  (keeps the `Jobs · N active` live-count rendering verbatim).
- `frontend/src/Assessments.tsx:352` — detail tabs replaced with
  `<Tabs tabs={tabs} active={tab} onChange={setTab} className="tabs assessment-tabs" />`.
- `frontend/src/Inventory.tsx:121` — detail tabs replaced with `<Tabs … />`
  (same labels/counts; `onChange` also resets query + page as before).
- `frontend/src/components.tsx:6` — re-export `tabListKeyDown`.
- Regression: ArrowRight on Saved results selects + focuses Jobs; Home returns
  to Saved results; frontend suite still 111/111 (no visual change — same
  classes, same count rendering).

### F6 — Clickable table rows were Enter-only
- `frontend/src/design-system/components.tsx:68` — `DataTable` row `onKeyDown`
  now also handles `Space` (with `preventDefault()` so the page doesn't scroll).
- Regression: Space on a Containment row navigates to the assessment detail.

### F7 — Twin page overflowed horizontally at tablet width (820 px)
`.page-heading` stayed a flex row until 760 px, and the Twin snapshot
`<select style="min-width:240px; width:auto">` sized itself to its longest
option (~665 px), pushing the page to 988 px. Before-fix evidence:
`step5-evidence/overflow-twin-tablet-{light,dark}.png`.
- `frontend/src/styles.css:487-491` (`@media (max-width: 1000px)`) — heading
  wraps (`flex-wrap: wrap`, title `flex: 1 1 260px; min-width: 0`),
  `.heading-actions` and its `select` capped at `max-width: 100%`.
- Regression: `scrollWidth == clientWidth == 820` in both themes; after-fix
  screenshots `step5-evidence/pass-twin-tablet-{light,dark}-after-fix.png`
  (heading wraps, select truncates with ellipsis).

## 5. Harness defects found and fixed (not app defects)

The first audit run reported 194 "fails"; 190 were harness bugs, 4 were the real
defects above (F2, F3, F4, F7 — F1 was found by the contrast computation, F5/F6
by code inspection + targeted tests). The harness bugs, all fixed in
`step5-test.py` and re-verified:

1. **h1 count (126 false fails):** the audit formatted headings as `H1:…` but
   filtered with case-sensitive `startsWith('h1')`. Every page has exactly one
   h1; fixed to case-insensitive matching.
2. **Twin "unnamed" buttons (4 false fails + 42 tablet duplicates of F2):**
   the 11 node-list buttons sit inside a closed `<details>`; `innerText` is
   `''` there while `getBoundingClientRect()` is still non-zero in this
   Chromium. Verified via CDP `Accessibility.getFullAXTree` + screenshots that
   closed-details content is neither rendered nor exposed, and that the buttons
   carry their text as accessible names when the disclosure is open. The audit
   now excludes closed-details descendants (except `<summary>`) and falls back
   to `textContent` for name computation; the CDP AX audit is the authority.
3. **Per-page live regions (19 false fails):** live regions render
   conditionally (toast / success banner / error banner only when a notice or
   error exists), so a per-page DOM count is the wrong check. Replaced by one
   app-shell mechanism check plus a live verification: incident submit →
   `.success-banner[role="status"]` with text "Incident reported." appears.
4. **Palette Enter "pass" (false pass):** the check accepted "Vulnerabilities"
   in body text (the nav label). Tightened to require the hash to become
   `#/vulnerabilities` — which then correctly failed and led to F4.
5. **Test-selector bugs (fixed during the interact runs, no app impact):**
   contract-delete test navigated to the list route instead of the detail
   route; recovery test used `get_by_label("Assessment")` (resolves to 0 —
   the wrapping label's text includes option text) and a `get_by_label("Search")`
   that matched two inputs; graph node-list test clicked a button inside a
   closed disclosure. All fixed in the harness; `dialog_test` now records a
   failure instead of aborting the run when a trigger/setup fails.

## 6. What was verified and stays green

- Frontend suite: **111/111 pass** (`step5-frontend-tests.log`).
- Production build: **green** (`step5-frontend-build.log`; `tsc -b && vite build`).
- No backend code touched, so no backend suite was run in Step 5 (per brief:
  focused suites only for touched endpoints — none). The frontend suite covers
  the changed components; the Step 4 frontend tests still pass unchanged.
- No console/page errors in any run (`browser_errors: []` in all result files).

## 7. Drift vs the r4 manifest

`step2b-drift-check.py` (`step5-drift-check.log`): 273 manifest files —
**232 identical, 41 changed, 0 missing, 0 qual-r4 mismatches, 57 new in dev**
(new set identical to Step 4's). Step 5 newly changed 2 files vs r4
(`frontend/src/design-system/components.tsx`, `frontend/src/design-system/tokens.css`)
and further edited 5 files already changed by Steps 3/4
(`App.tsx`, `Assessments.tsx`, `Inventory.tsx`, `components.tsx`, `styles.css`).
All other changed/new files are Steps 1–4 work (security closure, relationships/
invalidation, Step 3 pages, Step 4 redesign, migrations, tests, scripts).
`frontend/tsconfig.tsbuildinfo` is a build artifact regenerated by `tsc`.

## 8. Not verifiable in this VM (Mac-side acceptance items)

- [ ] **Real screen reader run (VoiceOver on the Mac).** This VM verified the
  properties a screen reader depends on — accessible names via the CDP
  accessibility tree (22/22), roles (`tablist`/`tab`, `dialog`/`aria-modal`,
  `progressbar`, `img` with `aria-label`, `listbox`/`option`), labels on every
  input/select, heading order (single h1, no skipped levels, 21 pages × 6
  combos), and live regions (`role=status`/`role=alert`/`aria-live=polite`).
  Still owed on the Mac: VoiceOver walk-through checklist —
  (1) nav landmarks + skip link announce and work; (2) every dialog announces
  its title, traps focus, and returns focus on close; (3) tab arrow keys move
  and announce the selected tab; (4) graph nodes announce label + kind and
  activate with Enter/Space; (5) toast + stale-assessment alert are announced
  when they appear; (6) tables announce headers, sort state, and pagination.
- [ ] **Real mobile-device touch.** Layouts were verified at 390 px in both
  themes (no overflow, dialogs fit `calc(100dvh - 24px)`, toast goes full-width),
  but touch target size, tap behaviour, and iOS/Android browser chrome were not
  tested — owed on a real device.
- [ ] **Live Postgres / Docker paths.** PostgreSQL is absent in this VM (wiped
  by VM replacements; apt lock held by the runtime replay), Docker is absent.
  The app ran on the SQLite path here; Postgres adapter, container lifecycle,
  and live OSV paths are unqualified in this VM and remain Mac-side acceptance
  (per Step 5 brief, not a blocker).
- [ ] **axe-core automated scan.** axe-core is not available in this VM (the
  CDN download hangs — egress-blocked) and no axe package exists locally, so no
  axe run was performed. The manual audit used the live accessibility tree via
  CDP (`Accessibility.getFullAXTree`) plus computed-style focus checks, which
  covers names/roles/headings; an axe run on the Mac is a cheap additional
  sweep if desired, not a substitute for the VoiceOver run above.

## 9. Residual notes (not failures)

- The account menu closes on Escape or by toggling the avatar; it does not
  close on outside click. Deliberately left as-is (Escape + toggle satisfy the
  keyboard requirement; an outside-click close is a small optional polish).
- The palette listbox has no `aria-activedescendant` — options are real
  focusable buttons and the active option is `aria-selected` + visually
  highlighted, which is an accepted pattern; `aria-activedescendant` would
  require roving-focus rework for no user-visible gain.
- Dialogs keep `tabIndex={-1}` on the modal container with `outline: none`
  (focus indicator is on the dialog's first control / close button) — standard
  practice; the visible `:focus-visible` outline (2 px solid `--focus`) was
  verified on keyboard focus.
- Three "Step5 test incident — keyboard/validation probe" incidents were created
  in the **seeded test workspace only** (`step4-work/data`) by the interact
  runs (one per run) to verify the submit path; they are test data, not
  production records, and the DB is not the Mac workspace.

## 10. Server state

The Step 5 test server is still running (started detached with `setsid`):
`http://127.0.0.1:8044`, data dir `dev/acceptance/step4-work/data`,
log `dev/acceptance/step5-work/server2.log`. It serves the rebuilt `dist/`
with all Step 5 fixes. Stop it with `pkill -f "uvicorn backend.app.main:app --host 127.0.0.1 --port 8044"` when no longer needed.
