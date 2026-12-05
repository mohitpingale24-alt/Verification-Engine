# Task U08C — Preserve focus across the 5s poll re-render (D2 fix)

## 0. Task and authority

- **Defect fixed:** U08 D2 — focus lost to `<body>` on the 5s auto-refresh, Assessments + Inventories only. The focused row node was replaced by the poll re-render (isConnected=false); forward Tab could never reach the assessments tail controls (Next + Refresh list) in one 5s window.
- **Hold:** GPT 2 Addendum 178 (fix shape accepted). **Go-ahead:** main chat, 2026-12-02 20:52:56 IST.
- **File owned:** `integrated/frontend/src/pagination.tsx` ONLY. No changes to Assessments.tsx / Inventory.tsx / any other source file.
- **Report:** `integrated/acceptance/task-u08c-poll-focus-preservation-fix.md` (this file).
- **Evidence:** `~/workspace/u08c-work/` (logs, harness scripts, diag scripts, final DB).
- **Result: D2 fixed and verified. 0 failures across all legs.**

## 1. Root cause (as verified by GPT 2, Addendum 178)

`useCollectionPage` (pagination.tsx) runs its own 5s interval and its fetch effect called `setLoading(true)` on EVERY refetch. Both defective pages swap the whole table for a spinner on `loading` — Assessments.tsx:58 `{loading ? <Spinner text="Loading assessments" /> : <table/>}` and Inventory.tsx:28 (same pattern) — unmounting the focused row control each tick. Rows use stable `key={a.id}` / `key={x.id}`, so React reuses the DOM nodes if the table stays mounted. The App-level 5s interval (App.tsx:184) is NOT the culprit.

## 2. The fix (pagination.tsx, one file)

- `useRef` added to the react import. New state `[refreshing, setRefreshing]`.
- Latest-result ref: `const resultRef = useRef(result); resultRef.current = result;` — `result` is deliberately NOT added to the effect deps (that would loop: setResult → effect re-run → fetch → …).
- Fetch effect: `const hasUsableData = !!resultRef.current && resultRef.current.request === request; if (hasUsableData) setRefreshing(true); else setLoading(true);` — and `.finally` (guarded by `!aborted`) clears both flags. Aborted runs never touch flags (cleanup aborts; the new effect run sets the right flag). On background-refresh error: error is set, refreshing→false, old data stays displayed.
- Hook returns `refreshing` (additive; `PageControls`' prop type is `ReturnType<typeof useCollectionPage>` so it typechecks automatically).
- PageControls: status line gains the `refreshing` branch (`… · Refreshing…`); Refresh button `disabled={page.loading || page.refreshing}`, spinner text `Refreshing` when refreshing and not loading, else `Loading`. Previous/Next unchanged (stay enabled during background refresh — desirable). The Refresh `<button>` node is never replaced by React when only children/props change, so focus on it survives.
- **Deliberate choice (deviation from the brief's literal "use refreshing"):** the Refresh button is disabled on `loading || refreshing`, not `refreshing` alone. Refreshing-only would ENABLE the button during initial load, an unrequested regression; `loading || refreshing` preserves the existing disabled-during-initial-load behaviour while satisfying the intent (manual refresh gives busy feedback).
- **Correction to the brief:** it says "13 call sites" — the real count is **17 call sites in 12 files** (grep-verified): App.tsx:452 (audit), Assessments.tsx:50, Contracts.tsx:12, DataSources.tsx:133/366/367, Dependencies.tsx:13, Incidents.tsx:35, Inventory.tsx:21, RecoveryDependencies.tsx:11, RecoverySelection.tsx:54/55/56, ResilienceLab.tsx:107/108, SoftwareReleases.tsx:14, Vulnerabilities.tsx:21. Every `loading` consumer is a display swap (spinner vs content) or PageControls button disabling; no consumer depends on `loading=true` during a background refresh for correctness, so keeping content mounted across ticks is strictly the intended direction everywhere. (App.tsx has its own local `refreshing` state, workspace-level — no collision with the hook's `page.refreshing` property.)

## 3. Build

- `npm run build` (tsc -b && vite build) exit 0. Typecheck (`npx tsc -b`) exit 0, 0 errors.
- OLD dist: CSS index-C5URBxMR.css (43,302 bytes, md5 `01ebf8f1643b6f22549823077caca47c` — UNCHANGED, no CSS touched), JS index-BBBgzRPS.js (md5 `431e42292976346e5161d80e5e1189f4`).
- NEW dist: CSS index-C5URBxMR.css (identical md5), JS **index-DYM3-DSk.js** (498.97 kB, md5 `696f49097894effff76fdf8fb695408f`).
- Verification copy `tasku08c-scratch/` (rsync from integrated/ post-fix, diff clean except PROVENANCE.md; node_modules symlink → integrated's). Head 0022.

## 4. Verification setup

- Copy `tasku08c-scratch/`, head 0022. Workspace DB: copy of `~/workspace/u08b-work/dbs/workspace_u_final.db` (88 analyses / 151 jobs / 59 notifications, head 0022) at `/var/tmp/u08c/u/workspace.db`. Server on 8020 (same recipe as U08B). Playwright Chromium **139.0.7258.5** on CDP 9222, `--window-size=1440,900` (viewport 1440×761). Admin cookies (admin@example.test). Harness: `u08_core.js` + `u08_legs_ab.js` copied from u08b-work, paths re-pointed; three new diag scripts in `~/workspace/u08c-work/`.

## 5. Verification results

### Leg 1 — Leg B walk, assessments + inventories (targeted): 20 checks, 0 failed

`logs/legs_ab_ai.log`. Inventories 37/37, missing=0, passes=3, naturalEnds 3/3. Assessments 140/140, missing=0, passes=5, naturalEnds 4/5. **Coverage PASSES on both defective pages** — Next + Refresh list are now reached by forward Tab (U08: missing=2 on assessments). Log: `=== 20 checks, 0 failed ===`.

### Leg 2 — Focus survival (the D2 mechanism, directly): 8 checks, 0 failed

Script `u08c_focus_survival.js`, log `logs/focus_survival.log`. Focus a mid-table row control, wait 7 s (crosses ≥1 poll tick, tick confirmed by API fetch counts via performance resource timing), assert the SAME DOM node is still focused (`document.activeElement === stored ref`, `isConnected=true`):
- Assessments "Review result"[9]: same node still focused after 7 s, tick fired.
- Inventories "Inspect"[0]: same node still focused after 7 s, tick fired. (Inventories has a single snapshot in this workspace, so Inspect[0] is the whole table; U08 measured the D2 drop on it.)

### Leg 3 — Dialog Escape after a 6.5 s wait (D2 dialog-opener consequence): 11 checks, 0 failed

Script `u08c_dialog_escape.js`, log `logs/dialog_escape.log`. Vulnerabilities "Mark reviewed" (the U08 c3 mechanism dialog): fast Escape → opener; slow Escape after 6.5 s → **opener** (U08: body). Focus stays inside the dialog across the tick. Assessments "Run assessment" dialog: opens, focus inside after tick, slow Escape → opener. `=== 11 checks, 0 failed ===`.

### Leg 4 — Full 18-page Leg B walk (regression net for all hook users): 132 checks, 0 failed

`logs/legs_ab_full.log`. Every page missing=0, naturalEnds ≥4/5: overview 44/43, inventories 37/37, twin 45/45, assessments 140/140, lab 115/115, data-sources 48/48, releases 44/43, dependencies 40/40, vulnerabilities 43/43, contracts 39/39, recovery 35/35, containment 134/133, hardening 134/134, monitoring 92/91, evidence 86/86, incidents 41/40, activity 69/69, settings 54/54. `=== 132 checks, 0 failed ===`. No other `useCollectionPage` user regressed. (Per-page drops of 3–5 persist — these are pass-boundary artifacts: Tab wrapping past the last focusable lands on `<body>` before the walk detects the skip-link cycle. Every page still reaches its natural end ≥4/5 passes with missing=0; the focus-survival leg above proves the mechanism directly.)

### Leg 5 — Spinner behaviour (loading still correct where it belongs): 10 checks, 0 failed

Script `u08c_spinners.js`, log `logs/spinners.log`.
- Initial-load spinner shows on a fresh assessments load.
- Scope-change spinner shows on a query change (empty state confirms the query took effect) AND on a tab switch (Saved results → Jobs, `/analyses` → `/jobs`).
- Background ticks show `Refreshing…` in the PageControls status line, never `Loading…` (8 s watch).
- Method note: the spinner windows on a local fetch are ~10–50 ms, shorter than a CDP evaljs round trip, so they cannot be observed by polling — a MutationObserver installed via `Page.addScriptToEvaluateOnNewDocument` recorded nothing either (mount+fetch completes inside one task; diag script `u08c_diag_spin.js`). The windows were therefore stretched deterministically with `Network.emulateNetworkConditions` (1500 ms latency on page fetches): each spinner is visible ~1.5 s. The behaviour under test (loading=true vs refreshing=true) is identical; only the fetch is slower. Latency was disabled again at the end of the script.

### Leg 6 — Typecheck + backend regression

- Typecheck: exit 0, 0 errors (see §3).
- U04 pinned regression (17 files, from the copy root, TMPDIR=/var/tmp): **284 passed, 0 failed, 437.16 s** — matches U04's 284/284 baseline exactly. Log `logs/regression.log`.

### Totals

20 + 8 + 11 + 132 + 10 = **181 live browser checks, 0 failed**; typecheck 0 errors; regression 284 passed, 0 failed. **No defect found. D2 is fixed.**

## 6. Runtime restart during verification (recorded honestly)

The runtime restarted mid-verification (~15:26–15:59 UTC 2026-12-02) and killed the server, Chrome, and the targeted walk (inventories had finished — all lines passing, 37/37, missing=0 — assessments was mid-walk); /var/tmp was wiped. The fix, dist, verification copy, harness, diag scripts, and all logs survived on persistent disk (verified by hash: dist JS md5 `696f4909…` intact). Recovery: DB re-copied from `~/workspace/u08b-work/dbs/workspace_u_final.db`, server + Chrome relaunched, cookies re-created, and the targeted walk re-run fresh in full — the re-run (20/20, §5 Leg 1) is the authoritative result; the pre-restart partial run is noted here and not counted. The main chat was told of the restart and the recovery at 21:30 IST.

## 7. Script errors found and fixed during verification (not counted, not app defects)

1. Focus-survival script first asked for Inventories "Inspect"[4] — only one Inspect button exists in this workspace (single snapshot); corrected to Inspect[0].
2. The tick detector first polled the status line for "Refreshing…" at 250 ms — the text is visible only ~50 ms per local fetch, so it missed ticks; replaced with API fetch counts via performance resource timing.
3. The dialog script first assumed an assessments "Review result" dialog exists — it does not: "Review result" navigates to the detail page (`Assessments.tsx` onOpen). The D2 dialog-opener check on the assessments page is the "Run assessment" (analyze) dialog instead; the review dialog itself is the vulnerabilities "Mark reviewed" dialog, which passes.
4. The spinner script first typed into the topbar search (placeholder containing "search") instead of the assessments search input (placeholder "Name, ID, or status") — corrected; the earlier scope-change failure was the wrong input, not the app.
5. The first spinner approach (CDP polling, then MutationObserver) could not observe ~10–50 ms spinner windows; replaced with the latency-stretched method (§5 Leg 5).

## 8. Final state

- Final DB copied to `~/workspace/u08c-work/dbs/workspace_u_final.db` (88 analyses / 151 jobs / 59 notifications, head 0022, WAL-checkpointed; the walks were read-only except the spinner script's query typing, which is page state, not DB state).
- Servers 8020 + Chrome 9222 stopped by port.
- One file changed in integrated/: `frontend/src/pagination.tsx` (+ `frontend/dist/` rebuilt). No migration, no Python, no other source file touched.
- U08C closes only on GPT 2's verdict. U08 itself closes after U08C is verified; the main-chat U08 completion report goes out only then.

YAYAYAY
