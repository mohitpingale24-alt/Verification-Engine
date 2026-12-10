# B2 live-click check — ExposureManagement findings-row focus test (PREP)
Prepared: 2026-12-08 ~14:48 IST (Prestige, VM only). Run when the app is up again.
Code grounded in the landed Mac files (ExposureManagement.tsx, design-system/components.tsx).

## What this checks
A findings row keeps keyboard/mouse focus across a 5 s silent-refresh tick, and the
5 s poll keeps firing after focus leaves the row. The silent refresh must never
unmount the findings table or the inspector (ExposureManagement.tsx:913-918 comment).

## CORRECTION — the Hold 15 B2 re-base (Addendum 420) added pause-on-focus (2026-12-08, Mac ExposureManagement 78,049 B)
The Mac's current ExposureManagement (md5 6f25564d…, modified 2026-12-08T06:17:24Z,
AFTER the Hold 15 landing) is NOT the file this prep was written against. It adds
a focus-pause: a `findingsRef` wraps the findings tab (table + inspector), and the
5 s `refresh()` now RETURNS EARLY while focus is inside it:
`if (findingsRef.current && findingsRef.current.contains(document.activeElement)) return;`
The comment says a refetch re-projects the findings and rebuilds the table rows,
destroying the focused node — so, as in the Assessments fix, the tick is skipped
while focus is inside the findings tab. Freshness tradeoff is explicit: the list can
go stale under the user's fingers until focus leaves or the user hits Refresh graph.
So the B2 test now checks TWO behaviours, not one:
- WHILE FOCUSED: no tick fires (the poll is paused) — focus trivially holds because
  no re-render happens. The check is that NO `/security-graph` fetch occurs while
  focus is inside the findings tab.
- ON FOCUS-LEAVE: the poll RESUMES — the next 5 s tick after focus leaves fires a
  `/security-graph` fetch. This is now the primary behaviour to verify.
The steps below are updated for this. The earlier version's claim "there is NO
pause-on-focus in the code" was true for the Hold 15 file (77,201 B) and is now
superseded by the re-based file (78,049 B, Hold 15 B2 re-base, Addendum 420).
ATTRIBUTION CORRECTION (MacBook, 2026-12-08): the pause did NOT come from Hold 16/17
— Holds 16 and 17 touched no frontend files. It came with the Hold 15 B2 re-base
(Addendum 420). MacBook also owns the Addendum 431 miss: that verification checked
only the visibilityState line of the re-based file and missed the findingsRef early
return in the same file. The claim was true for the 77,201 B file the prep was written
against, but the Mac file had already been re-based by the time it was verified.

## Code facts the steps rely on (current Mac file, 78,049 B)
- Findings rows are a `DataTable` (components.tsx:73): `<tr key={row.id ?? i} tabIndex={0}
  onClick={onRowClick} onKeyDown={Enter/Space}>`. ExposureManagement passes
  `onRowClick={selectFinding}` and NO rowKey, so the key is the finding id (the dedupe
  tuple advisory|component|scan|…) — STABLE across refreshes, so React reuses the row
  node and focus holds. (If the key were the index, a reorder would drop focus.)
- The 5 s interval: `refresh()` fires only when `document.visibilityState === 'visible'
  && selectedId`, AND it returns early while focus is inside the findings tab
  (`findingsRef.current.contains(document.activeElement)`). Otherwise it calls
  `loadGraph(id, true)` (silent). A silent load does NOT set loading, does NOT null
  the graph, does NOT surface errors. `graphLoading` stays false, so the table does
  NOT show the "Refreshing graph" spinner during a silent tick — the table stays mounted.
- `window.addEventListener('focus', refresh)` — the window regaining focus triggers
  an immediate refresh (subject to the same focus check).
- PAUSE-ON-FOCUS (Hold 15 B2 re-base, Addendum 420): the tick is SKIPPED while focus is inside the findings
  tab. "Poll resumes on focus-leave" now means the next tick after focus leaves fires
  the refetch — a paused poll restarting, not just an interval staying alive.

## Precedent — U08C (same defect class, same check pattern)
U08C ("Preserve focus across the 5s poll re-render", D2 fix, `dev-v4/acceptance/
task-u08c-poll-focus-preservation-fix.md`) fixed focus lost to `<body>` on the 5s
auto-refresh on Assessments + Inventories. Root cause: `useCollectionPage`
(pagination.tsx) set `loading=true` on every refetch and both pages swapped the whole
table for a spinner — unmounting the focused row each tick. Fix: a `refreshing` state
distinct from `loading`, so background refreshes keep the table mounted. U08C Leg 2
(Focus survival) is the pattern this B2 test follows: focus a mid-table row, wait 7 s
(crosses ≥1 tick, tick confirmed by API fetch counts), assert the SAME DOM node is
still focused (`document.activeElement === stored ref`, `isConnected=true`).
ExposureManagement does NOT use `useCollectionPage` — it has its own silent-refresh
pattern (graphLoading stays false on silent loads) — so U08C's pagination.tsx fix does
not cover this page. The B2 test is still needed for ExposureManagement specifically.

## Setup
- Harness: the browser-qualification harness (Vite serving the fixed `run/` tree on
  5173 + mock backend on 8020 with the recorded P7 probe graph), OR the live Mac app
  on 8021 with a real inventory that has findings. The P7 probe graph gives 2
  release-level findings on the Exposure Management page.
- Browser: Playwright Chromium 139, 1440x900, CDP (same pattern as the 41/41 run).
- Mock log: count `/security-graph` fetches (each silent tick = one fetch).

## Exact click steps
1. Open Exposure Management (`#/exposure`). Select the P7 inventory (or a real
   inventory with findings). Confirm the Findings tab shows 2 rows.
2. Click the FIRST findings row (the advisory cell). Confirm: the row has DOM focus
   (`document.activeElement` is that `<tr>`, same finding id), the inspector below
   the table shows that finding (advisory id matches the row), and the row is the
   selected one. STORE a reference to the focused row element (this is the node the
   tick must not replace — U08C Leg 2 pattern).
3. Record the mock-log count of `/security-graph` fetches (or the page's "graph as
   of" timestamp). Wait 6 s (past one 5 s tick).
4. Check PAUSE WHILE FOCUSED: NO `/security-graph` fetch occurred during the 6 s
   (the tick was skipped because focus is inside the findings tab). Check FOCUS HOLDS
   (same-node assertion, U08C Leg 2): `document.activeElement` is the SAME DOM node
   stored in step 2 (`activeElement === stored ref`) AND that node is still connected
   (`isConnected=true`); the inspector still shows the same finding; the findings
   count is still 2; no "Refreshing graph" spinner appeared; the table did not unmount.
   (Same finding id alone is weaker — a re-created row would pass it while the real
   focus was lost.)
5. Check POLL FIRED during the tick — NOT APPLICABLE while focused (the tick is
   skipped by design). Skip this check; the fetch count must be UNCHANGED from step 3.
6. FOCUS-LEAVE: click the "Exposure findings" panel title (or press Tab until focus
   leaves the row). Confirm focus is no longer on the row (`document.activeElement`
   is not that `<tr>`).
7. Check POLL RESUMES: wait 6 s (past another 5 s tick). Confirm the mock log shows
   another `/security-graph` fetch after the focus-leave (the paused poll restarted).

## Pass (all must hold)
- WHILE FOCUSED: no fetch occurs (the tick is skipped by design).
- Focus holds (same-node assertion: activeElement is the stored row node, isConnected=true).
- Inspector still shows the same finding after the tick.
- Findings count unchanged (2) and no spinner / no unmount during the tick.
- AFTER FOCUS-LEAVE: a fetch occurs on the next tick (the poll resumed).

## Fail (each is a defect — record page, theme, file, line)
- A fetch occurs WHILE focus is inside the findings tab (the pause did not engage).
- Focus lost after the tick (activeElement is `body` or another element).
- Inspector closes or shows a different finding after the tick.
- Findings count changes, or rows disappear/reorder, with no data change.
- Spinner appears or the table unmounts during a silent tick.
- NO fetch after focus-leave (the poll did not resume — the pause became a stall).
- If it still fails, the next suspect is a row-key or remount problem (not the
  buttons — the U08B lesson: the buttons were never broken, the re-render was).
