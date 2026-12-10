# B2 dry-run — ExposureManagement findings-row focus test (Hold 15 B2 re-base focus-pause, Addendum 420)

Run: 2026-12-08 ~15:0x IST. Harness: Vite serving run-h15-17/ on 5173, mock backend
(recorded P7 probe graph, 2 release-level findings) on 8020, Playwright Chromium 139.
The mock is a TEST HARNESS, not a live backend. No source edits, no Mac touch.

ok: b2: page loads (heading + findings table)
ok: b2: Findings tab shows 2 rows — rows=2
ok: b2: click focuses the first findings row — tag=TR cls=ds-row-clickable
ok: b2: inspector shows the clicked finding — row advisory='GHSA-8q59-q68h-6hv4' inspector='GHSA-8q59-q68h-6hv4'
ok: b2: NO fetch while focused (tick skipped by design) — mock fetches before=1 after=1
ok: b2: Playwright agrees — no security-graph request while focused — playwright requests before=1 after=1
ok: b2: focus holds — activeElement is the SAME row node (U08C Leg 2) — sameNode=True connected=True activeTag=TR
ok: b2: inspector still shows the same finding after the tick — inspector='GHSA-8q59-q68h-6hv4' expected='GHSA-8q59-q68h-6hv4'
ok: b2: findings count still 2, no Refreshing spinner — rows=2 spinner=False
ok: b2: focus leaves the row after clicking the panel title — activeTag=MAIN isRow=False
ok: b2: poll resumes — a fetch occurs after focus-leave — mock fetches focused=1 after-leave=3
ok: b2: Playwright agrees — a security-graph request after focus-leave — playwright requests focused=1 after-leave=3

B2 DRY-RUN: 12/12 passed

Playwright-tracked security-graph requests total: 3
