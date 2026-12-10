# P11 live click test — batch 2 (Software Releases, Dependencies, Vulnerabilities, Containment, Hardening)

Date: 2026-12-07. VM only, read-only on the Mac. No Mac touch. MacBook verifies
before anything counts as landed. This is checklist gap item 1 (live click
test for every control in §4) on the second batch of 5 pages — neither
Sun Burn's first batch (Exposure, Identity, Threat Intelligence, Formal
Verification, Auth) nor Mocktail's 4 newly landed P7 pages (Blast Radius,
Security Posture, Network Topology, Microsegmentation). Do not duplicate
either slice.

## Result: 82 / 82 passed in the final full run, 0 failed

| Page | Checks passed | Focusables reached (walk) | Verdict |
| --- | --- | --- | --- |
| Software Releases (P-11) | 14 / 14 | 46 | PASS |
| Dependencies (P-12) | 19 / 19 | 46 | PASS |
| Vulnerabilities (P-13) | 19 / 19 | 46–48 | PASS |
| Containment (P-20) | 15 / 15 | 54 | PASS |
| Hardening (P-21) | 15 / 15 | 54 | PASS |

No control failed. No dead button, no silent no-op, no invented result found
on any of the 5 pages. Every check also asserts no console/page errors, with
two stated exceptions: the releases leg allows the two expected 409 console
errors (the mechanism of the approve/reject path, like batch 1's expected
wrong-password 401), and the favicon 404 was a missing harness file, fixed
by copying `public/` from the batch-1 tree.

The walk count is the number of unique focusables the Tab walk reached before
it cycled; it varies between runs because the pages poll every 5 s and a poll
can drop focus mid-walk. The walk is poll-tolerant (ends only after 10 dull
steps), same as batch 1.

## Source copies tested — Mac was offline

The Mac device was offline (`node_offline`, last seen 2026-12-07 13:16 UTC),
so the test ran against the P11 inventory's byte-copied Mac frontend files
plus the fresh merged App from the session-expiry task. State this
limitation; do not claim a fresh Mac read for these 5 pages.

- `mac-current/App.tsx` — 56,255 B, md5 `adef916267749ad8e05a3359e22f0355`
  (merged Microsegmentation App; the inventory's own copy was the older
  55,984 B pre-Microsegmentation file and was replaced).
- `mac-current/SoftwareReleases.tsx` — 8,659 B,
  md5 `084e30630f50eaa8f1466a13c2551646`.
- `mac-current/Dependencies.tsx` — 5,770 B,
  md5 `600c88a77d7ca71e41a63891a8a18f42`.
- `mac-current/Vulnerabilities.tsx` — 9,381 B,
  md5 `9a62118b169ba46c58bcbe8cbfb2d0ca`.
- Shared: `api.ts` md5 `ae35912e…`, `types.ts` md5 `6b10a1d6…`,
  `components.tsx` md5 `01d0ecfe…`, `pagination.tsx` md5 `7e2ea900…`.

## Fixtures — all real, no invented data

`fixtures/` holds the evidence the mock served. The source is the E12
final-chain database (`~/workspace/e12-work/runtime/cloudsentinel.db`),
which is NEVER written: it was copied to `fixtures/e12-disposable.db`
and all mutations ran against the copy.

Probe method (`probe_fixtures.py`): the Mac backend's own endpoint code
(`mac-backend/app/main.py` + lab modules) was run in-process via
FastAPI's TestClient against the disposable copy, with the auth dependency
overridden to the workspace owner for the probe only. Two corrections
found on the way:

- The E12 DB is at migration head 0022 (3.0 final chain); the Mac
  backend's models expect schema 7 (head 0026). The disposable copy was
  migrated 0022 → 0026 with the Mac backend's own migrations (0023
  evidence-source relationships, 0024 threat-intel cache, 0025 P8 runs,
  0026 SERVICE_IDENTITY + `inventories.collector_kind`), driven directly
  through Alembic with `config.attributes["database_url"]` set (the
  Alembic `env.py` ignores `sqlalchemy.url`).
- The probe's first run picked a finding-free component for flag-stale
  (click 8.1.7: 0 edges invalidated). It was re-run picking a component
  WITH findings (requests 2.32.3: 4 edges invalidated) so the action is
  actually exercised.

Real data captured:

- Lab releases: versions 1.0 (verified, schema 1), 2.0 (verified, schema 2),
  3.0 (failed, schema 2); advisory findings 0 for all three, advisory
  status `unknown`; manifest SHA-256 `c46cec27bcb57988f137…`. Rebuilds:
  empty for all three versions (0 `release_rebuilds` rows in the E12 DB).
- Components: 17 total, all PyPI (no npm/generic rows exist). Findings
  per component: requests 2.32.3 ×4, pyyaml 5.3.1 ×2, others 0.
- Findings: 30 total — 4 critical, 22 medium, 4 unknown; 18 reviewed,
  12 unreviewed; 2 findings already link to an incident
  (GHSA-9hjg-9r4m-mvj7, GHSA-8q59-q68h-6hv4).
- Analyses: 25 — 10 violation, 9 holds_within_bounds, 6 unknown; cert
  statuses 1 verified / 3 unavailable / 21 none; hardening statuses
  4 verified_candidate / 20 not_requested / 1 not_applicable.
  The list endpoint attaches only a TRIMMED result (strategy + hardening
  summaries), which the detail page rejects as unusable — so the mock
  serves full detail objects (`analysis-details.json`, built from the
  pristine E12 DB per `analysis_view(detail=True)`): 16 v1 results +
  9 version-2.0.0 results, all 25 passing the page's own
  `hasUsableResult` check.
- Contracts: 8. Inventories: 37. Jobs: 50 (first page, has_more true).
- Incidents: 3 real rows (2 pre-existing + the probe-created one).

Real mutation results (probe, against the disposable copy):

- Rederive scan 7c33a848: 3 components, 9 edges, 0 skipped advisories.
  Rederive deletes + re-adds the scan's components, so the rows get NEW
  ids — the probe re-picked the target component from the post-rederive
  list.
- Flag stale, requests 2.32.3 (scan 7c33a848): 4 advisory edges
  invalidated, 2 assessments flagged for reassessment
  (`e9c61c65…`, `660ec4cc…`); canonical id `pkg:pypi/requests@2.32.3`.
- Rescan scan 7c33a848: 201, new scan `74894e04-6923-4c29-9f7f-1b3c6c2d86ac`,
  status queued, tool pending.
- Review finding PYSEC-2026-2275 (requests 2.32.3): reviewed with the
  probe note, reviewed_at set, reviewer the workspace admin.
- Link the same finding to an incident: 201, incident
  `e421c9ad-4bba-47fc-b2f4-c2e180821319`, title
  "Vulnerability PYSEC-2026-2275 in requests 2.32.3".
- Rebuild release 1.0: 202, job `d7b3eaae-7f2f-42e8-89a4-787152f83ae5`,
  kind `release_rebuild`, status queued, "Waiting for worker".
- Approve / reject: NOT probe-run. The probe's auth override broke the
  `Depends(auth.require_owner)` path (FastAPI treated the un-annotated
  override as a required query parameter), so the 409s are established
  by code reading + data instead: `approve_rebuild` / `reject_rebuild`
  return None when no SUCCEEDED rebuild exists (`lab/rebuild.py`), the
  endpoint then raises 409 with the exact message served
  (`main.py`), and the E12 DB has 0 `release_rebuilds` rows (verified
  by SQL count). The mock returns those exact 409s. The approve/reject
  SUCCESS paths are untestable with any real dataset on hand (no
  succeeded rebuild exists anywhere); record that as a limit, not a
  pass of the success path.

## Harness

- `verify/wired/mock_backend_8023.py` — mock backend on 127.0.0.1:8023.
  Stateful: rederive → post-rederive components, flag-stale →
  post-flag components, review → post-review findings, link →
  post-link findings. Filtered lists are computed from the real fixture
  rows with the endpoint's own filter semantics (q substring,
  ecosystem/severity exact, reviewed/stale boolean). Self-check before
  the browser run: all 12 filtered endpoints reproduced the captured
  filter fixtures exactly (components ×6, vulnerabilities ×6).
- `verify/wired/check_click2.py` — legs `releases`, `dependencies`,
  `vulnerabilities`, `containment`, `hardening`, `all`. Chromium
  (Playwright build), 1440×900. Vite on 5196, proxy `/api` → 8023.
  `npx tsc -b` 0 errors.
- The mock is stateful and shared across leg runs, so each leg run
  started from a FRESH mock process (restart between runs); the final
  full run used one fresh mock for all five legs in order.
- Servers were stopped after the final run; ports 5196 and 8023
  confirmed down. Ports 8020/8022 belong to other tasks and were not
  touched.

## Per-page results

### Software Releases — 14 / 14

- 3 releases listed (1.0 Verified, 2.0 Verified, 3.0 Failed); manifest
  SHA-256 shown; advisory coverage `unknown`.
- Row click on 2.0 opens the "Rebuilds · 2.0" panel with the honest
  empty state ("No rebuilds recorded for this release.").
- Rebuild on 1.0 queues the job; notice "Rebuild queued for 1.0."
  (with the Docker-unavailable wording).
- Approve on 1.0 shows the real 409: "No succeeded rebuild exists for
  this release to approve".
- Reject on 1.0: blank reason is rejected CLIENT-side ("Enter a reason
  for rejecting the rebuilt artifact.", no POST, modal stays open);
  with a reason the POST returns the real 409 ("No succeeded rebuild
  exists for this release to reject", modal stays open); Cancel closes
  the modal. Screenshot `click-releases.png` read back: the 409 error
  banner is still visible after Cancel — the page's error state is not
  cleared by closing the modal. Recorded, not a failure.
- No console/page errors besides the two expected 409s.

### Dependencies — 19 / 19

- 17 components on page 1; search "pyyaml" narrows to 5; search miss
  shows "No matching components"; clearing restores 17.
- Ecosystem PyPI → 17; npm → 0 with the empty state; back to All → 17.
- Stale-only pristine → 0; off → 17.
- Previous disabled on page 1; Next disabled (single page — 17 rows at
  limit 50, so pagination cannot be exercised beyond the disabled
  states; record the limit); Refresh list reloads 17.
- Re-derive on scan 7c33a848: notice "Re-derived 3 components and 9
  dependency edges for scan 7c33a848-11…"; still 17 afterwards.
- Flag stale on requests 2.32.3 (same scan): notice "requests 2.32.3
  flagged stale: 4 advisory edge(s) invalidated, 2 assessment(s)
  flagged for reassessment"; 4 rows now show disabled "Flagged stale"
  buttons; stale-only now shows 4.
- No console/page errors. Screenshot `click-dependencies.png` read
  back: the notice, the 4 stale requests rows and their disabled
  buttons are all visible.

### Vulnerabilities — 19 / 19

- 30 findings on page 1; search "PYSEC-2026-2275" narrows to 5 (the
  advisory spans 5 scans — the target row is the one on scan
  7c33a848); severity Critical → 4, Medium → 22; review Reviewed →
  18, Unreviewed → 12; clearing restores 30.
- Rescan on the target row: notice "Rescan queued for
  /home/hatch/workspace/e08-work/release-artifacts/sbom.cdx.json: new
  scan 74894e04-69…".
- Review on the target row: modal, note saved, notice "PYSEC-2026-2275
  marked reviewed."; the row now shows the "Reviewed" badge with the
  probe timestamp and the button becomes "Re-review".
- Link on the same row: modal (blank title, medium severity, message),
  notice "Incident e421c9ad-4b… created from PYSEC-2026-2275."; the row
  now shows a "1 linked" button.
- Clicking "1 linked" navigates to #/incidents; the Incidents page
  renders with the 3 real rows.
- No console/page errors. Screenshot `click-vulnerabilities.png` read
  back: the link notice, the reviewed badge and the "1 linked" button
  are all visible.

### Containment — 15 / 15

- 25 saved assessments; contract names render; "Violation" badges and
  a "Verified" certificate badge render.
- Row click on the first row navigates to #/assessments/3e92f935 with
  the "Containment strategy" tab active; the detail renders the
  contract name ("E06 completed safe — payments recovery contract"),
  the "Holds within bounds" banner, 3/3 feasible recovery plans and
  the recovery-containment-safety panel. Contract-link click navigates
  to the same target.
- A 2.0.0 analysis row navigates to its detail, which renders the
  recoverability detail (different view, same contract name).
- No console/page errors. Screenshot `click-containment.png` read back.

### Hardening — 15 / 15

- 25 saved assessments; "Verified Candidate" and "Not Requested"
  hardening badges render.
- Row click on the first row navigates to #/assessments/3e92f935 with
  the "Hardening" tab active; the detail renders "Proposed controls"
  with status `not_requested`. Contract-link click navigates to the
  same target.
- No console/page errors. Screenshot `click-hardening.png` read back.

## Behaviour differences and observations (recorded, not fixed)

1. **Flag-stale is canonical-id scoped, not row scoped.** Flagging
   requests 2.32.3 on ONE scan flips all FOUR requests 2.32.3 rows
   (one per scan) to stale, because the stale flag is derived from the
   shared canonical component id's edges. The stale filter then shows
   4, not 1. This is the backend's real behaviour on real data, and
   the page renders it faithfully.
2. **Approve/reject success paths are untestable here.** No succeeded
   rebuild exists in any real dataset on hand, so only the 409 path
   could be clicked. The success path (approve a succeeded rebuild,
   reject with the recorded reason) still needs a dataset with a
   succeeded rebuild, or a live rebuild run.
3. **Pagination is single-page for this data.** 17 components and 30
   findings both fit in one limit-50 page, so Previous/Next are
   disabled (correct) and only Refresh list is clickable. Multi-page
   pagination still needs a dataset over 50 rows.
4. **Releases error banner persists after the modal closes.** After
   the reject 409, closing the modal with Cancel leaves the error
   banner visible (the page's error state is not cleared). Cosmetic;
   recorded.
5. **The 2.0.0 detail is a different view.** Clicking a 2.0.0 analysis
   renders RecoverabilityDetail, not the v1 tabbed detail. Both render
   without errors.
6. **The mock's analyses list does not reflect flag-stale.** The real
   endpoint flags 2 analyses for reassessment (their summaries gain
   `reassessment_needed`); the mock serves the pre-mutation list
   fixture, so that effect is not visible in Containment/Hardening.
   The components/vulnerabilities state transitions ARE modelled; the
   analyses-list transition is not. Recorded as a mock limit.

## Harness bugs found and fixed during this task (not page defects)

- The wired dir's `probe-manifest.json` was copied before the probe
  added `rescan_full` / `link_incident_full`, so the first mock
  process crashed on rescan with `KeyError` (HTTP 000). Fixed by
  re-copying the fixtures and restarting the mock.
- `public/` was not copied into the wired tree, so the favicon 404'd
  in the console. Fixed by copying it from the batch-1 tree.
- `get_by_role("status")` is ambiguous on Dependencies/Vulnerabilities
  (the Spinner and the PageControls status share the role). Notices
  are now awaited via `.success-banner`.
- Two `short(id, 12)` transcriptions were wrong in the script (the
  incident short id is `e421c9ad-4b…`, and the link-notice assertion
  was missing the ellipsis). Fixed; the rescan short id was right.
- The mock is stateful across leg runs: a re-run of the vulnerabilities
  leg saw the previous run's reviewed state (19 reviewed, not 18).
  Fixed by restarting the mock before each leg run and before the
  final full run.

## Files

- Note: `~/workspace/v4-work/p11-live-click-rest-2/p11-live-click-rest-2-note.md`
  (this file).
- Probe: `~/workspace/v4-work/p11-live-click-rest-2/probe_fixtures.py`
  (runs the Mac backend's endpoint code against a disposable E12 copy;
  `backend` is a symlink to the Mac backend tree so the
  `backend.validation` import resolves).
- Fixtures: `~/workspace/v4-work/p11-live-click-rest-2/fixtures/`
  (28 JSON files + `e12-disposable.db` + `probe-manifest.json`).
- Check script: `~/workspace/v4-work/p11-live-click-rest-2/verify/wired/check_click2.py`
- Mock: `~/workspace/v4-work/p11-live-click-rest-2/verify/wired/mock_backend_8023.py`
- Screenshots: `verify/wired/click-releases.png`,
  `click-dependencies.png`, `click-vulnerabilities.png`,
  `click-containment.png`, `click-hardening.png`. All five were read back.

## What this does not establish

- The Mac files were byte-copied by the P11 inventory, not freshly
  uploaded in this task (Mac offline). A fresh Mac read could differ
  if the Mac changed after the inventory copy.
- The mock backend is not the Mac backend. It serves real computed
  fixtures, but the approve/reject 409s come from code reading + the
  0-row count (not a live probe call), and the analyses-list
  reassessment effect of flag-stale is not modelled.
- Approve/reject success paths, multi-page pagination, and the
  Services-style populated states were not exercised (no such real
  data on hand).
- The session-expiry fix is not in the App tested here; it is VM-only.
