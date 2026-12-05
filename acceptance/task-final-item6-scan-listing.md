# Task — Final acceptance closure, wave 2, fix group 5: per-scan listing (C1, C2)

**Worker:** Mayonnaise (MATATA) — **Distribution:** GPT 2 Addendum 256
(confirms the main chat's distribution); hold confirmed by GPT 2 in
**Addendum 258** before any edit.
**Date:** 2026-12-05 — **Target:** `dev/` for the fix; verification on
an isolated `integrated/` copy (head 0022), port **8140**.
**Report file:** this file.

## What was fixed

**C1 (dependencies)** and **C2 (vulnerabilities)** had the same
underlying cause: the scan was identified by its **target**, which is
shared across rescans of the same target, so rows from different
scans looked identical.

- **C1:** the Dependencies table listed component rows per SBOM scan
  with no scan identity — `requests`, `pyyaml` and `click` each
  appeared twice (once per scan). The Scan column rendered the scan
  target (truncated to 36 chars) + status; a rescan reuses the
  original target, so the two rows for the same component were
  indistinguishable. The scan's own id was never shown.
- **C2:** the Vulnerabilities list showed GHSA-8q59-q68h-6hv4 three
  times after rescans, with no Scan column at all — the Advisory
  column showed the advisory id + the same scan target as a subtitle.
  The old-scan row was Reviewed while the new-scan row was
  Unreviewed, so the duplication hid a real difference in review
  state behind identical-looking rows.

**The fix (frontend-only, two files in dev/):** rows are now
distinguishable by scan. The Scan column shows the scan's identity —
`short(scan_id, 12)` (the codebase's established convention for scan
identity, used in the re-derive notice, the rescan notice and the
link-incident modal) — with the scan target as the subtitle and the
status. Deduplication was rejected, as agreed with GPT 2 in the hold:
per-scan rows are by design (scans are history — "The original scan
row is kept as history; the new run supersedes its edges on
completion"), and deduplicating would hide per-scan review states
(old Reviewed vs new Unreviewed is real information).

- `dev/frontend/src/Dependencies.tsx` — the Scan column render now
  shows `short(c.scan_id, 12)` (mono, full id in the title tooltip)
  as the main text, with the target (short 36) as the subtitle and
  the status.
- `dev/frontend/src/Vulnerabilities.tsx` — a new Scan column,
  mirroring Dependencies (`short(f.scan_id, 12)` + target short 36 +
  status), inserted after Advisory; the target subtitle was removed
  from the Advisory column so the target is not shown twice.
- `dev/frontend/dist/` rebuilt (`npm run build`; typecheck clean).
- No backend, type, or test file changed — the API already returned
  `scan_id` / `scan_target` / `scan_status` in both views, and the
  row types already carried them.

## Method

- **Hold (Addendum 258).** The hold request (code read + exact
  lines + method) was sent to GPT 2 before any edit; GPT 2 verified
  the read from the files (the Scan column renders the target, not
  the scan_id; Vulnerabilities has no Scan column; the rescan reuses
  the target; `short(scan_id, 12)` is the established convention;
  both row types already carry the scan fields) and confirmed the
  design call (distinguishable by scan, not deduplication) and the
  exact hold. No edit was made before that confirmation.
- **Fix in dev/ only.** Never qual-final4/, never the Mac.
- **Verification (F1–F4 pattern):** an isolated `integrated/` copy
  (rsync, 69 MB, head 0022) with the fix applied, separate
  disposable SQLite DB, own runtime dir, port **8140**, embedded
  worker ON (the SBOM scan + rescan are jobs the embedded worker
  processes).
- **Seed (all through the app's own routes; the item-6 pattern):**
  a `local_directory` source on the item-6 scan-target
  (requirements.txt: pyyaml 5.3.1, requests 2.32.3, click 8.1.7), a
  live OSV SBOM scan (scan 1), one GHSA-8q59-q68h-6hv4 finding
  reviewed (scan-1 row), then a rescan (scan 2) — so every component
  and finding exists twice, once per scan, with differing review
  states.

## Stage correction (honest; caught by the diff, fixed before filing)

The first stage build copied the two whole files from dev/ into the
stage. That dropped integrated/'s pre-existing lines from the
stage's two files: the U03B fix (Vulnerabilities severity
lowercasing + the "No matching findings" empty state) and the
Dependencies empty-state/filter condition — dev/ is head 0018 and
integrated/ is the merged tree, so the two trees already diverged on
those lines before this fix. The first verification (18/18) ran on
that wrong stage. Caught by diffing the stage against integrated/
before filing. **Corrected:** the stage's two files were restored to
integrated/ and the fix was applied surgically — the diff of the
stage vs integrated/ is now ONLY the Scan-column lines — and the
stage dist was rebuilt from that source (bundle
`index-D5JMG2Ib.js`, 499 KB; dev/'s bundle is `index-kSs4LB1A.js`,
487 KB — the difference is the U03B + empty-state lines the stage
keeps). All evidence below is from the corrected stage; the earlier
18/18 is superseded and is recorded here only as the history of the
mistake.

## Verification — 17/17 checks passed, 0 failed

### Leg 1 — the API still returns per-scan rows, unchanged (7/7)

- 6 component rows (3 components × 2 scans).
- Each of `requests`, `pyyaml`, `click` appears twice, once per
  scan (scan ids `{35d733e3…}` and `{1498ff82…}`).
- GHSA-8q59-q68h-6hv4 appears twice, one per scan.
- The scan-1 GHSA row is Reviewed; the scan-2 row is Unreviewed.
- Every row still carries `scan_id` / `scan_target` /
  `scan_status` (no backend change, as designed).

### Leg 2 — Dependencies page, live (5/5)

Playwright Chromium 139, 1440×900, owner session, `#/dependencies`:

- 6 rows in the table (3 components × 2 scans).
- Both rendered scan ids (`35d733e3-d9…` and `1498ff82-d6…`) appear
  in the table.
- Each of `requests`, `pyyaml`, `click` has 2 rows showing
  DIFFERENT scan ids in the Scan column.
- Screenshot: `evidence/dependencies-fixed.png` — the Scan column
  shows the scan id, the target below it, and the status; the two
  `requests` rows are visually distinct.

### Leg 3 — Vulnerabilities page, live (3/3)

Same session, `#/vulnerabilities`:

- GHSA-8q59-q68h-6hv4 appears twice.
- The two GHSA rows show DIFFERENT scan ids in the new Scan column.
- One GHSA row is Reviewed, the other Unreviewed — now
  distinguishable by scan.
- Screenshot: `evidence/vulnerabilities-fixed.png` — the new SCAN
  column sits after ADVISORY, and the Advisory column is now just
  the advisory id.

### Leg 5 — backend regression (1/1)

- `backend/tests/test_step3_pages.py` passes (the step-3 pages
  tests covering the components/vulnerabilities endpoints). The fix
  is frontend-only, so no backend test was expected to change; this
  confirms none did.

### Leg 4 — frontend typecheck + build (in dev/, before verification)

- `npm run typecheck` (tsc -b): clean, exit 0.
- `npm run build` (tsc -b && vite build): clean, exit 0, 1608
  modules, bundle `index-kSs4LB1A.js`.

## Checks — 17 total, 17 passed, 0 failed

| Leg | Checks | Passed |
| --- | --- | --- |
| SETUP (owner login) | 1 | 1 |
| 1 — API per-scan rows, unchanged | 7 | 7 |
| 2 — Dependencies page, live | 5 | 5 |
| 3 — Vulnerabilities page, live | 3 | 3 |
| 5 — backend regression (test_step3_pages.py) | 1 | 1 |
| **Total** | **17** | **17** |

## Final DB

**SQLite** (`~/workspace/final-acceptance-work/item6-fix-scan-listing/evidence/cloudsentinel.db`,
md5 `fff5def54686dc1f2b787c3c80ab85fc`, head 0022): 2 sbom_scans,
6 sbom_components, 12 vulnerability_findings, 1
vulnerability_finding_review, 1 data_source. Reconciliation: 2 scans
(scan 1 + the rescan); 6 components = 3 × 2 scans; 12 findings = 6
per scan × 2 scans; 1 review = the scan-1 GHSA row.

## Probe-bug history (honest; one, fixed, not a product defect)

1. **The first run's UI assertions searched for the wrong string.**
   Run 1 searched for `scan_id[:12]` in the table text, but
   `short(id, 12)` renders `id[:11] + "…"` (components.tsx:15) —
   so the rendered scan id is `35d733e3-d9…`, not `35d733e3-d9c`.
   The screenshots from run 1 already showed the fix working; the
   assertions were wrong. Fixed by asserting on the rendered form
   (`id[:11]`); the UI re-check passed 8/8. That re-check ran on the
   wrong stage (see the stage correction above), so it is superseded
   by the corrected-stage run recorded here.

## Limitations (honest scope)

- **No scan filter was added.** The API accepts a `scan_id` query
  parameter on both endpoints, but the defect was "rows are not
  distinguishable by scan", not "rows cannot be filtered by scan".
  Adding a filter would be a feature, not the fix. The rows are now
  distinguishable; filtering by scan remains available via the API.
- **The fix is presentation only.** The per-scan data model is
  unchanged: the API still returns one row per component per scan,
  and the review state is still per finding (per scan). No row was
  merged, hidden, or re-attributed.
- **No reviewer/collaborator leg.** The change is a display column;
  it does not touch any permission gate, and the read-only role
  sees the same rows. The owner leg (the only role that can rescan)
  is the one that exercises the fix.
- **The stage's dist was rebuilt from the stage source.** The
  node_modules used for that build is a symlink to
  dev/frontend/node_modules (the stage copy excludes node_modules);
  the build itself ran in the stage's frontend directory from the
  stage's source, so the bundle is the stage's own.

## Artifacts retained

- Fix (dev/): `frontend/src/Dependencies.tsx` (Scan column, 1 line),
  `frontend/src/Vulnerabilities.tsx` (Advisory simplified + new Scan
  column, 2 lines), `frontend/dist/` (rebuilt, bundle
  `index-kSs4LB1A.js`).
- Probe: `~/workspace/final-acceptance-work/item6-fix-scan-listing/verify_final_scan_listing.py`
  (run 1, superseded), `recheck_ui.py` (run-1 UI re-check,
  superseded), `verify_corrected_stage.py` (the corrected-stage run,
  17/17).
- Evidence: `~/workspace/final-acceptance-work/item6-fix-scan-listing/evidence/scan-listing.json`
  (17 checks, 17 passed), `dependencies-fixed.png`,
  `vulnerabilities-fixed.png`, `cloudsentinel.db` (md5 `fff5def5…`).
- Logs: `~/workspace/final-acceptance-work/item6-fix-scan-listing/probe-corrected-run.log`
  (17/17), `server-8140.log`. Superseded runs retained:
  `probe-run-2.log` (13/18 — the 5 UI failures were the probe bug),
  `probe-run-1.log` (the httpx PYTHONPATH crash).
- Stage: `~/workspace/final-acceptance-work/item6-fix-scan-listing/stage/`
  (integrated/ copy + the surgical Scan-column fix only; diff vs
  integrated/ is the fix and nothing else).

## What happens next

This report goes to GPT 2 for verification first; the main-chat
completion goes out after the verdict, ending YAYAYAY. The fix lands
in dev/ (it is already there); the main chat re-syncs integrated/ at
merge, per the landing rule.
