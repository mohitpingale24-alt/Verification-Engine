# Step 4 — Visual audit (before redesign)

**Method:** fresh seeded workspace (dev/acceptance/step4-work/data) — 2 demo inventories,
1 contract, 1 assessment (verdict `unknown`), 1 SBOM scan (4 components, 98 real OSV
findings), 1 incident linked to a real finding. Headless Chromium (Playwright 1.65.2,
`~/.cache/ms-playwright/chrome-linux/chrome`) via `acceptance/step4-seed-shoot.py`.
120 screenshots: 20 pages (18 nav + inventory detail + assessment detail) × 3 viewports
(1440 / 820 / 390) × 2 themes, in `acceptance/step4-screenshots-before/` + `manifest.json`.

**Harness defect found and fixed during capture:** the first dark run captured the light
theme — hash-only navigation never remounts the app, so `localStorage` theme changes were
never re-read. Re-shot dark with a forced reload per theme/viewport and verified
`document.documentElement.dataset.theme === 'dark'` plus pixel values
(dark centre pixel (22,34,46) vs light (255,255,255)).

## Global defects

| # | Severity | Defect |
|---|---|---|
| G1 | Critical / functional | **Step 3 pages request `/api/api/...` and 404.** `api.ts` prepends `/api` to every path, but the five Step 3 pages pass paths already starting with `/api` (`useCollectionPage('/api/components')`, `send('/api/sbom-scans/...')`, …). Server log shows `GET /api/api/components`, `/api/api/vulnerabilities`, `/api/api/incidents`, `/api/api/recovery-selections`, `/api/api/lab/releases/1.0/rebuilds` → 404, 30 console errors across the shoot. Effect: Dependencies shows 0 components (4 exist), Vulnerabilities 0 findings (98 exist), Incidents 0 (1 exists), Recovery Selection shows an "API endpoint not found" banner, Software Releases rebuilds panel errors. The actions on those pages (re-derive, flag stale, rescan, review, link, report, approve…) all hit the same broken prefix and cannot work. |
| G2 | Visual | Eyebrow category labels on 15 headings (SUPPLY CHAIN ×3, RECOVERY INTENT, CONTAINMENT & RECOVERY, DATA COLLECTION, CLOUD EVIDENCE, LOCAL EXECUTION, RECOVERY, ASSURANCE, …) repeat the sidebar group name above every title — decorative, removed. |
| G3 | Visual | Page-heading descriptions on 12 pages restate the title or navigation ("Saved inventories, recovery contracts, assessments, and jobs in this workspace.", "Collection sources that feed inventories, telemetry, and SBOM evidence into this workspace."). Removed except where the description carries functional data (detail pages: account/regions/dates) or an essential warning (Twin "no live state is simulated", Releases "Approval never implies an artifact is vulnerability-free"). |
| G4 | Visual | Panel subtitles that restate the heading ("Timestamped cloud configuration", "Evidence from the latest saved analysis"). Decorative ones removed; counts ("2 on this page", "1 saved assessments") kept — they are data. |
| G5 | Layout | Tablet 820 px: the 216 px sidebar takes 26% of the width; tables wrap to 3–4 lines per cell (e.g. inventory names, assessment contract/inventory columns). Fix: auto-collapse the sidebar to the 60 px icon rail at ≤1000 px. |
| G6 | Visual | Metric sub-labels under values restate the label ("Saved configuration" under "Inventory snapshots", "Matched advisories" under "SBOM findings") — 8 cards on Overview. Removed. |
| G7 | OK | Dark theme: consistent, no contrast defects found (checked full-res Overview dark). Light theme: no contrast defects. `--faint` small metadata text is low-contrast by design; it carries no decision-critical information. |

## Per page

- **Overview:** the "Assessment coverage" panel's 14-item enumerated operation list unbalances the 2-column grid (left column ends at ~60% height, right runs long). Fix: render coverage operations in 2 columns. Otherwise sound; metrics are real counts.
- **Inventory:** heading description generic (G3). "Free local mode" notice is functional state — kept. Snapshot names wrap at tablet (G5).
- **Digital Twin:** heading description holds the essential "no live state is simulated" warning — kept, shortened. Graph, counts and gaps render correctly.
- **Assessments:** the scope notice ("Results reflect recorded configuration… this workbench does not apply them to AWS") is load-bearing anti-overclaim copy — kept verbatim. Heading description removed (G3). Table wraps at tablet (G5).
- **Resilience Lab:** heading description long — shortened. "Vulnerabilities — No advisory matches recorded" is the lab-local list, empty because no lab run recorded findings — honest, kept.
- **Data Sources:** heading description generic (G3). "Live environment — Stopped / 0 / 0 / 0" panel is honest live state — kept. "No data sources yet" empty state honest.
- **Software Releases:** heading description reduced to the essential warning only. Rebuilds panel broken by G1. Manifest SHA-256 line is data — kept.
- **Dependencies:** broken by G1. Heading description long (G3). Footer re-derive note is functional and test-guarded (`tests/step3-pages.test.mjs` asserts it) — kept.
- **Vulnerabilities:** broken by G1. Heading description long (G3).
- **Recovery Contracts:** heading description generic (G3). Table dense and correct.
- **Recovery Selection:** broken by G1. Heading description long (G3). Modal "Selecting records your choice…" note is functional — kept.
- **Containment:** heading description generic (G3). Single-row table leaves ~70% of the viewport empty — honest (1 assessment exists); no filler added. Remaining.
- **Hardening:** same as Containment. Remaining empty space, honest.
- **Monitoring:** heading description generic (G3). The long intro paragraph in the Evidence-monitoring panel is load-bearing scope text — kept verbatim (Nov 29 redesign decision).
- **Evidence:** heading description generic (G3). Comparison warning box is load-bearing — kept verbatim.
- **Incidents:** broken by G1 (the 1 real incident is hidden behind the 404). Heading description long (G3).
- **Audit Logs:** heading description generic (G3). Table dense and correct.
- **Settings:** heading description generic (G3). Panels fine; "Cloud connections" copy is functional mode explanation — kept.
- **Inventory detail / Assessment detail:** descriptions are functional data (account, regions, dates, contract version) — kept. Result banner, metrics, finding cards render correctly.

## What the redesign must NOT touch

- Load-bearing anti-overclaim copy: Assessments scope notice, Monitoring/Evidence scope paragraphs, Twin "no live state" warning, Releases approval warning, contract frozen-policy semantics, hypothetical-recheck warning, Mode A warning.
- All endpoints, element ids, button labels that tests or the browser harness address.
- The `Re-derive re-parses…` footer note (test-guarded).
- No placeholder charts exist anywhere; no fabricated metrics exist. Nothing to remove on that front.
