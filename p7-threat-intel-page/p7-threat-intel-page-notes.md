# P7 — Threat Intelligence page: notes

**Date:** 2026-12-07. **Branch:** codex/cloudsentinel-v4, commit 17524095.
**Deliverables:** `ThreatIntelligence.tsx` (46,042 bytes, 980 lines) and
`app-wiring.patch` (2,771 bytes, 34 lines, 4 hunks, unified diff
against `frontend/src/App.tsx`) in `~/workspace/v4-work/p7-threat-intel-page/`.
VM only — the P6 wiring it consumes is with MacBook for verification,
so nothing is landed and nothing is asked of the Mac. The Mac tree and
`~/workspace/eri_data_collection/dev/` were not touched.

## What it is

The third P7 page, after Exposure Management and Identity Security.
It shows, per CVE or advisory, the per-source enrichment blocks from
the five P6 threat-intel sources — CISA KEV, FIRST EPSS, NVD, CVE.org,
MITRE ATT&CK — served by the P6 wiring routes (migration 0024,
Addendum 328 PASS). The page is built and verified against the
wiring's route contract as it stands in
`~/workspace/v4-work/p6-threat-intel/wiring/` (routes.py) and the P6
design (`~/workspace/v4-work/p6-threat-intel/p6-threat-intel-design.md`).

## Routes consumed (all exist in the wiring contract)

- `GET /api/v4/threat-intel/{cve_id}` — enrichment for one CVE id
  (optional `?technique=T…`, repeatable). Unknown CVE → 200 with
  unknown blocks, not 404. Malformed CVE id → 422.
- `GET /api/v4/threat-intel/advisories/{advisory_id}` — the same
  block for an advisory in the OSV cache: a CVE-shaped id resolves
  directly; any other advisory resolves through its CVE alias, or the
  blocks are unknown with the reason — never a guessed CVE. 404 when
  the advisory is not in the cache.
- `GET /api/v4/threat-intel/status` — per-source cache state (version,
  fetched_at, freshness, sha256, rows), the ATT&CK pin, the NVD rate.
- `POST /api/v4/threat-intel/refresh` — owner-only; queues a
  `threat_intel_refresh` job (202 + job view). The page polls
  `GET /api/jobs/{id}` until the job is terminal, then re-reads the
  status.
- `GET /api/v4/inventories/{id}/security-graph` — the advisory list
  (ADVISORY nodes) for the selected inventory. No new endpoint is
  invented for the list.

## The honest limits (from the P6 design §5, enforced here)

- **Each source is its own block** with its own freshness and source
  version, or an explicit unknown with the reason. Never a merged
  score, never a risk score, never a claim beyond the stored
  enrichment. The page's own heading says so.
- **EPSS is a model probability** (FIRST's published model — the
  probability the CVE is exploited in the wild in the next 30 days),
  never "the likelihood this asset is exploited". The block says so.
- **KEV non-membership is "not in the catalog"**, never "not
  exploited". KEV covers a small subset of CVEs by design; absence
  means nothing on its own. The block says so, and the browser check
  asserts the words "not exploited" never appear as a verdict.
- **ATT&CK never name-matches a technique to a CVE.** Techniques
  attach only where one is already named — here, by the user typing
  a technique id (from a scan, a detection, or a cited reference)
  into the inspector, which re-fetches with `?technique=`. With no
  technique named the ATT&CK block says "no technique named for this
  finding". The technique id is validated client-side
  (`T\d{4}(\.\d{3})?`); a malformed one is refused before the fetch.
- **A failed refresh shows last-good data marked stale, never clean.**
  The blocks carry their own freshness; a stale block is labelled
  stale and its values are still shown (last-good), never hidden. The
  stale case is captured from the real route output
  (`enrichment-stale-response.json`, 30-day-old rows) and asserted in
  the derivation harness.
- **Applicability stays unknown where the data cannot decide it.**
  CVE.org "affected ranges computable: No" renders as "applicability
  unknown where no computable range exists"; NVD with no CPE criteria
  says the same. Nothing is guessed from a version string.

## What the page does

- **Advisories tab:** a CVE lookup box (type a CVE id → the CVE
  route) plus the advisories in the selected inventory's security
  graph (ADVISORY nodes: id, severity, fixed version, resolved CVE
  after loading). Selecting an advisory loads its enrichment via the
  advisory route. The inventory auto-selects the first one when the
  route carries no id (the same rule as the Exposure page — the wired
  check caught the missing auto-select: the page rendered 0 advisories
  until it was added). The graph + status refresh silently every 5 s
  on a visible tab, the same cadence as Exposure/Identity.
- **Enrichment inspector (below the table):** the five blocks, each a
  Panel with its own freshness badge and source version:
  - **CISA KEV** — Listed / Not in the catalog; date added; due date
    (labelled "CISA's remediation deadline for federal agencies, not
    ours"); known ransomware campaign use; vendor/product; CWEs.
  - **FIRST EPSS** — the model probability as a percentage
    (0.99999 → "99.999%") + percentile, model version, score date.
  - **NVD** — published, last modified, vuln status, description,
    CVSS vector + base score + severity, CWEs, CPE vulnerable
    criteria.
  - **CVE.org** — state, assigner, title, dates, description,
    affected-ranges-computable.
  - **MITRE ATT&CK** — the named techniques (id, name, tactics,
    platforms, mitigations) + the technique attach input.
  A raw-enrichment JsonView sits below the blocks. The coverage strip
  counts sources with data / stale blocks / unknown blocks / source
  status (worst across sources, so one stale source is never hidden
  behind four fresh ones).
- **Source status tab:** one row per source (version, rows, fetched
  at, freshness, SHA-256), the ATT&CK pin, the NVD rate, and the
  Refresh button (owner-only: `GET /team/access` →
  `can_manage_team`, the same pattern as DataSources; reviewers and
  collaborators see the button disabled with the reason). After a
  refresh the job view shows (id, kind, status, progress, message,
  error, queued time).
- The page performs no mutation except the owner-only refresh
  trigger. Everything else is GETs.

## What was verified

- **Real responses captured from the P6 wiring code, not fixtures.**
  `verify/probe_routes.py` runs the wiring's own verify tree (real
  database.py + auth.py, the landed threat_intel package, the new
  wiring modules) with a seeded `threat_intel_cache` and captures the
  genuine route output via TestClient:
  - `enrichment-response.json` — CVE-2021-44228, KEV/EPSS/NVD/CVE.org
    known, ATT&CK unknown (no technique named).
  - `enrichment-technique-response.json` — the same CVE with
    `?technique=T1055.011` (ATT&CK known: Extra Window Memory
    Injection, defense-evasion, Windows, mitigation Process Injection
    Prevention).
  - `enrichment-unknown-response.json` — CVE-2021-99999, all five
    blocks unknown (KEV "not in the CISA KEV catalog" with the catalog
    itself fresh — the catalog was fetched, the CVE just isn't in it).
  - `enrichment-advisory-response.json` — GHSA-8q59-q68h-6hv4,
    resolved to CVE-2021-44228 via its CVE alias.
  - `enrichment-stale-response.json` — CVE-2021-44228 with 30-day-old
    rows (last-good, freshness stale, values still shown).
  - `status-response.json` — all five sources fresh (KEV 2026.12.04,
    EPSS v2026.06.15, ATT&CK pinned commit
    e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07, NVD rate
    "5 requests / 30 s").
  - `refresh-response.json` — POST refresh, 202, job
    `threat_intel_refresh`, status queued.
  The graph response (`graph-response.json`) is the real P7 probe
  graph reused from the Exposure page (8 nodes / 6 edges, GHSA high
  5.4 + PYSEC medium 6.0).
- **Typecheck against the Mac-current files: 0 errors.**
  `tsc -p verify/mac-typecheck/tsconfig.json` — with the REAL
  frontend settings (strict + noUnusedLocals + noUnusedParameters +
  ES2022). The first run caught 4 real errors: an unused helper, an
  illegal type cast, the `send()` call using the wrong argument shape
  (`send(path, method, body)` — the method is the second argument),
  and `ErrorState` taking `message` + `onRetry` (not `title` +
  `description`). All fixed by reading the real APIs. The full
  wired-frontend typecheck (`tsc -b`, all three P7 pages + wiring)
  is also **0 errors**.
- **Derivation: 72/72 assertions pass.** `verify/test-derivation.ts`
  (bundled with esbuild, run in Node) asserts the page's exported
  pure helpers against the REAL captured responses above: the known
  CVE case (4 known / 0 stale / 1 unknown, EPSS 99.999% / 100th
  percentile), the technique case (5 known), the unknown CVE case
  (0 / 0 / 5, KEV "Not in the catalog" with the catalog fresh, EPSS
  nulls), the advisory case (alias resolution), the stale case
  (4 known / 4 stale / 1 unknown, scores still shown), the status
  route (rows, versions, pin, NVD rate, overall freshness), the
  advisory list from the real graph (2 rows), the CVE/technique id
  validation, and malformed blocks never reading as data.
- **Browser: 43/43 checks pass, 0 console/page errors.**
  `verify/check_browser.py`, Vite on 5180, Chromium 139, the real
  captured responses via mocked fetch. Verified: the advisory table
  (2 rows), the strip, the CVE lookup (KEV Listed, EPSS 99.999%,
  model version, score date, NVD CVSS 10 / vector, CVE.org
  PUBLISHED, ATT&CK "no technique named", no "not exploited" wording,
  no risk-score label), the technique attach (T1055.011 → name,
  tactic, mitigation), the advisory row click (GHSA → resolved to
  CVE-2021-44228), the unknown CVE (KEV "Not in the catalog", EPSS /
  NVD unknown reasons), the status tab (all five sources, catalog
  version, ATT&CK pin, NVD rate, refresh button), the refresh trigger
  (job kind + status shown), dark theme. Screenshots:
  `threat-advisories-light.png`, `threat-enrichment-light.png`,
  `threat-status-light.png`, `threat-advisories-dark.png` — all read
  back. Two fixes from the first runs: (a) the check's "Look up"
  click hit the metric button whose subtitle contains "look up"
  (Playwright `:has-text` is substring) — the check now uses exact
  text selectors (`button:text-is(...)`, `get_by_role('tab', ...)`);
  (b) the checks asserted the raw JSON forms "2026-12-06" and "10.0"
  while the page renders the locale date ("12/6/2026") and the JS
  number ("10 (CRITICAL)") — the checks were corrected to the
  rendered forms.
- **Wired-app check: 11/11 pass.** `verify/check_wired.py`, Vite on
  5181, the real App.tsx with the wiring patch, mocked session +
  workspace data, real graph + enrichment + status JSON — the Threat
  Intelligence nav item renders in the sidebar, is active at
  `#/threat-intel`, follows Exposure Management in Operate, the page
  heading renders, the advisory table has 2 rows (GHSA + PYSEC), the
  CVE lookup loads the enrichment (KEV Listed, EPSS 99.999%),
  0 console/page errors. Screenshot: `verify/wired-threat-intel.png`.
  The first wired run failed because the page did not auto-select an
  inventory when the route carries no id (0 advisories) — fixed by
  adding the Exposure page's first-inventory rule, then re-verified
  (typecheck 0, derivation 72/72, browser 43/43, wired 11/11).

## Wiring patch

`app-wiring.patch` (2,771 bytes, 34 lines, 4 hunks, paths
`a/frontend/src/App.tsx` — apply from the repo root, the same
convention as the Exposure/Identity patches): `Crosshair` added to
the lucide import; `import ThreatIntelligence from
'./ThreatIntelligence';` after the ExposureManagement import; the nav
item `{ key: 'threat-intel', name: 'Threat Intelligence', icon:
Crosshair }` after Exposure Management in Operate; the route after
the exposure route, passing `readOnly={user?.role === 'reviewer'}`.
Verified: `git apply --check` clean on a fresh copy, and the patched
file matches the hand-built target byte-for-byte.

## Landing (not done — the P6 wiring is with MacBook)

Copy `ThreatIntelligence.tsx` into `ERI-v4/frontend/src/`, `git
apply app-wiring.patch` from the repo root (it applies on the Mac's
current App.tsx, whose Exposure wiring is already landed at 1691755;
the Identity patch, if landed first, does not conflict — different
hunks), then `npm run typecheck` + `npm run build` on the Mac. The
P6 wiring (migration 0024 + routes) must land first — the page's
routes do not exist on the Mac yet.

## Files

- `ThreatIntelligence.tsx` — 46,042 bytes, 980 lines (the deliverable).
- `app-wiring.patch` — 2,771 bytes, 34 lines (the wiring).
- `p7-threat-intel-page-notes.md` — this file.
- `verify/probe_routes.py` — captures the real route responses.
- `verify/enrichment-response.json`,
  `enrichment-technique-response.json`,
  `enrichment-unknown-response.json`,
  `enrichment-advisory-response.json`,
  `enrichment-stale-response.json`, `status-response.json`,
  `refresh-response.json` — the real captured responses.
- `verify/graph-response.json` — the real P7 probe graph (reused
  from the Exposure page).
- `verify/test-derivation.ts` — 72 assertions against the real
  responses. `verify/check_browser.py` — 43 checks.
  `verify/check_wired.py` — 11 checks.
- `verify/mac-typecheck/` — typecheck against the Mac-current files
  (real tsconfig settings). `verify/render/` (port 5180),
  `verify/wired-render/` (port 5181), `verify/wired-frontend/` (full
  frontend copy with the patch applied, for the wired typecheck).
