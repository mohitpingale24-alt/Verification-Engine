# P7 — Exposure Management page: notes

**Date:** 2026-12-07. **Branch:** codex/cloudsentinel-v4, commit 17524095.
**Deliverables:** `ExposureManagement.tsx` (75,330 bytes, 1,181 lines —
reworked 2026-12-07 to the P3 shared evidence contract; was 43,001
bytes, 668 lines) and `app-wiring.patch` (2,699 bytes, 34 lines, unified
diff against `frontend/src/App.tsx`, UNCHANGED by the rework) in
`~/workspace/v4-work/p7-exposure-page/`. The Mac tree and
`~/workspace/eri_data_collection/dev/` were not touched. The Mac-current
reference files supplied by the main chat are preserved under
`mac-current-frontend/` (App.tsx, DataSources.tsx, api.ts,
components.tsx, pagination.tsx, styles.css, types.ts,
design-system/components.tsx, design-system/tokens.css).

## What the page is

An operational page answering "what is exposed, to what, and how sure are
we?" for ONE inventory's security graph. It consumes the genuine
projection from `GET /api/v4/inventories/{id}/security-graph` (nodes,
edges, provenance, coverage, attribution, freshness) and derives exposure
findings from stored edges only:

```
ADVISORY --AFFECTS--> COMPONENT --CONTAINS (reversed)--> SBOM_SCAN
  --HAS_SCAN (reversed)--> RESOURCE, with CONTRACT --PROTECTS--> RESOURCE
  as the protecting-contract check.
```

Views: **Findings** (filterable table + evidence inspector), **Exposure
graph** (the real DependencyGraph on the exposure subgraph), **Coverage &
assumptions** (the graph's own counters, notes and fingerprint). The
coverage strip's numbers are clickable filters, not decoration. Every
visible control works (inventory select, refresh, search, severity /
freshness / provenance filters, clear filters, tab switching, row click,
graph node click, inspector clear, inventory link). Styling uses the
existing design system only — no new CSS classes; light and dark themes
come from the `[data-theme]` tokens. The layout is the standard Panel /
DataTable / detail pattern and collapses at tablet width.

## What the page does NOT do (deliberate, honest limits)

- **No multi-hop attack paths.** P3 (Exposure, attack paths, blast
  radius) is NOT STARTED. The blast-radius query (`GET /api/impact`) is
  single-hop by design (depth > 1 is a 422), and the inspector labels it
  as such and lists the server's unknown legs instead of hiding them.
- **No exposure risk score.** Severity comes from the advisory node
  itself; the page never invents a score, a rating, or a "risk" number.
- **No claim beyond the graph.** A resource with no PROTECTS edge is
  reported as "no protecting contract in this graph", never as
  "unprotected" in absolute terms. Stale, superseded and invalidated
  edges are shown as such, never dropped as "no link".
- **No decorative metrics.** Every number is a count of real graph
  items.

## Backend data it needs that does not exist yet

1. **A dedicated exposure endpoint (P3).** There is no endpoint that
   computes exposure, attack paths, or multi-hop blast radius. The page
   derives single-hop exposure chains client-side from the graph
   projection. When P3 lands, the page should consume its endpoint
   instead of (or in addition to) the client-side derivation — the
   derivation functions (`deriveExposureFindings`, `exposureSubgraph`)
   are exported pure functions, so they can be replaced by a fetch
   without touching the UI.
2. **Per-finding exposure severity / risk.** No such field exists
   anywhere in the backend. Severity is the advisory's severity; there
   is no exposure-specific scoring to display.
3. **Multi-hop impact.** `/api/impact` is single-hop only by design.
   A release-to-workload or advisory-to-contract blast radius needs P3.
4. **COLLECTED_FROM / DATA_SOURCE legs and evidence-review legs.**
   The graph projection does not include them yet (per its own
   `coverage_notes`), and the "assumption" provenance class is
   unpopulated. The page cannot show those until the projection does.
   CORRECTION (from the P1 close-out audit, GPT 2 Addendum 318):
   evidence-MONITOR legs ARE projected in the inventory scope this page
   consumes (security_graph.py:215, :529) — the graph's own
   `coverage_notes` falsely claims they are not (finding F-D). The page
   renders the backend's notes verbatim, so it faithfully shows the
   backend's (wrong) claim; correcting COVERAGE_NOTES in the backend
   fixes the root cause. Only the COLLECTED_FROM/DATA_SOURCE and
   evidence-review halves of this item are genuine gaps.
5. **Nothing else.** The graph route, the impact route and the
   inventories list the page needs all exist and are used as documented.

## What I verified

- **Typecheck against the Mac-current files: clean.** `tsc -p
  verify/mac-typecheck/tsconfig.json` — 0 errors, run against the
  supplied Mac-current `api.ts`, `components.tsx`, `types.ts`,
  `pagination.tsx` and `design-system/` (not dev-v4). All eight
  supporting files are byte-identical to dev-v4's, and the Mac-current
  `DataSources.tsx` is byte-identical to the patch-check copy used as
  the style reference — so the earlier dev-v4 typecheck was already
  running against the same code, but this re-run proves it against the
  authoritative files.
- **Two real errors found by the FULL frontend typecheck — fixed.**
  The single-file typecheck uses a minimal tsconfig without
  `noUnusedLocals`/`noUnusedParameters`, so it missed two unused
  declarations that the real frontend tsconfig (which enables both)
  rejects: an unused `Stat` import, and the `readOnly` prop, which the
  page accepted but never used (it performs no mutation, so there is
  nothing to disable for reviewers). Both are removed. The page now
  takes only `{ id, notify }`, and the wiring route passes only those
  two props. The full wired frontend typecheck (`tsc -b` on the whole
  frontend with the patch applied) is now **0 errors**.
- **Derivation: 28/28 assertions pass against a REAL graph response.**
  `verify/probe_graph.py` seeds a disposable SQLite DB through the
  app's own models and calls the mac-current projection code
  (`security_graph.py` + `relationships.py` at commit 17524095) directly.
  The real response (8 nodes, 6 edges, coverage declared 1 / projected 6
  / unresolved 1) was fed to the page's own exported derivation
  functions (`verify/test-derivation-mac.ts`, bundled with esbuild, run
  in Node, against the Mac-current modules). Verified: 2 findings (GHSA
  high + PYSEC medium), the unresolved advisory is NOT a finding, GHSA
  has 1 component / 1 scan / 1 resource / 1 protecting contract / worst
  freshness fresh / provenance derived_fact / 4 chain edges, PYSEC worst
  freshness stale, subgraph 6 nodes / 5 edges, release artifact and
  principal correctly excluded, tones correct, empty and malformed graphs
  yield no findings and do not throw.
- **Browser: 30/30 checks pass, 0 console/page errors.** The page was
  rendered in Chromium 139 via a Vite harness (`verify/render/`) whose
  mocked fetch returns the REAL captured graph + impact JSON. Verified:
  2 finding rows, severity/freshness/search filters, clear filters,
  stale-edges stat click, row click → inspector (advisory, component,
  resource, protecting contract, single-hop impact buckets, unknown
  legs, raw-evidence JsonView), graph tab (6 nodes), graph node click,
  coverage tab (counters, fingerprint, not-covered section), dark theme
  rendering. Screenshots: `verify/exposure-findings-light.png`,
  `exposure-inspector-light.png`, `exposure-graph-light.png`,
  `exposure-coverage-light.png`, `exposure-findings-dark.png`. One
  console 404 during the first run was the harness's missing favicon
  (not a page defect); fixed in the harness, re-run clean. Re-run after
  the Stat/readOnly fixes: still 30/30.
- **Layout fix from the screenshots.** The findings table was first
  placed in a 50/50 detail-grid, which clipped the Provenance column.
  Restructured to full-width table + inspector below; all 7 columns now
  fit at 1440 px. Re-verified after the change (typecheck + derivation
  + browser all pass).
- **Wiring verified end to end.** `app-wiring.patch` (4 hunks, against
  `frontend/src/App.tsx` at 17524095): `ShieldAlert` added to the
  lucide-react import; `import ExposureManagement from
  './ExposureManagement';` after the Vulnerabilities import; nav item
  `{ key: 'exposure', name: 'Exposure Management', icon: ShieldAlert }`
  in the Operate group after Vulnerabilities; route
  `{route.page === 'exposure' && <ExposureManagement id={route.id}
  notify={notify} />}` after the vulnerabilities route. Verified:
  `git apply --check` passes against a fresh copy of the Mac-current
  App.tsx and the patched file matches the generated target exactly;
  the full wired frontend typecheck is 0 errors; a browser check of the
  WIRED app (`verify/check_wired.py`, Vite on 5181, the real App.tsx
  with the patch applied, mocked session + workspace data, real graph +
  impact JSON) passes **9/9** — the Exposure nav item renders in the
  sidebar, is active at `#/exposure`, follows Vulnerabilities in
  Operate, the page heading renders, the findings table has 2 rows
  (GHSA + PYSEC), 0 console/page errors. Screenshot:
  `verify/wired-exposure.png`. Two harness bugs found and fixed during
  this check (the Vite entry was shadowed by the `src/` symlink so the
  unmocked app rendered; the mock's absolute-URL mismatch) — both were
  harness defects, not page or wiring defects.

## What I still need from the main chat

- **Landing.** The page (`ExposureManagement.tsx`) and the wiring
  (`app-wiring.patch`) are delivered; neither has been applied to the
  Mac tree. To land: copy `ExposureManagement.tsx` into
  `ERI-v4/frontend/src/`, apply `app-wiring.patch` from the repo root
  (`git apply app-wiring.patch`), then run `npm run typecheck` and
  `npm run build` on the Mac. The graph types exported from the page
  file belong in `types.ts` when it lands.
- **A note on the impact call.** It uses the graph's (redacted) advisory
  id as `entity_id`. For GHSA/PYSEC ids redaction is a no-op, so the
  lookup works; if a future advisory id were redacted, the call would
  fail and the inspector shows the error honestly instead of a finding.

## Files

- `ExposureManagement.tsx` — 43,001 bytes, 668 lines (the deliverable).
- `app-wiring.patch` — 2,699 bytes, 34 lines (unified diff against
  `frontend/src/App.tsx`: ShieldAlert import, ExposureManagement import,
  Operate nav item after Vulnerabilities, exposure route).
- `p7-exposure-page-notes.md` — this file.
- `mac-current-frontend/` — the Mac-current reference files supplied by
  the main chat (App.tsx, DataSources.tsx, api.ts, components.tsx,
  pagination.tsx, styles.css, types.ts, design-system/components.tsx,
  design-system/tokens.css).
- `verify/` — verification scaffolding only, not a deliverable:
  `tsconfig.json`, `mac-typecheck/` (typecheck against the Mac-current
  files), `probe_graph.py`, `graph-response.json`,
  `impact-response.json`, `test-derivation.ts`,
  `test-derivation-mac.ts`, `check_browser.py`, `check_wired.py`,
  `render/` (standalone Vite harness), `wired-render/` (wired-app Vite
  harness on port 5181), `wired-frontend/` (full frontend copy with the
  patch applied, for the wired typecheck), `patch-check/` (patch
  application check), `backend/app/` (scratch copy of dev-v4's app
  package with ONLY security_graph.py + relationships.py replaced by
  the mac-current versions), screenshots, `probe.db`.

## Rework — P3 shared evidence contract (2026-12-07)

P3 slice 2 landed (3185ff5) and defined the shared evidence contract
(`~/workspace/v4-work/p3-exposure/p3-plan.md`). The page is reworked to
it. `app-wiring.patch` is UNCHANGED — the wiring (nav item + route)
does not change; only `ExposureManagement.tsx` changed.

### What changed in the derivation

The page now runs a **client-side mirror of the P3 correlator**
(`correlate_exposure`, backend/app/exposure.py slice 2, Addendum 329
PASS) over the SAME schema-6 inventory graph response the correlator
reads. The old derivation was one finding per advisory; the mirror is
one finding per (advisory, component, scan, affected) chain, with the
correlator's rules:

- **Two levels.** `release` — attributed to a release artifact, only
  with deployment evidence (a direct HAS_SCAN edge from the release,
  or one followed CONTAINS hop). `instance` — exposed on the scanned
  resource itself, emitted exactly when release attribution cannot be
  established (unknown: no hop to a release; ambiguous: the deployment
  evidence disagrees), never dropped because the release leg is
  missing. When attribution IS established the finding is the
  release-level one — no double-reporting for one leg.
- **Reconciled namings, not shrunk (Addendum 327).** The page's i-web
  naming IS the instance-level finding; the correlator's release
  naming IS the release-level finding; same exposure, linked by
  `followed_hop`. The protecting-contract display for i-web is
  PRESERVED alongside the followed hop — contract-1 protects i-web,
  and that is the deployment context that makes the finding
  actionable. The page was NOT narrowed merely to make the counts
  match.
- **UNKNOWN + fail-closed ambiguity.** `release_attribution` (status /
  releases / candidates / reason / would_need) on every finding;
  ambiguity lists candidates and guesses no release; the ambiguity is
  also counted response-wide.
- **Dedupe.** By (advisory, component, scan, affected); direct wins
  over followed; further paths recorded in `alternate_paths` (capped
  at 10, with `alternate_paths_truncated`); `duplicate_paths_merged`
  counted.
- **Provenance and worst-of-chain freshness on every finding.**
- **Every finding states it is a detected exposure, not a verified
  modeled attack path** — in its statement and its assumptions.
- **Level-aware statement and first assumption (Addendum 329 wording
  finding, FIXED here).** A release finding says "scanned release
  artifact"; an instance finding says "scanned resource". The
  correlator's own MODELED_STATEMENT / ASSUMPTIONS[0] still say
  "scanned release artifact" on instance findings — a wording defect
  on the P3 side, fixed here in the mirror; the correlator should
  adopt the same wording when it is next revised. The mirror does NOT
  change the correlator (it is landed on the Mac, 41,023 B, and this
  task is VM-only).
- **Protecting contracts: active PROTECTS edges only.** A superseded /
  invalidated contract does not protect; the old page showed every
  PROTECTS edge regardless of status. (No behaviour change on the P7
  graph — its PROTECTS edge is active.)
- **Fail-closed bound.** Above 500 findings the mirror returns NO
  findings and a visible bound error (mirroring the correlator's
  ExposureLimitError), never a partial result. A malformed response
  yields no findings and a visible input error (G1 — the mirror never
  throws, where the correlator raises).
- **Finding id.** The dedupe tuple (advisory|component|scan|affected),
  not the correlator's sha256 of the same tuple — the browser has no
  synchronous sha256, and the tuple is the key the dedupe actually
  uses.

### What changed in the UI

- **Table is per-finding, not per-advisory.** Columns: Advisory,
  Level, Severity, Affected (release label + "scanned on i-web · via
  CONTAINS e1" for followed findings), Protecting contracts (count +
  "1 protecting contract — web-recovery"), Worst freshness, Provenance,
  First recorded. All 8 columns fit at 1440 px.
- **Coverage strip:** Release findings / Instance findings / Stale
  edges / Projected edges (was Advisories in graph / Affected
  components / Stale edges / Projected edges). Each is a clickable
  filter.
- **Filters:** Level added (release / instance); Severity, Freshness,
  Provenance as before.
- **Inspector:** level + the level-aware statement up front; affected
  resource; scanned resource; followed hop; release attribution
  (status, releases, candidates, reason, would_need); protecting
  contracts; unknown legs (release → workload + release attribution);
  assumptions (level-aware); alternate paths merged; single-hop impact;
  raw evidence JSON.
- **Graph tab:** 7 nodes / 6 edges now — the release artifact IS in
  the subgraph (it is the affected resource), with the followed hop's
  intermediate resource (i-web) and the protecting contract. The
  release node is amber (no protecting contract on the release
  itself); i-web is green (protected by contract-1).
- **Coverage tab:** finding counts added (release / instance / via
  followed hop / ambiguous / duplicate paths merged / excluded /
  unresolved chain links).
- **E-1 Low FIXED (Addendum 324).** The "What this graph does not
  cover" paragraph no longer says COLLECTED_FROM/DATA_SOURCE legs
  "are not projected yet" or that evidence-review/evidence-monitor
  legs "are not projected yet" — all false since the P1 close-out
  fixes. Those sentences are deleted; the true sentences are kept
  ("assumption" unpopulated; no multi-hop attack paths / blast radius
  beyond one hop yet; a finding is a detected exposure, not a verified
  modeled attack path).

### Client-side mirror vs backend endpoint

The page CAN honestly mirror the correlator client-side — the
correlator is a pure function over the exact graph response the page
already fetches, deterministic and bounded — so the mirror is the
interim, and it is built. A backend endpoint serving correlator
findings would be the cleaner long-term path (a single source of
truth, no drift risk between the two implementations), and the page
should consume it when it exists; the mirror is built so the
derivation functions can be replaced by a fetch without touching the
UI. No endpoint is invented here.

### What was verified (rework)

- **Typecheck against the Mac-current files: 0 errors.**
  `tsc -p verify/mac-typecheck/tsconfig.json` — with the REAL
  frontend settings this time (strict + noUnusedLocals +
  noUnusedParameters + ES2022, matching dev-v4's tsconfig.json; the
  harness tsconfig was updated to add the two noUnused flags it had
  been missing). The first run caught real errors: the rewrite had
  used the wrong component APIs (PageHeading `actions` vs `action`,
  Panel `description` vs `subtitle`, Tabs `value`/`label` vs
  `key`/`name` + `active`, Toolbar object shapes, StatusBadge children
  vs `value`, DependencyGraph `onNodeClick` vs `onSelect`, Snapshot
  `label`/`collected_at` vs `name`/`created_at`) — all fixed by
  reading the original page's usage from the wired-frontend copy
  (md5 90d17313…, the Addendum 329 copy). The full wired-frontend
  typecheck (`tsc -b`, BOTH pages in place) is also **0 errors**.
- **Derivation: 102/102 assertions pass.** `verify/test-derivation.ts`
  (bundled with esbuild, run in Node) against the REAL graph response
  AND against the correlator's own output on the same graph
  (`verify/correlator-response.json`, produced by running the actual
  `correlate_exposure` on graph-response.json). The P7 case matches
  the correlator field-by-field: 2 release-level findings, 0
  instance, same affected (release-artifact-1), same followed hop
  (i-web, e1), same chain edge ids (e2/e4/e5/e1 and e3/e4/e5/e1), same
  freshness (fresh / stale), same per-edge freshness and provenance,
  same release attribution (attributed). Plus synthetic slice-2
  cases: an instance finding (no hop → unknown, statement says
  "scanned resource" not "scanned release artifact" — the Addendum
  329 wording fix pinned), ambiguous attribution (two instances,
  different release sets → 2 instance findings, 0 release, both
  ambiguous, candidates listed), direct-wins dedupe (1 finding,
  direct, 1 alternate path, duplicate_paths_merged 1), superseded
  CONTAINS hop (excluded + counted, instance finding stands).
  Subgraph 7 nodes / 6 edges; staleEdgeCount 1; empty and malformed
  graphs yield no findings and do not throw; wrong schema version is
  rejected with an input error. The 500-finding bound is NOT re-tested
  here — the correlator's own suite covers it (GPT 2's probe 4).
- **Browser: 49/49 checks pass, 0 console/page errors.** The page was
  rendered in Chromium 139 via the Vite harness (`verify/render/`,
  port 5180) with the REAL captured graph + impact JSON. Verified: 2
  finding rows (both Release), level filter instance → 0 rows /
  release → 2 rows, severity/freshness/search filters, clear filters,
  stale-edges stat click, row click → inspector (level, statement,
  affected release, scanned resource, followed hop, release
  attribution, protecting contract, assumptions, unknown legs,
  single-hop impact, raw evidence), graph tab (7 nodes), graph node
  click, coverage tab (counters, fingerprint, not-covered section —
  the E-1 false sentences are gone, the true ones kept), dark theme.
  Screenshots: `verify/exposure-findings-light.png`,
  `exposure-inspector-light.png`, `exposure-graph-light.png`,
  `exposure-coverage-light.png`, `exposure-findings-dark.png` — all
  read back. Two fixes from the first run: (a) the table's Affected
  column shows the resource LABEL ("app-release", "web-server"), so
  the checks now assert the labels, and the Protecting contracts
  column now reads "1 protecting contract — web-recovery" (the count
  phrase was missing); (b) a `\u2019` escape inside a JSX attribute
  string rendered literally in the graph tab subtitle — fixed to the
  real ’ character (JSX attributes do not interpret \u escapes).
- **Wired-app check: 9/9 pass.** `verify/check_wired.py`, Vite on
  5181, the real App.tsx with the (unchanged) wiring patch, mocked
  session + workspace data, real graph + impact JSON — the Exposure
  nav item renders in the sidebar, is active at `#/exposure`, follows
  Vulnerabilities in Operate, the page heading renders, the findings
  table has 2 rows (GHSA + PYSEC), 0 console/page errors.
  Screenshot: `verify/wired-exposure.png`.

## Files (updated)

- `ExposureManagement.tsx` — 75,330 bytes, 1,181 lines (the
  deliverable, reworked to the P3 contract).
- `app-wiring.patch` — 2,699 bytes, 34 lines (UNCHANGED by the
  rework; the wiring does not change).
- `p7-exposure-page-notes.md` — this file (rework section added).
- `verify/correlator-response.json` — the correlator's own output on
  the real P7 graph (2 release findings), the mirror's reference.
- `verify/test-derivation.ts` — rewritten for the new derivation
  (102 assertions, incl. the field-by-field correlator comparison and
  the synthetic slice-2 cases).
- `verify/check_browser.py` — rewritten for the new UI (49 checks).
- `verify/mac-typecheck/tsconfig.json` — now carries the REAL
  frontend settings (strict + noUnusedLocals + noUnusedParameters +
  ES2022).
- `verify/wired-frontend/src/ExposureManagement.tsx` — updated to the
  reworked page (md5 f3ab834d…); the original is preserved in the
  notes' history and in `verify/patch-check/` if needed.
