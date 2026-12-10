# P7 — Identity Security page: notes

**Date:** 2026-12-07. **Branch:** codex/cloudsentinel-v4, commit 17524095.
**Deliverables:** `IdentitySecurity.tsx` and
`app-wiring-identity.patch` in `~/workspace/v4-work/p7-identity-page/`.
The Mac tree and `~/workspace/eri_data_collection/dev/` were not
touched. The page follows `~/workspace/v4-work/p7-exposure-page/
ExposureManagement.tsx` exactly as its pattern (same design-system
styling, same load/refresh/fetch structure, same inspector layout, same
verification shape); the Mac-current reference files are the ones
preserved under `../p7-exposure-page/mac-current-frontend/`.

## What the page is

An operational page answering "who are the identities in this inventory,
and what can each one reach?" for ONE inventory's security graph. It
consumes the genuine projection from
`GET /api/v4/inventories/{id}/security-graph` (nodes, edges, provenance,
coverage, attribution, freshness) and derives identity findings from
stored edges only:

```
CONTRACT --RECOVERS_VIA--> PRINCIPAL, and the contract's
  CONTRACT --PROTECTS--> RESOURCE edges as the principal's reach
  (a derived two-hop reach through the contract — always labelled
  "via contract", never presented as a direct edge).
```

Views: **Principals** (filterable table + evidence inspector),
**Identity graph** (the real DependencyGraph on the identity subgraph),
**Coverage & assumptions** (the graph's own counters, notes and
fingerprint). The coverage strip's numbers are clickable filters, not
decoration. Every visible control works (inventory select, refresh,
search, freshness / provenance filters, clear filters, tab switching,
row click, graph node click, inspector clear, inventory link). Styling
uses the existing design system only — no new CSS classes; light and
dark themes come from the `[data-theme]` tokens. The layout is the
standard Panel / DataTable pattern (full-width table + inspector below,
the layout the Exposure page settled on after its screenshot fix) and
collapses at tablet width.

One deliberate difference from the Exposure page: a principal with no
RECOVERS_VIA edge is STILL a finding. An advisory with no AFFECTS edge
exposes nothing, so it is not a finding; a principal with no recovery
contract is still an identity in the graph, and the table says exactly
that ("No recovery contract in this graph", worst freshness "unknown",
0 evidence edges). Principals have no severity, so there is no severity
filter or severity column — the table filters on freshness and
provenance only.

## What the page does NOT do (deliberate, honest limits)

- **No SERVICE_IDENTITY nodes.** The graph projection builds PRINCIPAL
  nodes only, from the inventory payload's principals
  (`security_graph.py`: the `_NODE_TYPES` set has no SERVICE_IDENTITY,
  and the PRINCIPAL builder is the payload loop at :467). The P2
  `mac_service_identity` collector is a data-source collector — its
  records live in the Data Sources / collection layer, not in the graph.
  The page lists what the graph actually contains and says so in the
  Coverage tab; it does not invent a service-identity view.
- **No permissions.** A PRINCIPAL node carries only the ARN (id) and
  the name (label) — no identity_policies, permissions_boundary,
  trust_policy or session_policies. The page shows WHO the identity is
  and WHAT it can reach through recovery contracts, never what it is
  allowed to do. That needs the graph to project principal policy
  attributes (see below).
- **No multi-hop reach.** P3 (Exposure, attack paths, blast radius) is
  NOT STARTED. The blast-radius query (`GET /api/impact`) is
  single-hop by design (depth > 1 is a 422), and the inspector labels
  it as such and lists the server's unknown legs instead of hiding
  them. A principal's protected resources are a second hop through its
  contracts and are labelled "via contract".
- **No identity risk score.** Principals have no severity; the page
  never invents a score, a rating, or a "risk" number.
- **No claim beyond the graph.** A principal with no RECOVERS_VIA edge
  is reported as "no recovery contract in this graph", never as "has
  no access" in absolute terms. Stale, superseded and invalidated
  edges are shown as such, never dropped as "no link".
- **No decorative metrics.** Every number is a count of real graph
  items.

## Backend data it needs that does not exist yet

1. **A SERVICE_IDENTITY node type in the graph projection.** The
   mac collectors' identity evidence (mac_service_identity,
   mac_process_identity and the other Mac collector kinds) is not
   projected as graph nodes. When the projection gains a
   SERVICE_IDENTITY builder (and the allowed triples to connect it),
   the page should add those identities to its derivation — the
   derivation functions (`deriveIdentityFindings`,
   `identitySubgraph`) are exported pure functions, so they can be
   extended without touching the UI.
2. **Principal policy attributes on the PRINCIPAL node.** The
   inventory payload's principal records carry identity_policies,
   permissions_boundary, trust_policy, session_policies and coverage,
   but the graph node drops them all. Projecting even the policy
   names (or a has-policy flag) would let the page show what a
   principal is allowed to do, not just what it can reach.
3. **Multi-hop impact (P3).** `/api/impact` is single-hop only by
   design. A principal-to-resource blast radius beyond its contracts
   needs P3.
4. **COLLECTED_FROM / DATA_SOURCE legs and evidence-review legs.**
   The graph projection does not include them yet (per its own
   `coverage_notes`), and the "assumption" provenance class is
   unpopulated. Evidence-monitor legs ARE projected in the inventory
   scope this page consumes (GPT 2 Addendum 318, finding F-D) — the
   graph's own `coverage_notes` falsely claims they are not, and the
   page renders the backend's notes verbatim, so it faithfully shows
   the backend's (wrong) claim; correcting COVERAGE_NOTES in the
   backend fixes the root cause.
5. **Nothing else.** The graph route, the impact route and the
   inventories list the page needs all exist and are used as
   documented.

## What I verified

- **Typecheck against the Mac-current files: clean, 0 errors.**
  `tsc -p verify/mac-typecheck/tsconfig.json` — run against the
  supplied Mac-current `api.ts`, `components.tsx`, `types.ts`,
  `pagination.tsx` and `design-system/` (not dev-v4). This time the
  harness tsconfig carries the REAL frontend settings from the start
  (`strict` + `noUnusedLocals` + `noUnusedParameters`), so the
  single-file check cannot miss unused declarations the way the
  Exposure page's first check did. No unused declarations exist in
  this page.
- **Derivation: 32/32 assertions pass against a REAL graph response.**
  `verify/probe_graph.py` seeds a disposable SQLite DB through the
  app's own models and calls the mac-current projection code
  (`security_graph.py` + `relationships.py` at commit 17524095)
  directly. The real response (11 nodes, 9 edges, coverage declared 1
  / projected 9 / unresolved 1) was fed to the page's own exported
  derivation functions (`verify/test-derivation.ts`, bundled with
  esbuild, run in Node). Verified: 3 findings — deployer (1 contract
  contract-1, 1 resource i-web via contract, worst freshness fresh,
  provenance derived_fact, 2 chain edges), backup-runner (1 contract
  contract-2, 1 resource release-artifact-1 via contract, worst
  freshness stale, 1 stale edge), auditor (0 contracts, 0 resources,
  worst freshness unknown, 0 chain edges — still listed); no
  service-identity finding exists; subgraph 7 nodes / 5 edges (the
  fifth edge is the real CONTAINS edge between the two protected
  resources — the subgraph is every stored edge between kept nodes,
  not only the identity chain edges); advisories and the SBOM scan are
  correctly excluded; tones correct (principal warn, contract and
  resource good); staleEdgeCount 2; empty and malformed graphs yield
  no findings and do not throw. Two test-expectation bugs found and
  fixed during the run (subgraph node count 8→7, edge count 4→5) —
  both were errors in my expectations, not in the page; the probe
  output settled them. The impact call for a PRINCIPAL was also
  verified live: `impact_for(db, "PRINCIPAL", deployer-ARN)` returns
  affected.contracts = ["contract-1"], everything else empty,
  unknown = 0.
- **Browser: 31/31 checks pass, 0 console/page errors.** The page was
  rendered in Chromium 139 via a Vite harness (`verify/render/`) whose
  mocked fetch returns the REAL captured graph + impact JSON. Verified:
  3 principal rows, freshness/search filters, clear filters,
  stale-edges stat click, row click → inspector (principal, full ARN,
  recovery contract, protected resource labelled "via contract",
  single-hop impact buckets, raw-evidence JsonView), graph tab (7
  nodes), graph node click, coverage tab (counters, fingerprint,
  not-covered section naming the missing SERVICE_IDENTITY nodes), dark
  theme rendering. Screenshots:
  `verify/identity-principals-light.png`,
  `verify/identity-inspector-light.png`,
  `verify/identity-graph-light.png`,
  `verify/identity-coverage-light.png`,
  `verify/identity-principals-dark.png`. All four screenshots were read
  back: all 6 table columns fit at 1440 px, the auditor row reads
  correctly, the graph shows the deployer selected with its node
  inspector, dark theme is clean. One harness bug found and fixed
  during the run (the copied `verify/src/` lacked the `node_modules`
  symlink, so Vite could not resolve lucide-react — a harness defect,
  not a page defect); one of my own shell mistakes (a `pkill -f vite`
  in the same command line killed my own shell — the AGENTS.md lesson,
  kill by PID from `ss -ltnp` instead).
- **Wiring verified end to end.** `app-wiring-identity.patch`
  (4 hunks, against `frontend/src/App.tsx` at 17524095 WITH the
  Exposure wiring already applied — see the patch header): `KeyRound`
  added to the lucide-react import (alphabetical, after FlaskConical);
  `import IdentitySecurity from './IdentitySecurity';` after the
  ExposureManagement import; nav item
  `{ key: 'identity', name: 'Identity Security', icon: KeyRound }` in
  the Operate group after Exposure Management; route
  `{route.page === 'identity' && <IdentitySecurity id={route.id}
  notify={notify} />}` after the exposure route. Verified:
  `git apply --check` passes for both patches in sequence against a
  fresh copy of the Mac-current App.tsx and the patched file matches
  the generated target exactly; the full wired frontend typecheck
  (`tsc -b` on the whole frontend with BOTH patches applied and BOTH
  pages in place) is **0 errors**; a browser check of the WIRED app
  (`verify/check_wired.py`, Vite on 5182, the real App.tsx with both
  patches applied, mocked session + workspace data, real graph +
  impact JSON) passes **11/11** — the Identity nav item renders in the
  sidebar, is active at `#/identity`, follows Exposure Management in
  Operate, the Exposure nav item still renders, the page heading
  renders, the principals table has 3 rows (deployer, backup-runner,
  auditor), 0 console/page errors. Screenshot:
  `verify/wired-identity.png`. One harness bug found and fixed during
  this check (the mocked `/api/auth/session` lacked
  `authenticated: true`, so the app showed the sign-in screen — a
  harness defect, not a page or wiring defect).

## What I still need from the main chat

- **Landing.** The page (`IdentitySecurity.tsx`) and the wiring
  (`app-wiring-identity.patch`) are delivered; neither has been
  applied to the Mac tree. To land: copy `IdentitySecurity.tsx` into
  `ERI-v4/frontend/src/`, apply the patches from the repo root IN
  ORDER — `git apply app-wiring.patch` (Exposure, from
  `p7-exposure-page/`) first, then
  `git apply app-wiring-identity.patch` — then run `npm run typecheck`
  and `npm run build` on the Mac. (The identity patch's context
  includes the Exposure nav item + route, so it only applies after
  the Exposure patch; applying it to the bare Mac-current App.tsx
  will FAIL on context.) The graph types exported from the page file
  belong in `types.ts` when it lands.
- **A note on the impact call.** It uses the graph's (redacted) ARN
  as `entity_id`. For normal ARNs redaction is a no-op, so the lookup
  works; if a future ARN were redacted, the call would fail and the
  inspector shows the error honestly instead of a finding.

## Files

- `IdentitySecurity.tsx` — 40,454 bytes, 629 lines (the deliverable).
- `app-wiring-identity.patch` — 3,185 bytes, 42 lines (unified diff
  against `frontend/src/App.tsx` WITH the Exposure wiring applied:
  KeyRound import, IdentitySecurity import, Operate nav item after
  Exposure Management, identity route).
- `p7-identity-page-notes.md` — this file.
- `verify/` — verification scaffolding only, not a deliverable:
  `mac-typecheck/` (typecheck against the Mac-current files, with the
  real tsconfig settings), `probe_graph.py`, `graph-response.json`,
  `impact-response.json`, `test-derivation.ts`, `check_browser.py`,
  `check_wired.py`, `render/` (standalone Vite harness, port 5180),
  `wired-render/` (wired-app Vite harness, port 5182),
  `wired-frontend/` (full frontend copy with BOTH patches applied,
  for the wired typecheck), `patch-check/` (patch application check),
  `App-wired-exposure.tsx` (App.tsx + Exposure wiring — the patch
  base), `App-patched.tsx` (the generated patched target),
  `backend/app/` (scratch copy of dev-v4's app package with ONLY
  security_graph.py + relationships.py replaced by the mac-current
  versions), screenshots, `probe.db`.
