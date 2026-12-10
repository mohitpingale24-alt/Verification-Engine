# P11 live click test — remaining 5 pages (Exposure, Identity, Threat Intelligence, Formal Verification, Auth)

Date: 2026-12-07. VM only, read-only on the Mac. No Mac touch. MacBook verifies
before anything counts as landed. This is checklist gap item 1 (live click test
for every control in §4) on the slice Mocktail is NOT covering — Mocktail owns
the 4 newly landed P7 pages (Blast Radius, Security Posture, Network Topology,
Microsegmentation). Do not duplicate its pages.

## Result: 83 / 83 passed in the final full run, 0 failed

| Page | Checks passed | Focusables reached (walk) | Verdict |
| --- | --- | --- | --- |
| Exposure Management | 24 / 24 | 63 max (43 in full run) | PASS |
| Identity Security | 20 / 20 | 59 max (40 in full run) | PASS |
| Threat Intelligence | 26 / 26 | 57 max (41 in full run) | PASS |
| Formal Verification | 8 / 8 | 42 max (37 in full run) | PASS |
| Auth | 5 / 5 | 3 | PASS |

No control failed. No dead button, no silent no-op, no invented result found on
any of the 5 pages. Every check also asserts no console/page errors (Auth
allows only the expected 401 from the wrong-password attempt).

The walk count is the number of unique focusables the Tab walk reached before
it cycled; it varies between runs because the pages poll every 5 s and a poll
can drop focus mid-walk. The walk therefore reports a lower bound, not an
exact total. The maximum observed across runs is shown first. The walk was
made poll-tolerant (ends only after 10 dull steps) after the first full run
collapsed to 18/2/1/2 focusables on the 5 s poll.

## Source copies tested — Mac was offline

Fresh Mac uploads were attempted for Exposure, Identity and Threat
Intelligence and failed: the Mac device was offline (`node_offline`, no
wake-up path). The test therefore ran against the P11 inventory's byte-copied
Mac frontend files plus the fresh merged App from the session-expiry task.
State this limitation; do not claim a fresh Mac read for these 5 pages.

- `mac-current/ExposureManagement.tsx` — 77,106 B, 1,221 lines,
  md5 `5fd0f93cd43ddfc480edf012111de51b` (P11 inventory copy).
- `mac-current/IdentitySecurity.tsx` — 41,566 B, 653 lines,
  md5 `b225647a1072751b40cb3a9e0302fc84` (P11 inventory copy).
- `mac-current/ThreatIntelligence.tsx` — 46,207 B, 987 lines,
  md5 `60d52530039c6fdec2847fb2af98d433` (P11 inventory copy).
- `mac-current/FormalVerification.tsx` — 6,694 B,
  md5 `0cc44597c5a95cf5cf54dec90d66a073` (matches the fresh upload in the
  Formal/Auth checks task).
- `mac-current/Auth.tsx` — 2,489 B, md5 `2d9b8e80d07f444d3bc5478a2f7e61b1`
  (matches fresh uploads).
- `mac-current/App.tsx` — 56,255 B, md5 `adef916267749ad8e05a3359e22f0355`,
  the merged Microsegmentation App. This App does NOT contain the
  session-expiry fix; that fix is VM-only and not landed.
- `mac-current/api.ts`, `types.ts`, `components.tsx` — from the Formal/Auth
  task's fresh Mac copies.

## Fixtures — all real, no invented data

`fixtures/` holds the evidence the mock served. Nothing was fabricated.

- Real P7 graph: `~/workspace/v4-work/p7-exposure-page/verify/graph-response.json`
  (schema 7, scope `saved_inventory_evidence`, inventory `probe-inv`).
  GHSA-8q59-q68h-6hv4 high fixed 5.4; PYSEC-2023-74 medium fixed 6.0;
  component `pkg:pypi/pyyaml@5.3.1`; contract-1 `web-recovery`;
  principal `arn:aws:iam::123456789012:user/deployer`; resource i-web;
  release-artifact-1; scan-1. Edges e1–e6.
- Real correlator response: same dir `correlator-response.json`. GHSA chain
  `["e2","e4","e5","e1"]`, PYSEC chain `["e3","e4","e5","e1"]`, both release level.
- Real impact: `impact-response.json` (GHSA), `impact-pysec.json` (PYSEC),
  `impact-principal.json` (principal, unknown `principal -> contract` leg).
- Real counterfactuals (`counterfactuals.json`): P3 slice-5 `counterfactual()`
  over the real graph. Removing either finding's chain: 2 before, 0 after,
  changed.
- Threat intelligence, all fetched/computed live 2026-12-07:
  - OSV aliases: GHSA → CVE-2020-14343; PYSEC → CVE-2023-32681.
  - KEV catalog v2026.12.04, 1,814 entries: neither advisory CVE listed;
    CVE-2021-44228 listed.
  - EPSS: CVE-2020-14343 0.0624 → page shows `6.24%`;
    CVE-2023-32681 0.02974; CVE-2021-44228 0.99999 → `99.999%`.
  - NVD records fetched for both advisory CVEs (status Modified).
  - ATT&CK T1055.011 from the live bundle: `Extra Window Memory Injection`,
    tactics `privilege-escalation`, `stealth`; platforms Windows.
  - Enrichments built with the real `threat_intel.enrich.enrich_advisory`
    (`ti-enrichments.json`, 6 variants). Status fixture `ti-status.json`:
    kev/epss/nvd fresh, cve_org/attack unknown; row counts are cache rows
    proven by the P6 summaries (kev 1, epss 1, nvd 1, cve_org 0, attack 0);
    ATT&CK pin `e79c7c53d13c08cc21ba3ad77d4f8f49bf64ff07`;
    NVD rate `5 requests / 30 s (unauthenticated; 50 / 30 s with a free API key)`.
- Augmented graph (`graph-augmented.json`, 8 nodes / 7 edges): the real graph
  plus one RECOVERS_VIA edge e8, contract-1 → deployer, and
  `impact-principal-aug.json` (contracts `["contract-1"]`, unknown `[]`).
  Served as a second inventory, `probe-inv-2`, labelled augmented in its
  name. The real inventory is unmodified.
  - Harness bug found and fixed during this task: the first augmented
    attempt used the Exposure verify backend, whose `security_graph.py`
    has `SCHEMA_VERSION = 6`. The Exposure mirror correctly refused it
    (`Unsupported security-graph schema version: 6`). The valid route was
    `probe_rederive.py`, which re-seeds the Exposure probe DB against the
    schema-7 Mac backend and re-derives the graph: schema 7→7, nodes equal,
    edge core/freshness/provenance equal for e1–e6, coverage equal, only
    `as_of` differs. That was a fixture bug, not a page defect.
- Helper tests: the Mac's `service-identity.test.mjs` and
  `threat-intelligence.test.mjs` (4 tests) were run in the wired tree
  against the copied Mac page files in the VM: **4 / 4 passed**. This is not
  a Mac run.

## Harness

- `verify/wired/mock_backend_8022.py` — mock backend on 127.0.0.1:8022.
  Modes: `MOCK_MODE=click` starts authenticated; `MOCK_MODE=login` starts
  unauthenticated. Serves session, owner access, inventories
  (`probe-inv`, `probe-inv-2`), security graphs, impact, TI status and
  enrichments, formal models/check/replay, counterfactuals.
- `verify/wired/check_click.py` — legs `exposure`, `identity`, `threat`,
  `formal`, `auth`, `all`. Chromium (Playwright build), 1440×900.
  Vite on 5195, proxy `/api` → 8022. `npx tsc -b` 0 errors.
- Mock limits, stated honestly:
  - TI refresh POST queues a simulated job (running/progress 50, then
    succeeded/100). No upstream fetch runs. The click test covers
    queue → poll → terminal → status re-read, not the P6 fetchers.
  - The `/impact` endpoint takes no inventory id, so the mock serves the
    principal impact for the inventory whose graph was most recently
    requested (real `impact_for` in both cases: probe.db vs probe-aug.db).
    This is mock state, not page behaviour; the GHSA impact is identical
    in both inventories and needs no switching.
  - Auth accepts only the harness credential `owner@example.com` /
    `correct-password-12`; anything else gets 401 `Invalid email or password`.
  - Formal check serves only `synchronous_restore_failure` steps=4 (the
    probe-verified case); other models/steps 404.
- Servers were stopped after the final run; ports 5195 and 8022 confirmed
  down. Port 8020 belongs to another task's mock and was not touched.

## Per-page results

### Exposure Management — 24 / 24

- 2 findings shown; inventory select has 2 options; Refresh reloads.
- Release metric filters to 2 release findings; Instance metric shows 0 with
  the empty text; Clear filters restores 2; Stale metric shows 1 (PYSEC);
  Projected metric opens the Coverage tab.
- Search `PYSEC` narrows to 1; Level=instance shows 0; Level=any restores 2.
- Graph tab renders the subgraph; a graph node click selects the GHSA node
  in the graph; switching back to Findings shows the GHSA inspector.
- Row click opens the inspector with impact buckets and the
  DefensivePreview button (owner). Preview POSTs the finding's chain edges
  and reports `2 before · 0 after · Exposure comparison changed` — the real
  counterfactual, not an invented number. Clear selection empties the
  inspector.
- No console/page errors. Screenshot `click-exposure-inspector.png` read
  back: inspector, unknown legs, Preview button and the 2→0 status line are
  all visible.

### Identity Security — 20 / 20

- 1 principal on the real graph; inventory select has 2 options; Refresh
  reloads. Principals and Contracts metrics show the principals tab.
- Stale metric shows 0 (no stale edge in the principal chain); Clear filters
  restores 1; Projected metric opens Coverage.
- Row click opens the deployer inspector: no recovery contract, and the
  impact section shows the unknown `principal -> contract` leg — honest,
  because the real graph has no RECOVERS_VIA edge. Clear selection empties
  the inspector.
- Services tab shows the honest empty state (`No service identities in this
  inventory`): neither the real nor the augmented graph contains a
  SERVICE_IDENTITY node, so only the empty state could be tested. The
  collector attributes and the Mac helper test cover source formatting, but
  no real service-identity graph fixture was built. Record this limit.
- Graph node click selects the node; the inspector appears after switching
  back to Principals.
- Augmented inventory: inspector shows the `web-recovery` contract, the
  protected resource i-web, and the impact now names contract-1 with no
  unknown leg. Screenshot `click-identity-augmented.png` written.
- No console/page errors.

### Threat Intelligence — 26 / 26

- 2 advisories; Refresh reloads. Sources/Stale/Unknown metrics stay on the
  Advisories tab; Source status metric opens the status tab.
- Status table lists all 5 sources with the real versions, row counts,
  fetched-at times and freshness; ATT&CK pin shown truncated to 21 chars +
  ellipsis (`e79c7c53d13c08cc21ba3…`, `safeShort` slices `length - 1`).
  Screenshot `click-threat-status.png` read back.
- GHSA row loads CVE-2020-14343 enrichment: KEV `Not in the catalog` (real
  catalog: not listed), EPSS `6.24%`, NVD CVSS base score shown.
- CVE lookup CVE-2021-44228: KEV `Listed`, EPSS `99.999%`. Invalid CVE id
  shows the validation error. Unknown CVE-1999-9999 shows the unknown
  blocks with the real reason strings and no invented score.
- Invalid technique id shows the validation error. Attaching T1055.011
  shows the real name (`Extra Window Memory Injection`) and the real
  tactics (`privilege-escalation`, `stealth` — the live bundle value, not
  the P6 fixture's `defense-evasion`). Remove drops the technique again.
- Owner refresh button enabled; refresh queues job `job-0001`, reaches
  `Succeeded` after polling, 100%.
- No console/page errors. Screenshot `click-threat-ghsa.png` written.

### Formal Verification — 8 / 8

- Model select has 75 models + placeholder (42 analytical + 33 extended).
- Selecting `synchronous_restore_failure` sets steps to 3; filling 4 and
  verifying shows scope `finite reference model` and the possible validation
  holding. Lasso replay verifies; failure replay verifies.
- No console/page errors. Screenshot `click-formal.png` written.

### Auth — 5 / 5

- Starting signed in, Sign out returns to the Sign in form.
- Focusable walk reaches the 3 form controls (email, password, Sign in).
- Wrong password shows the error and stays signed out; the 401 it produces
  is the mechanism of that path and is allowed in the error check.
- Correct password signs in and loads the workspace.
- No console/page errors besides the expected 401.

## Behaviour differences as shipped (Mac copies vs VM-verified copies)

These were tested as shipped and are recorded, not fixed:

1. **Exposure — DefensivePreview.** The Mac file adds a `DefensivePreview`
   that POSTs the slice-5 counterfactual endpoint with the finding's chain
   edge ids. It renders only for the owner and only when the finding has
   chain edges. Clicked here: 2 before, 0 after, changed — the real
   counterfactual.
2. **Identity — Services tab.** The Mac file adds a Services tab for
   SERVICE_IDENTITY nodes (columns Service, Program, Account, Group,
   Observed state, Source, Inventory collected). On the available graph it
   is honestly empty; no SERVICE_IDENTITY node exists to populate it.
3. **Threat Intelligence — stale/unknown counting and KEV label.** The Mac
   file counts a block unknown when its freshness is unknown even if the
   block is present, and distinguishes KEV `Membership unknown` from
   `Not in the catalog`. Verified live here: GHSA shows `Not in the catalog`
   (known false), and the status panel shows 3 fresh / 0 stale / 2 unknown
   with cve_org and attack unknown.
4. **Graph node click does not visibly open the inspector.** On Exposure
   and Identity, clicking a graph node selects the node and sets the
   selected finding, but the inspector component renders only on the
   Findings / Principals tab. The inspector appears after switching back
   to that tab. This is not a dead control, but the inventory wording
   "graph node click (opens inspector)" is imprecise as shipped.
5. **Threat metrics that only switch tabs.** Sources with data, Stale
   blocks and Unknown blocks all set the tab to Advisories; on Advisories
   they look like no-ops. They do what they claim (select the tab), but
   they do not filter. Recorded, not a failure.
6. **Auth inputs carry no id, name, placeholder or aria-label** — only
   `type` distinguishes email from password. The Tab walk originally
   collapsed both inputs into one key and reported 1 focusable; that was a
   harness bug, fixed by keying on `type` as well. The page itself is
   reachable by keyboard (3 focusables).

## Harness bugs found and fixed during this task (not page defects)

- Metric selectors used `has_text`, which matched both the Release metric's
  subtitle and the Instance metric; fixed to `title` selectors.
- Tabs are `role="tab"`, not `role="button"`; fixed all tab clicks.
- Coverage assertion used raw `&` in `page.content()`; the HTML encodes it
  as `&amp;`; fixed to a visible-text locator.
- The Identity Stale metric selector was the Exposure title after a global
  replace; fixed to `Show principals whose evidence includes a stale edge`.
- `principal -> contract` is HTML-escaped in `page.content()`; the unknown-leg
  assertions now use rendered text (`get_by_text` / `inner_text`).
- The ATT&CK pin assertion used 24 chars; `safeShort(value, 22)` renders 21
  chars + ellipsis; fixed to 21.
- Formal replay buttons are named `Replay liveness trace` /
  `Replay failure trace`, not `Replay trace`; fixed.
- The Tab-walk key ignored `type`, so the two Auth inputs collided; fixed.
- The first full run collapsed the walk counts on the 5 s poll; the walk
  now tolerates focus loss (10 dull steps to end).

## Files

- Note: `~/workspace/v4-work/p11-live-click-p7-rest/p11-live-click-p7-rest-note.md`
  (this file).
- Check script: `~/workspace/v4-work/p11-live-click-p7-rest/verify/wired/check_click.py`
- Mock: `~/workspace/v4-work/p11-live-click-p7-rest/verify/wired/mock_backend_8022.py`
- Fixtures: `~/workspace/v4-work/p11-live-click-p7-rest/fixtures/`
  (14 JSON files: graph, re-derived, augmented, correlator, impacts ×4,
  counterfactuals, TI enrichments, TI status).
- Probes: `~/workspace/v4-work/p11-live-click-p7-rest/probe_fixtures.py`,
  `probe_impact_pysec.py`, `probe_rederive.py`
  (`probe_augmented.py` / `probe_augmented_v7.py` are superseded — the
  first produced a schema-6 graph, the second ran against a probe DB
  missing `inventories.collector_kind`).
- Screenshots: `verify/wired/click-exposure-inspector.png`,
  `click-identity-augmented.png`, `click-threat-ghsa.png`,
  `click-threat-status.png`, `click-formal.png`. The exposure inspector and
  threat status screenshots were read back; the others were written by the
  passing run.

## What this does not establish

- The Mac files were byte-copied by the P11 inventory, not freshly uploaded
  in this task (Mac offline). A fresh Mac read could differ if the Mac
  changed after the inventory copy.
- The mock backend is not the Mac backend. It serves real computed
  fixtures, but the TI refresh job is simulated and the principal impact
  is keyed to mock state (last graph inventory requested).
- The Services tab was tested only in its empty state.
- The session-expiry fix is not in the App tested here; it is VM-only.
