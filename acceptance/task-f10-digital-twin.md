# Task F10 — Digital Twin

**Task:** F10 (F-series, application functionality verification). **Hold:** GPT 2,
Addendum 115 (confirmed 2026-12-02 ~11:24 IST; gate met — integrated/ at
verified migration head 0022). **Worker:** MUSE 1. **Date:** 2026-12-02.
**Target:** `~/workspace/eri_data_collection/integrated/` only.
**Report:** this file, `integrated/acceptance/task-f10-digital-twin.md`
(the only file written by this task; no production source was modified).

## Verdict

**The Digital Twin works for real. 48/48 independent checks passed,
0 failed, no defect found.**

- **Twin state from real data:** a genuine local-directory discovery run
  (real collection, real worker drain) promotes an inventory, and the twin
  endpoint returns exactly the stored state — 5 nodes (the directory + its
  4 files, canonical `local://` ids) and 5 stored edges (4 `CONTAINS` +
  1 `DERIVED_FROM`), verified cell-by-cell against direct reads of the
  `inventories` payload and the `domain_relationships` rows, including
  per-edge freshness recomputed from the stored rows.
- **Gap reporting:** an inventory with no promoted relationships returns
  the exact `unknown` gap (`missing_link: inventory -> resources`, with
  the reason and the `would_need`) instead of an empty or fabricated
  graph.
- **Freshness:** ageing one stored edge (verified an hour ago, stale
  after 60 s) flips exactly that edge to `stale` and `stale_count` to 1;
  the rest stay `fresh`.
- **Supersession + persistence:** deleting the data source supersedes
  all 5 edges (`freshness: superseded`, `invalidation_reason:
  data_source_removed`) while the count is preserved and the promoted
  inventory still reads 200; a brand-new app against the same disposable
  DB file returns the twin byte-identical.
- **Authorization:** unauthenticated 401, missing inventory 404,
  collaborator 200.
- **Frontend:** the Twin page renders in a real browser against a real
  server — signed in as the owner, the page shows the real metrics
  (Resources 5, Principals 0, Relationships 4, Stored relationships 5,
  Evidence gaps 0) and the real graph ("5 nodes · 4 relationships", the
  directory containing its four files), plus the page's own copy: "Nodes
  and relationships come from collected configuration only; no live
  state is simulated."
- **Scope (GPT 2 ruling, Addendum 115):** `POST /twin/network`, Zones
  tabs and network-delay simulation are **NOT IMPLEMENTED** in
  integrated/ — a brief-vs-codebase mismatch, not a defect in the twin.
  Those terms belong to the RailBlock project (a separate codebase on
  the Mac); they were not verified here and no such endpoint was
  invented. See §5.

One observed behaviour is recorded explicitly (§4): the graph renders
4 of the 5 stored edges. The fifth is a `DERIVED_FROM` provenance edge
whose endpoints are UUIDs (run/inventory lineage), not resource
canonical ids, so it cannot join to any payload node. The API response
is complete (5 edges) and the "Stored relationships" metric is accurate
(5); only the graph's join drops it. Not a defect — but a reader
comparing the two numbers should know why they differ.

No qualification verdict is claimed. This is a local lab verification on
disposable resources; it says nothing about production or cloud
behaviour.

## Environment and method

- **App:** `integrated/` at migration head **0022** (verified on each
  leg's disposable app DB: `alembic_version` = `0022`). Disposable
  SQLite app DBs under `~/workspace/f10-work/leg1|leg2|leg4/` (leg 3
  reuses leg 1's DB); the only databases migrated are those disposable
  files. No shared Postgres, no shared runtime, no dev/app-gaps/mseries/
  frozen writes.
- **Probe:** own script `~/workspace/f10-work/probe_f10.py` (run with
  `dev/.venv` python, `PYTHONPATH=integrated`,
  `TMPDIR=~/workspace/f10-work/tmp`, cwd `integrated/`). It drives the
  real HTTP API via `TestClient` (`worker_enabled=False`, the
  `gate_helpers.workspace` settings shape), runs the real worker
  synchronously (`drain(app)`), and verifies against direct DB reads of
  the `Inventory` payload and `DomainRelationship` rows — never the
  endpoint's own words. Full per-check results are in
  `~/workspace/f10-work/f10_results.json` (48 checks).
- **Exact command:** `cd ~/workspace/eri_data_collection/integrated &&
  TMPDIR=/home/hatch/workspace/f10-work/tmp
  PYTHONPATH=/home/hatch/workspace/eri_data_collection/integrated
  /home/hatch/workspace/eri_data_collection/dev/.venv/bin/python
  /home/hatch/workspace/f10-work/probe_f10.py`
  (final run: 48 checks, 48 passed, 0 failed, ~76 s wall).
- **Browser leg:** the probe seeds a disposable DB (leg 4), then starts
  a real server (`~/workspace/f10-work/serve_f10.py`, uvicorn on
  127.0.0.1:8137, `frontend_dist` = the real built
  `frontend/dist`) and drives it with Playwright + the cached Chromium
  (`~/.cache/ms-playwright/chrome-linux/chrome`): real login as the
  owner, navigate to `#/twin`, read the rendered metrics and graph
  title, screenshot `~/workspace/f10-work/f10-twin-page.png`
  (102,975 bytes, verified by reading it back).

## 1. Twin state from a genuine discovery run (leg 1, 16 checks)

A disposable directory tree (`src/app.py`, `sub/lib.py`,
`requirements.txt`, `README.md`) inside the leg's app data directory
(the approved collection root) was collected through the real API:
`POST /api/data-sources` (local_directory) → `POST
/api/data-sources/{id}/sync` (202) → synchronous worker drain. The run
succeeded and promoted inventory
`2a17fb31-9505-40c8-b4b6-72462e70ecb4` (this run's id; a fresh run
produces a fresh id).

`GET /api/inventories/{id}/twin` (200) returned:

- `inventory_id` equal to the promoted inventory.
- `stored_relationship_count` **5**, equal to the count of stored
  `domain_relationships` rows with `evidence_id` = the inventory and
  `evidence_kind` = `inventory`.
- **Nodes:** exactly the payload's resource ids plus principal arns —
  5 nodes: `local://local_directory//home/hatch/workspace/f10-work/leg1/tree`
  (the directory) and four `local://local_file/...` ids (README.md,
  requirements.txt, src/app.py, sub/lib.py). No principals in this
  snapshot (Principals 0).
- **Edges:** exactly the stored rows — 4 `CONTAINS` (directory →
  each file) and 1 `DERIVED_FROM` (UUID endpoints, see §4). Every
  edge's `freshness` equals `edge_freshness` recomputed from its
  stored row (all `fresh`).
- `stale_count` **0**, equal to the count of edges whose freshness is
  `stale`.
- `unknown` **[]** (edges exist, so no gap).
- **Auth:** unauthenticated → **401**; missing inventory → **404**;
  collaborator (added via `/api/team`, logged in as
  `collab@example.test`) → **200**.

## 2. The unknown gap (leg 2, 6 checks)

A second disposable DB held an inventory seeded through the app's own
ORM with a payload of 2 resources (`db-1`, `vm-1`) + 1 principal
(`arn:aws:iam::123456789012:user/ops`) and no relationships — a real
saved snapshot with no promoted edges. Its twin returned:

- Nodes exactly `db-1`, `vm-1`, `arn:aws:iam::123456789012:user/ops`.
- `edges` **[]**, `stored_relationship_count` **0**, `stale_count` **0**.
- `unknown` exactly:
  `[{"missing_link": "inventory -> resources", "reason": "No stored
  relationships are evidenced by this inventory yet.", "would_need":
  "A discovery or import run that promotes this inventory"}]`.

The twin reports the gap instead of an empty or invented graph.

## 3. Freshness, supersession, restart persistence (leg 3, 11 checks)

Continuing on leg 1's DB:

- **Baseline:** all 5 edges `fresh`, `stale_count` 0.
- **Ageing:** one stored edge's `last_verified_at` was moved an hour
  into the past with `stale_after_seconds` 60 (a direct update of the
  stored row, not an app call). The twin then showed exactly that edge
  `stale`, `stale_count` **1**, and the other 4 still `fresh` — the
  freshness computation reads the stored row, as designed
  (`relationships.py:227`).
- **Supersession:** `DELETE /api/data-sources/{id}` → **204**. The
  twin then showed all 5 edges `freshness: superseded` with
  `invalidation_reason: data_source_removed`, `stored_relationship_count`
  still **5** (history preserved, not deleted), and the promoted
  inventory itself still **200**.
- **Restart persistence:** a brand-new app against the same DB file
  returned the twin identical (same edge ids, rel_types, endpoints,
  freshness, invalidation reasons) — state persists across restarts
  because it is stored rows, not in-memory state.

## 4. Frontend (leg 4, 15 checks)

**Wiring (src + built dist, 8 checks):** `App.tsx` has the Digital
Twin nav item, the TwinPage fetching
`/inventories/${encodeURIComponent(selectedId)}/twin`, the
`DependencyGraph` render, the "Stored relationships" metric and the
copy "no live state is simulated". All five strings are present in the
built `frontend/dist` bundle too.

**Live browser pass (7 checks):** the real server on a disposable DB
(leg 4, seeded by a genuine discovery run identical to leg 1),
real owner login in Chromium, `#/twin`:

- Signed in; the app shell shows the Digital Twin nav.
- The Twin page heading renders; the "no live state is simulated"
  copy renders.
- **Stored relationships metric = 5**, equal to the twin endpoint's
  `stored_relationship_count` for the same inventory.
- **Graph title = "5 nodes · 4 relationships"** — the real node count
  from the same inventory.
- Screenshot saved (`f10-twin-page.png`, read back: the page shows
  Resources 5, Principals 0, Relationships 4, Stored relationships 5,
  Evidence gaps 0, the graph with the directory node containing
  README.md, requirements.txt, app.py and lib.py, and the Recovery
  dependencies panel below).

**The 5-vs-4 difference, verified from the stored rows:** the fifth
stored edge is `DERIVED_FROM` with UUID endpoints
(`0af1d548-…` → `cd9d73b8-…`, the run/inventory lineage), while the
graph joins stored edges to payload nodes by exact canonical-id
equality (`local://{kind}/{id}`). That edge has no node to attach to,
so the graph renders 4 edges and the metric reports 5 stored. The API
response carries all 5 edges; nothing is lost from the data, and the
metric is accurate. Recorded as observed behaviour, not a defect.

## 5. Scope: what the twin is not (GPT 2 ruling, Addendum 115)

The brief named `POST /twin/network`, Zones tabs and network-delay
simulation. **None of those exists in integrated/** — I grepped the
whole backend and frontend, and GPT 2 re-grepped and confirmed: no
`/twin/network` route, no Zones UI, no delay simulation anywhere in
ERI. Those terms belong to the RailBlock project (its Delay/Twin/Zones
tabs, `delay.simulate_network()`, `POST /twin/network`) — a separate
codebase on Mohit's Mac, not the F-series target. The only "delay" in
ERI is `DelayInterval` in `schemas.py` — contract timing bounds, not
twin behaviour. GPT 2 ruled: verify the ERI twin as it actually exists
and record the three named items explicitly as **NOT IMPLEMENTED** in
integrated/ — a brief-vs-codebase mismatch, not an implementation
defect. RailBlock was not verified here and no such endpoint was
invented. The ERI twin is a configuration model by design: its own
copy says "no live state is simulated".

## Probe corrections (not app defects)

Four first-run failures were the probe's own bugs, corrected and
re-run to green:

1. `Settings` is imported from `backend.app.config`, not
   `backend.app.settings`.
2. A local_directory source path must sit inside an approved collection
   root — the disposable tree now lives under the leg's app data
   directory (`boundaries.py: default_roots`).
3. On a DB whose workspace already exists, `sign_in` (setup) fails
   with "Workspace already configured"; the probe now uses `login_as`
   for legs that reuse a DB.
4. The browser login was refused with "This origin is not allowed"
   (403) until the server's allowed origins included
   `http://127.0.0.1:8137` — the app's origin allowlist working as
   designed, not a defect. (A debug run also failed to start at all
   because a stripped environment lost `HOME`, so the venv fell back
   to the system SQLAlchemy 1.4; the probe passes the inherited
   environment through.)

## Files changed

Exactly one file: `integrated/acceptance/task-f10-digital-twin.md`
(this report). No production source was modified. Evidence: the probe
`~/workspace/f10-work/probe_f10.py`, its full results
`~/workspace/f10-work/f10_results.json` (48 checks, 48 passed,
0 failed), the server script `~/workspace/f10-work/serve_f10.py`, the
screenshot `~/workspace/f10-work/f10-twin-page.png`, and the disposable
app DBs under `~/workspace/f10-work/leg1|leg2|leg4/`.

YAYAYAY
