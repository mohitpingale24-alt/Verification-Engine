# Task U02 — Digital Twin, Software Releases, Dependencies

**Worker:** MUSE 1. **Hold:** GPT 2, Addendum 137 (confirmed 2026-12-02 ~15:33 IST,
two rulings, see §1). **Target:** `integrated/` at migration head **0022**
(`0022_gaps_search_indexes.py` last, 37 tables), including the F01 and F07B fixes.
**Status: VERIFICATION COMPLETE, ONE GENUINE DEFECT FOUND (D1).** Awaiting GPT 2's
independent verification verdict; the task closes only on that verdict. Nothing
has been sent to the main chat.

## Verdict summary

- **146/146 checks passed, 0 failed** — API legs 96, browser legs 50.
  Leg A (Twin) 30, Leg B (Releases) 41, Leg C (Dependencies) 33, Leg D
  (RecoveryDependencies + Impact) 27, Leg E (Roles + States) 12, Leg F
  (Preserved corrections) 3. Plus the pinned regression suites: **101 passed,
  0 failed** in 268.79 s (see §8).
- **ONE genuine defect — D1 (Dependencies empty state).** When a non-search
  filter yields zero rows, the Dependencies page shows "No components recorded /
  Run an SBOM scan…" even though components ARE recorded. The filter itself
  works (0 rows is the correct result); only the empty-state copy/guidance is
  wrong. Same class as the empty-state half of U03's D1, but a different page
  and a different mechanism (filter present, empty-state variant keyed on the
  search query only). See §5. No fix was applied unilaterally; a coordinated
  fix task is requested (expected: U02B) with a re-run of the Dependencies
  empty-state checks after the fix.
- **One observation, not a defect (O1):** the Twin page never surfaces edge
  staleness — the API reports `stale_count: 1` for an aged edge and the string
  "stale" appears nowhere on the Twin page (metrics are Resources / Principals /
  Relationships / Stored relationships / Evidence gaps only). The TwinPage
  merges stored edges as only `{source, target, kind}`, dropping freshness.
  Recorded as observed behaviour.
- **Stored vs rendered, confirmed:** the twin API returns 5 stored edges; the
  graph renders 4. The DERIVED_FROM provenance edge has UUID endpoints that
  cannot join to any payload node by exact canonical-id equality, so the
  graph's join drops it. The API response is complete (5 edges) and the
  "Stored relationships 5" metric is accurate. Same 5-vs-4 observation as
  F10, re-confirmed live here.

## 1. Hold and method

Hold requested 2026-12-02 (submission `3e8d70f8`) with the code read + method
(legs A–F) and two rulings asked. GPT 2 confirmed the hold as Addendum 137
with both rulings:

- **§4 (revised proposal, confirmed):** obtain Grype — O05 proved it obtainable
  (0.122.1, DB v6.1.10, 96 matches, 37 blocking) — run a real live scan of the
  runtime and provision the real report as the advisory store, honestly
  labelled and digest-bound. If Grype can't be obtained, fall back to the
  O01-style fixture store (matches []) and record the populated graph as
  NOT VERIFIABLE. The OSV-assembled store stays rejected (misattributed
  provenance). The live scan's blocking findings may land the lab exercise
  rejected or inconclusive; that is fine — U02 verifies the graph, not the
  exercise outcome. Verify the populated graph if the real findings populate
  it; if they don't, record that honestly.
- **§5 (confirmed):** no copy into the tree. Evidence stays under
  `~/workspace/u02-work/` with exact-path references in this report; the
  one-file scope stands (rule 19 satisfied by durable retention + exact
  references).
- One correction from GPT 2: the twin route is `main.py:1929`, not `:1913`
  (the F10-era line, shifted since). Used `:1929` throughout.

Method: disposable SQLite databases (legs A–E share one seeded DB, legE; an
empty-state DB, legE-empty); real uvicorn servers (legE on 127.0.0.1:8138,
legE-empty on 8139) with the real `integrated/frontend/dist`; real Chromium
139.0.7258.5 via Playwright (`--no-sandbox`); viewports 1280x900 and 390x844;
console and network captured on every visit; exact commands/counts/failures/
limitations recorded. No Mac deployment. No production source modified — this
report is the only file written into the tree.

## 2. Advisory store — real Grype scan (per Addendum 137 §4)

Grype 0.122.1 (reused from `~/workspace/o05-work/tools/grype`), DB v6.1.10,
built 2026-12-02T06:27:14Z (fresh, < 1 day old — passes the lab's non-control
age check). **Trap avoided:** the in-tree CycloneDX files under
`integrated/evidence/mac-20261130/native-scans/` list the Mac's runtime
(cpython 3.12.10, sqlite 3.49.1) — scanning them would assess the wrong
versions. A fresh CycloneDX 1.7 SBOM was generated from THIS host's real
versions (`platform.python_version()` = 3.12.3, `sqlite3.sqlite_version` =
3.45.1), same shape as the in-tree file, metadata.component.version = the
release-2.0 digest `0a466f1ce6788ddeb55d77afb54736c02a56356848aecdb8ce4e00b58a748e6c`,
then `grype sbom:<cdx> -o json`.

- **Fresh live scan: 96 matches** (48 medium, 33 high, 9 low, 4 critical,
  2 negligible), installed versions exactly cpython 3.12.3 + sqlite 3.45.1.
  Report sha256 `fc31cdde06a751b597db4a057c6c6f626b0d3c6f0104016e32baaf8f0d097297`.
- Advisory store at `~/workspace/u02-work/advisory-store/`: `<2.0 digest>.grype.json`
  = the live report bytes; `index.json` keyed by the 2.0 digest `7dd527013d66…`
  with `{report_sha256: fc31cdde…, covered_components: [cpython, sqlite],
  db_version: "v6.1.10", db_built_at: "2026-12-02T06:27:14Z",
  runtime_versions: {cpython: "3.12.3", sqlite: "3.45.1"}}`. NO
  `qualification_control` — the honest live path (blocking=true returns the
  advisory). All servers/probes ran with
  `CSX_APPROVED_ADVISORY_DIR=/home/hatch/workspace/u02-work/advisory-store`.
- A first scan of the Mac-version CDX (82 matches for 3.12.10/3.49.1) exists at
  `~/workspace/u02-work/grype/u02-2.0.grype.json` — **superseded, do not use**.

## 3. Leg A — Digital Twin (30 checks: API 19, browser 11)

### 3.1 API (leg A-twin, 19/19)
Twin endpoint `GET /api/inventories/{record_id}/twin` (main.py:1929) verified
against direct DB reads on a disposable SQLite DB: discovery run over a
4-file tree inside the leg root (local_directory source) → sync + worker drain
→ run `succeeded`; twin 200; **5 nodes** (directory + 4 files, ids
`local://local_directory/…`, `local://local_file/…`), **stored_relationship_count
5 == stored DB rows**, node id set == payload resources+principals extracted
independently, edge (rel_type, source, target) set == stored rows exactly,
every edge freshness == `edge_freshness(row)` recomputed, kinds CONTAINS +
DERIVED_FROM, stale_count 0, unknown == []; auth: unauth 401, missing
inventory 404, collaborator 200, reviewer 200. Gap inventory (ORM-seeded,
2 resources + 1 dict principal; string principals are skipped by the twin
handler's `isinstance(p, dict)` filter): nodes == the 3 payload ids, edges [],
stored count 0, unknown == the exact single gap entry ("No stored
relationships are evidenced by this inventory yet."). Freshness: aged one
stored edge (last_verified_at = now−3600, stale_after_seconds = 60) → that
edge "stale", stale_count 1, others fresh; DELETE data source → 204, stored
count unchanged (5, history preserved), ALL edges "superseded" with
invalidation_reason "data_source_removed", inventory GET still 200;
**restart** (brand-new app, same DB file) → twin edge list identical.

### 3.2 Browser (leg A-browser, 11/11)
Real server (8138) + real Chromium, owner login. Twin metrics == API counts;
graph title **"5 nodes · 4 relationships"** with 4 rendered
`line.ds-graph-edge` vs 5 stored (DERIVED_FROM drops — see §0); node click →
inspector panel (label, kind, detail, "Node ID"); node-list link selects;
keyboard Enter selects; zoom 100% → 120% → 80% → reset 100%; drag pan changes
svg transform translate(0,0) → (60,40); snapshot switch to the gap inventory
→ "3 nodes · 0 relationships", metrics Resources 2 / Principals 1 / Stored 0.
**Observation O1 confirmed live:** API stale_count 1 for the aged edge, and
the string "stale" appears nowhere on the Twin page — no staleness indicator
exists in the Twin UI (the TwinPage merges stored edges as only
`{source, target, kind}`).

## 4. Leg B — Software Releases (41 checks: API 21 + advisory 9, browser 11)

### 4.1 API (legs B-releases 21 + B2-releases-advisory 9, 30/30)
`GET /api/lab/releases` (main.py:1698) verified against the release files and
pins: versions 1.0/2.0/3.0 + Dockerfile read from
`backend/app/lab/releases/payments-*.py`; pins from
`backend/app/lab/trust/payments-v1.json`. Live computation: 1.0 pin
`99b88cd76e64…` == observed (**verified**), 2.0 pin `7dd527013d66…` == observed
(**verified**), 3.0 pin `5af9912c1c03…` vs observed `8cbeb3c47503…` — MISMATCH →
integrity **'failed'** (the deliberately-failing fixture, pre-existing in all
trees per O04). Schemas: 1.0 → [1], 2.0 → [2], 3.0 → [2]. Manifest SHA-256
matches `manifest_digest()`; advisory_status 'unknown' without the store.
**With the real advisory store:** advisory_status 'recorded', 2.0 findings
== 96 == the Grype report's matches, sample findings match the report
exactly, `collected_at` serialises as `2026-12-02T06:27:14+00:00` (same
instant as the index's `…Z` — representation only). Rebuild: POST
`/lab/releases/2.0/rebuild` → 202 → row "unsupported" (no Docker in this
VM); approve → 409 "No succeeded rebuild exists for this release to
approve"; reject (with reason) → 409 (same); collaborator rebuild/approve/
reject all 403 ("Only the workspace owner can perform this action") with no
row created; traversal version (`..%2F..%2Fetc`) → 405 (Starlette decodes
%2F → path mismatch); NUL version (`2.0%00`) → 422 "Invalid lab release
version".

### 4.2 Browser (leg B-browser, 11/11)
Releases table == API (3 rows; integrity Verified/Verified/Failed; 2.0
findings 96; "Advisory coverage: recorded"; manifest SHA in the footer). Row
click → "Rebuilds · 2.0" panel with digests + the unsupported row. Owner
rebuild → "Rebuild queued for 2.0" notice + row count 1→2. Approve → 409
banner "No succeeded rebuild exists…". Reject modal → empty reason shows the
client error "Enter a reason for rejecting the rebuilt artifact."; with a
reason → 409. Collaborator: rebuild/approve denied with the owner-only error
banner, no row created. Reviewer: read-only banner + all action buttons
disabled.

## 5. Leg C — Dependencies (33 checks: API 23, browser 10) — DEFECT D1

### 5.1 API (leg C-deps, 23/23)
Online SBOM scan (live OSV) completed with 2 components (requests 2.31.0,
flask 2.0.0) + 10 findings (requests 6, flask 4). Search / ecosystem / stale
filters and pagination (limit/cursor/has_more) verified against direct DB
reads. Re-derive → 2 components, 12 edges (component row IDs change after
re-derive — expected, recorded). Flag-stale (requests) → 6 AFFECTS edges
invalidated, canonical id `pkg:pypi/requests@2.31.0`, dependent assessments
flagged. Collaborator: create scan / re-derive / flag-stale all 403; reviewer
reads 200.

### 5.2 Browser (leg C-browser, 10/10) — DEFECT D1
Dependencies table == API (requests stale badge, flask current). Search
narrows; ecosystem PyPI shows both; stale-only shows exactly requests;
pagination present. Owner re-derive → "Re-derived 2 components and 12
dependency edges…" notice. Owner flag-stale (flask) → notice with the
invalidated count + button flips to "Flagged stale". Collaborator re-derive
denied with the owner-only banner; reviewer buttons disabled.

**DEFECT D1 — Dependencies empty state is misleading when a non-search
filter yields zero rows.** Live proof (check CB4): ecosystem filter set to
**npm** (no search text) → 0 rows is the correct result (both recorded
components are PyPI) but the page shows **"No components recorded" /
"Run an SBOM scan from a data source to record components and their advisory
findings."** — claiming nothing is recorded when 2 components ARE recorded.
Control (CB4b): a non-matching SEARCH ("zzzz-no-such-component") correctly
shows **"No matching components" / "Try a different search or filter."** —
proving the variant selection ignores `ecosystem`/`staleOnly`.

Mechanism (`frontend/src/Dependencies.tsx:41`): the empty-state ternary keys
off the search `query` only —
`!page.items.length && !query ? <Empty title="No components recorded" … />
: !page.items.length ? <Empty title="No matching components" … /> : …` —
while `ecosystem` (:10) and `staleOnly` (:11) are independent state. The
DataTable's own `emptyTitle` (:52) is also "No components recorded". The same
misleading state appears with "Stale only" when nothing is stale. The filter
itself is NOT broken — only the empty-state copy/guidance is wrong (U-rules 7
and 9). The other two U02 pages are not affected (Releases and Twin have no
filters). **Requested:** a coordinated fix task (expected: U02B) — show the
"No matching components" variant whenever any filter is active (search,
ecosystem, or stale-only) — plus a re-run of the Dependencies empty-state
checks (CB4 and the stale-only variant) after the fix, verified by GPT 2
before U02 closes. No fix was applied here.

## 6. Leg D — RecoveryDependencies + Impact (27 checks: API 22, browser 5)

### 6.1 API (leg D-lab-impact, 22/22)
With the real advisory store: manifest approved first via
`POST /api/lab/manifest/approve`, then a local_lab exercise (data_deletion,
sqlite adapter) → saved LabRun with `advisory_observations` keyed by the 2.0
digest (inside `result.report.runs[i].software_selection`, NOT the result
root), 96 findings, blocking true, `advisory_status`
'available_for_some_releases', 6 pairs, the 2.0 pairs' decision 'rejected'
with `vulnerability_policy` 'failed', selected None, run status 'verified'.
The lab exercise is therefore rejected/inconclusive on the real findings —
per Addendum 137 §4 that is fine; U02 verifies the graph, not the exercise
outcome. `GET /api/impact` (main.py:1915 — **no frontend control calls it**;
grepped all of frontend/src, zero hits): directory RESOURCE → its stored
edges (CONTAINS + COLLECTED_FROM); depth=2 → 422 "Impact queries are
single-hop only; depth must be 1"; unknown entity → 200 with edges [] +
non-empty unknown legs (no 500); component impact after flag-stale still
reports the 6 invalidated edges, labelled by computed freshness;
`include_stale=true` returns the IDENTICAL result (design B6:
stale/invalidated edges are ALWAYS reported, labelled; `include_stale` is
retained for compatibility and no longer filters anything).

### 6.2 Browser (leg D-browser, 5/5)
RecoveryDependencies on the Twin page: the exercise select lists the saved
run; the advisory select has **exactly 96 options**; the populated graph
renders advisory → component (cpython/sqlite) → "Payments 2.0" → "Run 1 ·
{point}" nodes with 'affects' / 'used by' / decision edges; release-node
click shows the detail line. The populated graph is verified against the real
Grype findings, per Addendum 137 §4.

## 7. Leg E — Permissions, states, console (12 checks: roles 7, states 5)

### 7.1 Roles (leg E-roles, 7/7)
Owner: rebuild/approve/re-derive/flag-stale all work (see legs B/C).
Collaborator: rebuild/approve/re-derive denied with the "Only the workspace
owner can perform this action" error banner and no row created; flag-stale
403 via API. Reviewer: read-only banner ("Read-only reviewer access. You can
inspect and download saved evidence. Shared changes and new jobs are not
permitted.") + all action buttons disabled on both pages. Reads allow for
owner/collaborator/reviewer on twin, releases, components, lab runs and impact
(ROLE_PERMISSION_MATRIX.md §§5.4, 7.5, 12.8, 14.7–14.9).

### 7.2 States (leg E-states, 5/5)
ES1 loading: with the inventory fetch throttled via CDP
`Network.emulateNetworkConditions`, the Twin page shows the Spinner
("Loading inventory model") before the graph appears. ES2 error: aborting
the inventory fetch → error banner with retry. ES3 mobile (390x844): the
twin renders the graph fit-to-width, title "5 nodes · 4 relationships".
ES4 mobile: no horizontal overflow (overflow = 0px). ES5 empty: a fresh
workspace shows "No inventory to model".

### 7.3 Browser hygiene
Full run (legs A–E): console errors 5 = 2× 409 (owner approve + reject —
EXPECTED, recorded separately) + 3× 403 (collaborator rebuild/approve/
re-derive — EXPECTED); page errors 0; bad responses 5 = the same 2× 409 +
3× 403; failed requests 1 = `net::ERR_ABORTED` on
`GET /api/lab/runs/249f154c-…` — the RecoveryDependencies effect's own
AbortController cancelling a superseded fetch on unmount/selection change
(intentional, explained, not a failure). States leg re-run: console errors
1 + failed requests 2 = the ES2 abort test's own aborted fetches
(`net::ERR_FAILED` on `/api/inventories/gap-inv-1`) + one more
RecoveryDependencies abort. **Zero unexplained console errors, zero failed
requests, zero HTTP 500s.**

## 8. Leg F — Preserved corrections (3 checks + regressions)

- **F-code (2/2):** the F01 retry fix is present in source
  (`gaps_retry.py:287-288` — `reserve_job_admission(db)` + duplicate re-check
  under the lock) and the F07B sync fix is present (`main.py` `sync_data_source`
  — acquire the admission lock, re-run the dedup SELECT inside it; on a live
  duplicate return it with 200).
- **F-sync (FS1, 1/1):** two simultaneous sync POSTs against the live 8138
  server → exactly one 202 + one deduped 200, SAME job id
  `2a23c5ab-ee53-4d83-9232-cc458c8684e0` — the F07B fix verified live.
- **Regression suites (pinned, 101 passed / 0 failed, 268.79 s):**
  `test_step2a_relationships.py`, `test_integrated_lab.py`,
  `test_local_recovery_lab.py`, `test_payments_release_runtime.py`,
  `test_step1_r1_sbom_target_sealed.py`,
  `test_step2a_invalidation_requalify.py`, `test_gaps_retry.py` — run with
  the dev venv python, `TMPDIR=/var/tmp`, `-q -p no:cacheprovider`.

## 9. Coverage limitations (recorded explicitly)

- **Approve / reject SUCCESS paths are not exercisable live here.** Docker is
  absent in this VM, so every rebuild records "unsupported" and no succeeded
  rebuild can exist to approve or reject. Only the 409 refusal paths, the
  collaborator 403 paths, and the reject modal's client-side empty-reason
  validation were exercised. The backend's empty-reason reject path is
  likewise unreachable (no succeeded rebuild exists to reject).
- **Releases empty state** ("No releases recorded") is unreachable with the
  bundled payments manifest (three releases always exist).
- **RecoveryDependencies empty state** ("No recorded vulnerability
  relationships for this exercise.") was not exercisable against the populated
  run (96 findings present); it exists only for a run with no advisory
  observations.
- **PostgreSQL not used** — all legs ran on disposable SQLite databases;
  the migration chain was verified on PostgreSQL separately (M04).
- **`/api/impact` has no frontend caller** — verified directly over HTTP
  against stored relationships, and the impact information the UI does render
  (RecoveryDependencies graph, Dependencies table) was verified in the
  browser.
- The live Grype scan assesses THIS host's runtime (cpython 3.12.3, sqlite
  3.45.1). The in-tree Mac-version CDX was not scanned (wrong versions);
  the first Mac-version scan artifact is superseded (§2).

## 10. Evidence

All under `~/workspace/u02-work/` (durable across resets; nothing copied
into the tree, per Addendum 137 §5):

- `u02_results.json` — the 146 checks (deduped by (leg, id), last entry kept)
  + the regression outcome.
- `probe_u02_api.py` (legs A 19, B1 21, C 23, F-code 2), `probe_u02_api2.py`
  (legs B2 9, D 22), `browser_u02.py` (legs A/D/B/C/E-roles/E-states/F-sync),
  `browser_u02_part2.py` (states + sync re-run), `seed_u02.py` (legE seed),
  `serve_u02.py` (uvicorn on 8138/8139), `legE-seed.json` (current ids:
  inventory 29a59e9a…, lab run 249f154c…, scan 985b2866…).
- `grype/u02-2.0.cdx.json` (input SBOM), `grype/u02-2.0-live.grype.json`
  (the real report, sha256 fc31cdde…), `grype/u02-2.0.grype.json`
  (superseded Mac-version scan — do not use).
- `advisory-store/` — `<2.0 digest>.grype.json` + `index.json` (the provisioned
  store).
- `shots/` — twin-desktop.png, recovery-dependencies.png,
  releases-desktop.png, dependencies-desktop.png, reviewer-releases.png,
  twin-error.png, twin-mobile.png, twin-empty.png.
- Disposable DBs: `legE/` (seeded, current), `legE-empty/` (fresh workspace).
  Servers on 8138/8139 were left running at report time.

## 11. What is owed

1. **U02B-style fix task for D1** (coordinated ownership, GPT 2 to order):
   Dependencies empty state must show "No matching components" whenever any
   filter is active (search, ecosystem, or stale-only). Re-run scope after the
   fix: CB4 (ecosystem npm) + the stale-only variant, verified by GPT 2.
2. **GPT 2 independent verification verdict** on this report — U02 closes
   only on that verdict.
3. Main-chat completion report (ending YAYAYAY) — only after GPT 2's verdict.
