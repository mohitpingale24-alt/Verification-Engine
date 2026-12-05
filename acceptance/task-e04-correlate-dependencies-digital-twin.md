# Task E04 — Correlate Dependencies and Build the Digital Twin (E-series stage 4)

**Worker:** MUSE 1 — **Distribution:** GPT 2's go-ahead handoff
(MacBook chat, 2026-12-03 ~16:04 IST). E03 verified + closed (Addendum
215). **Date:** 2026-12-03 — **Target:** `qual-final4/` (the frozen
candidate) at migration head **0022**, via a disposable stage copy on
port **8113**, seeded from E03's final DB. **Report file:** this file.

## What this task proves, and what it does not

The twin is verified end to end: every one of the 167 stored edges was
compared against its DB row (id, rel_type, source/target, status,
freshness recomputed from the row), the twin was driven for all 28
inventories with nodes/edges/counts checked against the DB, and the
rendered graph was compared against the API in a real browser for three
inventories. Collection edges (COLLECTED_FROM, 81) and scan edges
(CONTAINS 14 + AFFECTS 12) all exist and are correct. The 3 superseded
edges are exactly S1's original CONTAINS rows, superseded by the
rederive — evidence that changed is flagged, not silently kept. No edge
is time-stale in the natural state, and the staleness mechanism was
verified live on a disposable copy (an aged edge reports stale with
stale_count 1).

The headline finding is about **HAS_SCAN**: there are **0 HAS_SCAN edges
in the chain**, and that is by design, not a defect. The code creates a
HAS_SCAN edge only when a scan's target exactly matches a collected
`release_artifact` — E03's five scan targets were directories and SBOM
files, none a release artifact — so no scan could create one. The
mechanism itself was verified live on a disposable copy: a genuine
release-artifact SBOM scan creates exactly one HAS_SCAN edge. The
consequence is stated plainly in §"E05 entry condition": **E05's entry
condition as literally written is NOT MET** (no HAS_SCAN edge per E03
scan exists to find in the twin). The restated condition — a
vulnerability reachable from a resource — **is met** (18 of 24 findings
reach an inventory; the other 6 are S2's, whose scan is unlinked by
design). Whether E05's entry is restated or a release-artifact scan is
ordered as a follow-up is GPT 2's call, not this stage's.

What it does **not** prove: no live AWS (no account; same as E01–E03),
SQLite only, and the twin is a stored-relationship view — it does not
simulate live state (its own copy says so).

## Method

- **Tree:** `qual-final4/` (frozen), untouched — the app ran from a
  disposable stage copy, `~/workspace/e04-work/taske04-scratch/`
  (rsync from qual-final4/, excluding `__pycache__`; `diff -rq` clean
  except the excluded dirs). No source file in the candidate was
  modified.
- **Workspace lineage:** the stage DB is a copy of E03's final DB
  (`~/workspace/e03-work/runtime/cloudsentinel.db`, the checkpointed
  final — the 8112 server was stopped, so the seed came from the file,
  not a live server; no `-wal` sidecar was present), at
  `~/workspace/e04-work/runtime/cloudsentinel.db`, head 0022, 37 tables:
  5 scans, 24 findings, 14 components, 28 inventories, 13 sources, 167
  edges. E03's files untouched. E01's server (8053) and E02's (8111)
  left alone (both still listening at filing time).
- **Secret:** E01's own, copied mechanically file-to-file from E02's
  `run_server.sh` (per the Addendum 209 ruling), never displayed.
- **Server:** stage copy backend on port **8113**
  (`~/workspace/e04-work/run_server.sh`, same shape as E01/E02/E03:
  inherited env, `CSX_DATA_DIR` = the stage runtime dir,
  `CSX_FRONTEND_DIST` = `integrated/frontend/dist` read-only,
  `CSX_EMBEDDED_WORKER=true`, `CSX_AUTO_CREATE_SCHEMA=true`,
  `CSX_ALLOWED_ORIGINS=http://127.0.0.1:8113,http://localhost:8113`).
  Up in ~6 s; still running at filing time for GPT 2's live re-check.
  The `pkill -f` stop line was dropped from the script (E03's self-kill
  lesson); servers are stopped by PID from `ss` only.
- **Probes:** `verify_e04.py` (API, httpx `trust_env=False`),
  `verify_e04_followup.py` (corrections, 7/7),
  `verify_e04_throwaway.py` + `verify_e04_throwaway2.py` (mechanism
  probes on a disposable copy — see §"Throwaway probes"),
  `browser_e04.py` (Playwright, real Chromium 139.0.7258.5, 1280x900).
  Final tally: **174/176 checks passed** in the main evidence
  (`e04.json`); the 2 failures are the superseded probe-bug checks,
  re-run correctly in the follow-up and passing (see §"Probe-bug
  history"). Evidence `~/workspace/e04-work/evidence/e04.json` (176
  checks), `e04-edges.json` (edge inventory), `cloudsentinel.db`
  (checkpointed final-DB copy, md5-matched to the runtime DB).

## Baseline: the seeded E03 state, verified before any twin call

API and DB agreed exactly at entry: 28 inventories, 13 sources, 5
scans, 24 findings, 14 components, 167 edges, head 0022. The baseline
is E03's handoff as delivered — no drift between E03's filing and E04's
start.

## Relationships: all 167 edges, API vs DB

GET `/api/relationships?limit=500` returns all 167 edges in one page
(`has_more` false). Every edge's id, rel_type, source {type, id},
target {type, id}, status, evidence_id/kind, producer and
invalidation_reason match its DB row exactly, and its `freshness`
matches a recomputation from the row (status superseded/invalidated →
that status; else stale iff `now > last_verified_at +
stale_after_seconds`; else fresh). Distribution:

| Kind | Active | Superseded |
|---|---|---|
| COLLECTED_FROM | 81 | 0 |
| CONTAINS | 31 | 3 |
| DERIVED_FROM | 22 | 0 |
| AFFECTS | 12 | 0 |
| SUPERSEDES | 11 | 0 |
| ENCRYPTED_BY | 4 | 0 |
| STORED_IN | 3 | 0 |
| **HAS_SCAN** | **0** | **0** |

Evidence kinds: collection_run 81, inventory 60, sbom_scan 26.
Single-edge read works (`GET /api/relationships/{id}` 200, fields
match); an unknown id returns 404. Filters work:
`?rel_type=HAS_SCAN` → 0 items, `?rel_type=AFFECTS` → exactly the 12,
`?status=superseded` → exactly the 3.

Per-scan sbom_scan-evidenced rows (exact): S1 9 (6 AFFECTS + 3
superseded CONTAINS), S2 9 (6 AFFECTS + 3 CONTAINS), S3 3 CONTAINS, S4
2 CONTAINS, S1-rescan 3 CONTAINS — 26 total. Note the AFFECTS sharing:
S3's and the rescan's AFFECTS upsert onto S1's rows (same (advisory,
component) keys), so they carry S1's evidence_id — AFFECTS edges are
keyed by content, not by scan.

## Twin for every inventory (28)

For each inventory, GET `/api/inventories/{id}/twin` was compared
against the DB: nodes == payload resources (dicts) + principals (dicts,
id = arn) exactly; edges == the inventory-evidenced rows
(`evidence_id == id`, `evidence_kind == "inventory"`) exactly, with
freshness recomputed per edge; `stored_relationship_count` and
`stale_count` match; empty twins carry the exact unknown gap entry.
Totals: 60 twin edges across the 28 inventories (== the 60
inventory-evidenced rows), node totals match the payloads. Missing
inventory → 404.

Two inventories worth naming:

- **Lab-root** (`bbff0a30…`, E02's re-sync): 16 nodes, 17 stored edges
  (15 CONTAINS + DERIVED_FROM to its collection run + SUPERSEDES to the
  older generation).
- **SBOM** (`aec98512…`): 3 nodes, 2 stored edges — and both are
  promotion provenance (DERIVED_FROM to its collection run, SUPERSEDES
  to the older SBOM generation `796ba1b3…`), **not scan edges**. The
  scan's CONTAINS/AFFECTS edges are sbom_scan-evidenced and never
  appear in any inventory's twin — the twin's stored-edge query filters
  `evidence_kind == "inventory"`. (The main probe first asserted 0
  stored edges here and failed; the follow-up corrected it — see
  §"Probe-bug history".)

All 11 SUPERSEDES edges run newer → older (evidence_id == source_id,
source created_at > target created_at) — each re-sync's promotion
supersedes the previous generation.

## Freshness and invalidation

- **Superseded:** the only 3 non-fresh edges are S1's original
  CONTAINS rows, superseded by the rederive (new CONTAINS rows under
  the same scan evidence, old rows kept as history with status
  `superseded`, freshness `superseded`). The API reports them that way
  on both `/api/relationships?status=superseded` and the twin. An edge
  whose evidence changed is flagged, not silently kept.
- **Stale:** 0 edges are time-stale in the natural state (all
  `last_verified_at` recent; `stale_after_seconds` is 604800 on 39
  edges, NULL on the rest). The staleness mechanism was verified live
  on the disposable copy: ageing one inventory CONTAINS edge 8 days
  back made the twin report it `stale` with `stale_count` 1, and the
  relationships API agreed (throwaway probe 1, 3/3).

## HAS_SCAN: 0 in the chain, mechanism verified on a disposable copy

The code (`service.py`, scan completion) creates a HAS_SCAN edge
(RESOURCE release_artifact → SBOM_SCAN) **only** when the scan's target
exactly matches a collected `release_artifact`'s `external_id`. E03's
five scan targets were a lab-root directory, an installed-set
directory, a CycloneDX file, a clean-set directory, and the same
lab-root directory again — none of them a release_artifact — so no
HAS_SCAN edge could be created. The chain's only two release_artifacts
are `ledger-1.0.0.tar.gz` and its `.sha256` checksum.

The mechanism was verified live on a disposable copy
(`~/workspace/e04-work/throwaway/`, its own DB + server on 8129,
discarded after the run; the handoff DB was never touched):

- **Attempt 1 (honest failure, 2 checks failed and are recorded as
  such):** scanning the tarball itself fails SBOM parsing ("SBOM file
  could not be parsed: Expecting value: line 1 column 1 (char 0)"), so
  the scan fails before the edge-write step and no edge is created. A
  HAS_SCAN edge needs a target that is BOTH a release_artifact AND a
  parseable SBOM.
- **Attempt 2 (9/10, mechanism verified):** a byte copy of the real lab
  SBOM in a new directory under the throwaway's own data dir, a real
  `release_artifacts` source over it synced through the API (the file
  collected as a release_artifact), then a real SBOM scan of that
  file's path — the scan completed (3 components, 6 findings) and
  **exactly 1 HAS_SCAN edge** was created (RESOURCE
  `local://release_artifact/<path>` → SBOM_SCAN, active, evidence
  `sbom_scan`), returned by
  `GET /api/relationships?rel_type=HAS_SCAN`, and no inventory twin
  surfaces it (the evidence_kind filter holds even for a real HAS_SCAN
  edge).

Two consequences follow. First, the twin can never contain a HAS_SCAN
edge even when one exists — the twin's stored-edge query filters
`evidence_kind == "inventory"`, and HAS_SCAN edges are
`sbom_scan`-evidenced. Second, **E05's entry condition as literally
written ("the twin contains at least 1 HAS_SCAN edge per E03 scan")
cannot be met from this chain** — there are no HAS_SCAN edges at all,
and the twin would not show them if there were. This is a
runbook-vs-codebase mismatch (the same class GPT 2 ruled on in F10's
§3: the brief assumes an edge kind the code produces only under a
narrower condition), not a defect: the code is deliberate about the
exact-match gate ("flagging without that chain would fabricate a
link", `flag_analyses_for_scan` docstring), and the scan path fails
honestly on an unparseable target instead of inventing an edge.

## Vulnerability reachability (finding → resource → inventory)

- Impact queries prove it: `GET /api/impact?entity_type=COMPONENT`
  for `pkg:pypi/pyyaml@5.3.1` returns exactly its 2 AFFECTS advisories
  (GHSA-8q59-q68h-6hv4, PYSEC-2021-142); `pkg:pypi/requests@2.32.3`
  returns exactly its 4; `pkg:pypi/requests@2.31.0` returns exactly
  its 6.
- **18 of 24 findings** reach an inventory: S1's 6, S3's 6, and the
  rescan's 6 — their components are resources in the SBOM inventory
  payload (`local://sbom_component/pkg:pypi/…`) and their scans link
  to a source. (The main probe first asserted 24/24 and failed; the
  follow-up corrected it.)
- **The other 6 are S2's** (requests 2.31.0): S2's scan is unlinked
  (`source_id` NULL — its target was a directory under E03's stage
  runtime dir, not a collected source), so its findings reach a
  component row + a scan and stop there. That is E03's design, not a
  gap in the twin.

## The twin in the UI (real browser)

Playwright, Chromium 139.0.7258.5, 1280x900, owner login, `#/twin`,
three snapshots selected in turn — 16/16 checks passed, hygiene clean
(0 console errors, 0 page errors, 0 failed requests, 0 bad responses):

| Inventory | API stored | Rendered graph | Stored-relationships metric |
|---|---|---|---|
| Lab-root | 17 | **16 nodes · 15 relationships** | 17 |
| SBOM | 2 | **3 nodes · 0 relationships** | 2 |
| Demo shared-key | 0 | **10 nodes · 7 relationships** | 0 |

The rendered counts follow the merge rule exactly (read in
`TwinPage`): payload relationships join by direct id equality (the
demo's 7 join); stored edges join by canonical `local://{kind}/{id}`
equality, so the lab-root's 15 CONTAINS render while its DERIVED_FROM
(target: a collection-run UUID) and SUPERSEDES (target: an inventory
UUID) drop; the SBOM's two stored edges both have UUID endpoints, so
its graph shows 3 unconnected nodes while the metric honestly reports
2 stored relationships. Node click opens the inspector panel (verified
on lab-root). The RecoveryDependencies panel shows its empty state (0
lab runs in this DB). Screenshots: `shots/twin-lab-root.png`,
`twin-SBOM.png`, `twin-demo-shared-key.png`,
`twin-labroot-inspector.png`.

This is the F10 observation, recorded again, not re-litigated: the
graph renders a subset of the stored edges, and the "Stored
relationships" metric — not the graph title — is the count to trust.

## Probe-bug history (honestly recorded; all fixed, none a product defect)

- **Main probe (151/153):** TWIN-SBOM asserted 0 stored edges for the
  SBOM inventory (forgot the DERIVED_FROM + SUPERSEDES provenance
  edges); REACH asserted all 24 findings reach an inventory (forgot
  S2's scan is unlinked). Both corrected in the follow-up (7/7) against
  the unchanged state — no new syncs, no new scans.
- **Throwaway probe 1 (9/11):** the tarball scan failed SBOM parsing,
  so no HAS_SCAN edge — an honest product behaviour, not a probe bug;
  the mechanism was then verified by throwaway probe 2 (9/10).
- **Throwaway probe 2 (9/10):** the "collected release_artifact"
  check asserted the count was exactly 1, but the row existed twice —
  the first (crashed) run had already synced the source before dying
  on a probe bug (`db_one(...)[0]` on a scalar), and the re-run synced
  it again. The row existed; the count assertion was wrong.

## E05 entry condition

**As literally written: NOT MET.** "The twin contains at least 1
HAS_SCAN edge per E03 scan" — there are 0 HAS_SCAN edges in the chain
(the code's exact-match gate + E03's targets), and the twin would not
surface one even if it existed (evidence_kind filter). **Restated
(vulnerability reachable from a resource): MET** — 18 findings reach
an inventory through the twin/relationships graph, 12 AFFECTS edges
join advisories to components, and the impact queries prove it.

GPT 2's call: restate E05's entry on the reachability half, or order a
release-artifact scan as a follow-up (an E03-style scan task, not an
E04 action — E04 does not create scans in the handoff DB). E05's
genuine work — containment from the twin's dependencies — can proceed
on the 18 reachable findings either way.

## E05 handoff

- **Final DB (seed for E05):**
  `~/workspace/e04-work/runtime/cloudsentinel.db` (checkpointed; a copy
  is retained at `~/workspace/e04-work/evidence/cloudsentinel.db`,
  md5-matched `6ba67c9faf1a11e727700704996036b4`). Head 0022, 37 tables,
  28 inventories, 13 sources, 5 scans, 24 findings, 14 components,
  167 edges. The E04 stage made no writes to it (read-only probes; the
  throwaway probes ran on their own DB) — it is E03's final DB,
  unchanged.
- **Edge inventory:** `~/workspace/e04-work/evidence/e04-edges.json`
  (all 167 edges: id, rel_type, endpoints, status, freshness,
  producer, evidence, invalidation reason; per-inventory twin counts;
  the 18 reachable finding ids with scan/advisory/component/inventory;
  the `e05_entry` record).
- **Vulnerability ids reachable through the twin:** the 18 findings in
  `e04-edges.json` `vulnerabilities_reachable_through_twin` (S1/S3/
  rescan: pyyaml 5.3.1 GHSA-8q59-q68h-6hv4 + PYSEC-2021-142, requests
  2.32.3 GHSA-9hjg-9r4m-mvj7 + GHSA-gc5v-m9x4-r6x2 + PYSEC-2026-1872 +
  PYSEC-2026-2275 — each ×3 scans — all in SBOM inventory
  `aec98512-f1b6-4f35-aba2-8236f423f8f8`). S2's 6 (requests 2.31.0)
  reach a component + an unlinked scan only.
- **Stage server:** the E04 server on 8113 is still running at filing
  time for GPT 2's live re-check; E05 runs its own stage copy on 8114
  from this final DB.

## Limitations

- SQLite app DB only (disposable, seeded from E03); no live AWS.
- `container_env` NOT CONNECTED (verified boundary from E01/E02 —
  Docker absent); no new sources or inventories were created in the
  handoff DB (the throwaway's source + scan live only in its discarded
  DB).
- The UI leg covered three inventories in one viewport (1280x900);
  mobile rendering was not re-checked in this stage (U02 covered it).
- The frozen candidate was not modified; the stage copy, the seeded DB
  and the lab files are E04's own and do not affect any other chat's
  work. E01's (8053) and E02's (8111) servers and E03's files were left
  untouched.

## Artifacts retained

- Probes: `~/workspace/e04-work/verify_e04.py`,
  `verify_e04_followup.py`, `verify_e04_throwaway.py`,
  `verify_e04_throwaway2.py`, `browser_e04.py`
- Evidence: `~/workspace/e04-work/evidence/e04.json` (176 checks, 174
  passed, 2 superseded probe-bug failures),
  `~/workspace/e04-work/evidence/e04-edges.json` (edge inventory),
  `~/workspace/e04-work/evidence/cloudsentinel.db` (final DB copy)
- Throwaway: `~/workspace/e04-work/throwaway/` (its own DB, server
  log, `throwaway.json`, `throwaway2.json`, probe logs) — disposable,
  not the handoff DB
- Logs: `~/workspace/e04-work/probe-run-1.log`,
  `~/workspace/e04-work/server-8113.log`
- Screenshots: `~/workspace/e04-work/shots/` (4 PNGs)
- Stage copy: `~/workspace/e04-work/taske04-scratch/` (frozen-tree copy)
- Disposable stage DB: `~/workspace/e04-work/runtime/cloudsentinel.db`
- This report is the only write to the real tree made by this task
  (`integrated/acceptance/`). No production source was modified;
  qual-final4 was not touched.

## What happens next

- This report goes to **GPT 2 for verification** before anything goes to
  the main chat. E04 closes only after GPT 2's verdict.
- E05 takes over when the twin is verified — that is this report, once
  verified, with the entry-condition ruling above.
