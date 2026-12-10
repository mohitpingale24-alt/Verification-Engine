# CloudSentinel-X 4.0 implementation register

> **Refreshed 2026-12-07 ~20:21 IST real time (file mtime) (Prestige, VM copy only — the Mac is offline, nothing applied).**
> HEAD is still `e91ee6d` (34 files, +7,173 / −261). Since the last refresh:
> Register consistency audit round 3 DONE (Prestige, 29,891 B, md5 `1c91858e`) — its sharpest finding is the CLOCK: the evening's records quote times ~30 min ahead of real time (audit 2 file 19:33:38 IST vs header ~20:02; status report file 19:41:03 IST vs header ~20:11; register refresh real ~19:47–19:50 vs header ~20:16; the programme register's stamped times are not monotonic in file order). File mtimes are the anchor; this revision is dated by real time.
> The audit's factual corrections are made in this revision: "Eleven of twelve" → "Ten of twelve" (the design defines twelve dimensions D1–D12; D0 is a source measurement, not a dimension); the second-run plan is 18,376 B with hash `378f0da1…` (the old hash was the 18,336 B hash); the page/B1-row ordinal is now 32nd (Microsegmentation is the 31st row, Exposure Chains the 32nd); the register's three stale lines R4/R5/R6 fixed (docstring patch READY not "being prepared", R3 proposal DONE not "drafting", D-1 consumer check DONE not "checking").
> Folded in since round 3: L-10 assert fix design DONE (Red Panda, 20,944 B, 22 sites); Gate 17 closure checklist DONE (Butter, 14,532 B); P11 leg proposal DONE + numbers (Mayonnaise, 13,889 B — 624 controls, 32 pages, 27 routes, 38 files, B1 32/32); Addendum 367 follow-ups DONE (Mocktail, empty-state Refresh graph 8/8 + 8/8, mock log now per-run, Blast Radius re-run 62/62); hard-bound mechanism design DONE (Butter, 15,703 B); R3 conditional restatement proposal DONE (Butter, 9,495 B) + O2 evidence-standard proposal DONE (Butter, 11,678 B); Exposure Chains vs D-1 surface check DONE (Mayonnaise, 4,342 B — NOT a sixth D-1 consumer); Beta's D9 live pull DONE (exit 0, outcome "not comparable", cost_total NULL = unknown, never 0); Green Peas' D9 compat check DONE (FULLY COMPATIBLE, 8,392 B); Beta's P5 proposals implementation EXISTS (migration 0028 + table + list/by-id endpoints, 414 passed / 5 skipped / 0 failed); the hybrid premises check's 2 drifts recorded (D1 auth owner-only vs the design's no-restriction claim; D2 the "{detail, limit: true}" error shape does not exist); Mayonnaise's line-count fix DONE (proposal 13,889 B, line 241 now 2,788). Beta is now drafting Fix C for the P9 lab (design only, MacBook rules alongside Fix A/B). P11 live click test for the remaining 5 pages DONE (Sun Burn, 83/83 — Exposure 24/24, Identity 20/20, Threat Intelligence 26/26, Formal Verification 8/8, Auth 5/5; MacBook verifies; gap item 1 now closes for all 9 pages, 373/373, pending MacBook verification).
> NEW FAILURE, recorded plainly: Alpha's README re-fetch check FAILED TWICE and stopped (~19:26 + ~19:53 IST, 7,289 B) — cisa.gov (KEV) and services.nvd.nist.gov (NVD) both unreachable after 3 attempts on both runs, ~25 min apart, while OSV and Zoo succeed on both; a persistent reachability problem from this sandbox for those two hosts right now, not a one-off flake and not a README error. The shipped dataset is unaffected (manifest `c11808f0…`, SHA256SUMS 13/13). The authorised re-run is spent; no further retries without a decision from the main chat.
> The status report round 4 is done (118,797 B, md5 `772d0486…`, VM only — apply it once when the Mac returns). The MacBook queue is still SNAP review (active) → P9 build → literature review → session-expiry fix → Exposure Chains → U08B leg re-run.
> The round-3 header follows (its ~20:16 IST stamp is ~26–29 min ahead of real time; the refresh was written real ~19:47–19:50 IST).

> **Refreshed 2026-12-07 ~20:16 IST (Prestige, VM copy only — the Mac is offline, nothing applied).**
> HEAD is still `e91ee6d` (34 files, +7,173 / −261). Since the last refresh:
> Addendum 368 passed (re-pin VERIFIED PASS, app pin `c7c727d1…`, fresh
> Mac pull-back still owed); the T2 pin + O3 findings 1/2/4 closure are
> done (extended pin → `9c818f48…`, 127 decls, closure clean, Gate 17
> still open); the O2-P2 forced-timeout measurement is DONE (guard trips,
> answer always correct, but the timeout is NOT a reliable wall-clock
> bound); the M-1, D-1, L-1, L-2, L-3, L-4, L-5, L-6 and L-8 fix designs
> are DONE (all design only — the L-9 fix design is also DONE, 20,616 B); the D9 comparison script
> + mode flag + harness README are done (harness 11/11, the blocker is
> closed); the P10 draft numbers crosscheck found ONE mismatch (§8 line
> 720) and the second-run prerequisites check is 1 met / 1 in progress /
> 5 blocked (the real second run cannot start); the Exposure Chains
> re-base is DONE (rebased patch only, wired re-check 11/11 × 3, landing
> instructions + package check done) + the runbook cross-checks + P7
> status summary are done; the dataset README + final state check are
> done (pack 11 files / 10/10); the status report round 3 is done
> (95,978 B, md5 `1104553d`, VM only — apply it once when the Mac
> returns). Audit 2's errors are fixed in this refresh: the Exposure
> Chains work dir (it was cited as `p7-exposure-chains-page/` — that
> directory never existed; the build lives in `p7-attack-paths-page/`),
> the re-base claim, the D-1 + L-1 design states, the pack counts, and
> the P11 pointer direction. The MacBook queue is still SNAP review
> (active) → P9 build → literature review → session-expiry fix →
> Exposure Chains → U08B leg re-run.
> **Refreshed 2026-12-07 ~19:44 IST (Prestige, VM copy only — the Mac is offline, nothing applied).**
> HEAD is still `e91ee6d` (34 files, +7,173 / −261). Since the last refresh:
> Addenda 366/367/368 passed (P5 design VERIFIED, P11 gap item 1 live click
> test VERIFIED 290/290, re-pin VERIFIED with a fresh Mac pull-back still
> owed); the P11 inventory re-update is VERIFIED PASS (Addendum 365) and
> now IS the P11 checklist; the fresh security review 20261207b is done
> (1 Medium M-1, 12 new Low, 4 closed, 2 unverified, Mac-offline basis);
> the Gate 17 discharge work + T2 pin + O3 findings 1/2/4 closure are done
> (extended pin → 9c818f48…, 127 decls, closure clean, Gate 17 still open);
> the P10 report draft + second-run plan + D9 comparison script are done
> (harness 11/11); the dataset refresh package is assembled and pending
> re-landing; the Exposure Chains page is BUILD DONE (D2 gate FAILS,
> hybrid design done). The MacBook queue is now SNAP review (active) →
> P9 build → literature review → session-expiry fix → Exposure Chains →
> U08B leg re-run. The status report's latest revision (~19:35 IST,
> 70,601 B, md5 49011beb) is VM only — apply it once when the Mac returns.
> **Refreshed 2026-12-07 ~19:01 IST (Prestige, read-only read first).**
> HEAD is now `e91ee6d` (34 files, +7,173 / −261) — the landings below are
> committed in it. Since the last refresh: Addenda 362/363 passed and
> landed, the re-pin is done (app pin now `c7c727d1…`), the P10 first
> evaluation ran (NOT CLAIMED), the SNAP terms review closed, the
> Security Posture doc fixes + CSX-SRB run checklist are done, the P9
> landing rebase plan is done, and the P11 Formal + Auth first checks are
> green. The P11 inventory is NOT refreshed here — MacBook is still
> verifying the re-update (578 controls / 36 files), and a new inventory
> version now would race its verification.
> **Refreshed 2026-12-07 ~18:22 IST (Prestige, read-only read first).**
> Amended ~18:27 IST: the Alpha dataset section (landed 18:23 IST, not
> pending) and the MacBook queue corrected — see those sections.
> The file as it stood (35,887 B, last modified 2026-12-07 16:24 IST, with an
> uncommitted modification of unknown authorship) was read in full before
> editing; no existing section was discarded or rewritten — the refresh
> updates the phase table to the current state and appends the landings and
> state changes since, under "Committed landings the register had not
> recorded" and "Holds 9–14". Current HEAD was then `7cce5b0`; Holds 9–14, the
> orphan removal and the Beta benchmark landing were uncommitted on top of it.
> Migration head 0026, graph schema 7. Backend suite 6,305 passed / 0 failed
> / 34 skipped; frontend typecheck clean, Vite build 1,615 modules.

## P0 baseline

Private GitHub main and the Mac checkout matched `b7bc1161c6933312e70fb49121873ea563649b75` before development. That commit contains the independently verified A1 test-only change on top of r6. Alembic reports `0022` as the sole head. Past backend and frontend acceptance counts belong to the r6 evidence. No 4.0 regression is inferred from them.

The development worktree uses the branch `codex/cloudsentinel-v4`. The private local backup contains a SQLite online backup, workspace encryption key, Git bundle, working diff and untracked files. The backup manifests protect sensitive workspace material and stay outside source control. Python 3.12.10, Node 24.18.0, FastAPI 0.143.0, SQLAlchemy 2.0.54, Alembic 1.20.0 and z3-solver 5.1.0.0 were observed on this Mac. The source lockfiles remain the dependency inputs. VoiceOver and r6 exact release/backup image qualification remain open in the existing Mac acceptance record.

## Existing verification semantics

- The existing analysis engine models explicit state changes and authority decisions. Its authorization model includes indeterminate decisions for missing evidence. It serves the existing application paths.
- Recoverability 2.0 explores bounded attacker transitions. Recovery requirements have AND semantics within a plan and OR semantics across alternatives. A counterexample is a replayed modeled transition sequence. A killing-set estimate aggregates individual falsification costs and can differ from a composed executable witness.
- Timed containment models finite deadlines, delayed effects and projected observations. Its policy certificates have a standalone replay path. Existence of a recovery path and a strategy that guarantees recovery under the modeled choices are distinct properties.
- The relationship store persists canonical typed endpoints and evidence provenance under migration 0012. Provenance can refresh when a relationship is reverified. A historical inventory can therefore lose its current edge attribution. The new graph reports evidence currently attributed to the inventory and remains separate from immutable witness inputs.

## P1 implemented slice

`GET /api/v4/inventories/{id}/security-graph` uses the existing authenticated inventory permission and reads saved resources, principals and inventory-attributed edges. Node references pair entity type with canonical identity. The graph exposes snapshot origin, recorded collection time, reported coverage gaps, relationship producers and freshness at a single evaluation instant. It reports unresolved endpoints and duplicate node records. Oversized projections return 422 without publishing a partial graph. Limits are 2,000 source node records, 4,000 persisted edges and a 2 MiB encoded response. Oversized identifiers and unsupported legacy ID schemes count as unprojectable. Long labels are omitted and ordinary labels pass through the existing redactor. Stored JSON still loads as a whole and inherits the application's existing inventory limits. Import declarations, out-of-scope edges and unresolved edges are counted separately.

The API projects recorded evidence. It contains no inferred attack reachability, live compromise claims or network execution. It selects only the relationship columns needed for provenance and omits raw inventory properties, identity policy documents and relationship detail payloads. Existing persistence, collection jobs, migrations and pages retain their entry points.

Owner for the initial implementation is the 4.0 worktree author. Shared changes are limited to the API route in `backend/app/main.py`. The graph projection and its integration test live in new files. GPT 2 reviews the phase separately.

| Phase | State |
| --- | --- |
| P0 baseline and architecture | Baseline pinned and backed up. Existing engines and graph audited. |
| P1 unified security graph | Inventory, workspace and single-entity graphs are verified. Schema v5 adds the typed monitor evidence-source link. Attribution drift remains open. |
| P2 identity and network collection | Mac listener, process identity and selected Docker bridge attachments integrated with the worker and saved graph. Broader identity and network relationships remain open. |
| P3 exposure, paths and blast radius | All five slices built, verified and landed (slice 1 ee71457, 1b 4599780, 2 3185ff5, 3 8107a8c, 4 16fb1d4, 5 3f4b29b). Counterfactual endpoint live (`main.py:2077`). |
| P4 formal model checking | Extended models landed (a635dfe); R2 machinery landed (b419435); R2 obligations checker applied, Hold 9, committed in e91ee6d; Lemma 3 counting settled — "ten-template" exactly right (Addendum 354). App pin re-pinned to c7c727d1… (see below), MacBook verifies. Gate 17 still open. |
| P5 recovery-aware policy synthesis | Landed (49fe834); producer gap CLOSED (Addendum 348, Hold 10); app pin c7c727d1… REVIEWED (renamed from PROPOSED, then re-pinned — see below). Action-space gap + proposal table DESIGNED (Beta, VM only, MacBook verifies before any build). |
| P6 threat intelligence and posture | Package landed (6513c5e); wiring landed (f165966, migration 0024). No NVD API key yet. |
| P7 enterprise interface | Exposure (1691755) + rework (c41e172), Identity (2a53baf), Threat Intelligence (9910139), Formal Verification workbench (7cce5b0), Blast Radius (Hold 11), Security Posture (Hold 12, header fix 29,481 B), Network Topology (Hold 13), Microsegmentation (landed, Addendum 362). 31 pages, 26 nav routes; P11 inventory re-updated (578 controls, 36 files; MacBook verifying the re-update). |
| P8 continuous monitoring and evidence | Landed (2c5e16d, migration 0025, REVIEWED pin a951bc8f…); index bound measured (10,000 kept, 12.8× headroom); weekly full re-run manual by Mohit's decision. |
| P9 operational laboratory | Design done (Red Panda, VERIFIED PASS Addendum 349); v1 build DONE (Red Panda, VM only); landing rebase plan DONE (findings A + B, migration 0027 for P9). MacBook verifies the build first. |
| P10 research evaluation | Design done, VERIFIED PASS (Addendum 357); first evaluation RUN (Green Peas, VM only) — OVERALL NOT CLAIMED. MacBook re-runs on the Mac (D4). |
| P11 final qualification and delivery | Page inventory done (Sun Burn), refreshed + re-updated (Prestige, 30 pages / 578 controls, item 9 closed); MacBook verifies the re-update before it becomes the checklist. Formal + Auth first checks green (39/39 + 23/23); Assessments fix landed (Addendum 363). Private main remains the r6 baseline. |

## Increment verification

The 389-file baseline SHA-256 manifest is retained with the local qualification evidence. Its digest over the canonical file map is `4c3375c267326e6e54859a55e2a13a54b27b2f19f365cf51b460513595c385ee`. It covers backend, frontend, scripts and the listed root build and dependency inputs. The source commit identifies the full tracked tree. The backup database passed integrity and foreign-key checks at 0022.

- Targeted backend regression for the new API, persisted relationships and recoverability passed 26 tests with the existing Starlette test-client warning.
- All 124 frontend tests passed. The production build succeeded with Vite's existing bundle-size warning. The isolated test runner used dependencies installed from the existing lockfile and the Mac Python environment.
- GPT 2 independently passed both new graph tests. The initial audit found an unsupported imported-ID exception and ambiguities in the coverage counters. The revised API excludes unsupported IDs, separates coverage categories and applies the response size limit after serialization. The independent verdict covers the inventory projection.
- The graph integration tests run the existing local-directory collector and worker in a disposable workspace. They verify authentication, promotion, provenance, historical state, both cardinality limits and the response byte limit. The direct-import case exercises genuine API validation of imported declarations.


## Primary takeover and ownership

- The permanent Mac worktree and private development branch matched `be07ea143a017e6f0d45e834b9f4ba50772dfd20` at takeover. Private main matched the r6 baseline. The pre-existing untracked local check database was left in place.
- The earlier record assigns Mocktail the P1 F1–F6 corrections and seven-increment continuation plan, Sun Burn the P4 semantic audit, Red Panda security review, and GPT 2 independent qualification. The primary development agent now owns integration and the Mac P2 slice while MUSE supplies prior work and review. No MUSE commit or full review was available on a connected ref, pull request or Actions artifact during this check. VM records cited in the earlier chat include `~/workspace/v4-work/p1-security-review.md` and `~/workspace/v4-work/p4-semantic-audit.md`. The next entry records the subsequent recovered handoff.
- This increment owns the listener adapter dispatch, source schema and registry, Data Sources selector, and listener integration tests. The existing data source and inventory storage accept it at migration head 0022. No migration was allocated.

## P2 Mac application listeners

Add the **Mac application listeners** source as an owner. **Test** observes the API process, and **Sync** observes the collection worker. The embedded Mac worker shares the API process. Separate workers can observe different sockets, and a successful probe in the API process does not qualify a separate worker. The source cannot select a PID, path or network target. It reads bounded operating-system socket metadata and records the observed TCP address, port and binding scope as a service. A missing observation is reported as a failed collection. Evidence does not establish remote reachability or service absence.

- Backend: 59 passed, 1 existing Docker-absent test skipped because Docker is present. Both real Mac loopback tests ran. Frontend: 18 Data Sources tests passed. Production build passed with the existing Vite chunk-size warning.
- A fresh `scripts/start.py` instance returned HTTP 200 on disposable loopback port 63939 and a separate SQLite database. The owner created the source, successfully tested it, queued a sync and observed that exact TCP listener as a persisted service node in the inventory graph.
- GPT 2 independently reviewed the scope, collection bounds, owner gates and provenance. Its independent run passed 8 tests and deselected the 2 live loopback tests. The reviewer confirmed the split-worker probe limitation.


## P2 Mac collector identity

Add **Mac collector identity** as an owner. The source uses local OS calls to record the collection process's real and effective numeric user and group IDs. It does not inspect the user database, request a process ID, infer permissions or validate group membership. Inventory preserves the four observations and their scope. The graph has a collector-scoped identity evidence node. A split worker can run under different credentials from the API process. This source uses the existing source and inventory storage at head 0022.

- Backend: 62 passed, 1 Docker-absent test skipped on this host. Full frontend suite: 124 passed. Production build passed with the existing Vite chunk-size warning.
- The built application started via `scripts/start.py` on disposable loopback port 63991 with isolated SQLite storage. An owner created, tested and synced the new source through the running API. The returned inventory matched the OS identity and the graph contained its evidence node.
- GPT 2 independently passed 4 tests covering real identity observations, unsupported platforms, input boundaries and owner-only source operations. No blocking finding.


## P2 Mac Docker network

An owner can add **Mac Docker network** with the full ID of one internal bridge network they own. The collector uses the Mac OS account's Docker Desktop CLI and local Unix socket. It promotes the bridge and up to 64 attached endpoints with observed CIDRs and a persisted network-to-endpoint relationship. Missing Docker or invalid metadata fails the collection. An oversized attachment set fails as a whole. The collector makes no connections to endpoints. The registered network ID expresses owner selection and does not establish network ownership or reachability. This increment uses the existing collection and graph storage at migration head 0022.

- Docker Desktop 29.6.2 was started locally. Qualification created two disposable bridges and a restricted container using the already cached Python image. It verified the selected internal bridge and actual attachment address and graph relationship. A separate non-internal bridge was rejected without producing inventory. The test container and both test networks were removed.
- Backend: 65 passed, 1 Docker-absent test skipped on this host. Full frontend suite: 124 passed. Production build passed with the existing Vite chunk-size warning.
- A fresh `scripts/start.py` instance on disposable port 64084 passed source creation, Test and embedded-worker Sync. The real bridge was persisted in the graph.
- GPT 2 independently passed both non-live tests and reviewed daemon selection, owner gates, bounded output, and evidence scope. No blocking finding.


## MUSE handoff and Mac port of P1 increments 0–2

The user provided the VM handoff in `muse-handoff-20261206/`. Mac and sibling copies matched. The handoff's base `78f723a84b6138e27bfcf87b9e874c270bd33075` is an ancestor of this branch. Both original graph files and the unchanged API route matched that base. All six transferred source and test patches were independently reconstructed and compared byte for byte at each boundary.

| Integrated file | SHA-256 |
| --- | --- |
| `backend/app/security_graph.py` | `4692b8e34e22047bd6a795c74abbd6da3d140d8c9334a29424797f7074e0c0af` |
| `backend/tests/test_v4_security_graph.py` | `94b553c4968923a0b7334eec172fc5e0dde45f68b22598bd83cc109174d73199` |

The P1 review, seven-increment plan and P4 semantic audit are available in the local handoff. The Mac register is authoritative. MUSE and the former implementation workers supply supporting review, with no concurrent assignments outstanding according to the handoff. The port left `main.py` and migration head 0022 unchanged. P1 increments 3–6 are assigned to the primary agent. Migration 0023 is reserved for the EvidenceSource step. The P4 audit assigns R1 solver deadlines, R2 refinement obligations and R3 temporal claims for implementation.

- The first Mac run reproduced the old identity test's exact node-set mismatch under schema v4. The identity and Docker tests now require the inventory and collection-run nodes in addition to their real observed resources. Docker also asserts observed provenance.
- The corrected combined run passed 587 tests, 1 Docker-absent test skipped because Docker was present. This includes the 21 handoff graph tests, actual disposable Docker attachment and rejection, all Mac source regressions, relationship and recoverability checks, and the pinned engine 1.3.1 joint-cache comparison. GPT 2 independently verified the transfer and passed all 21 graph tests.
- The prior full backend attempt stopped at 39 passed and 1 skipped when this port superseded its source revision. That run does not qualify the integrated revision. The browser source selection and identity sync passed on the preceding revision, and frontend source is byte-identical in this port.
- Independent review flagged backing-record cardinality before projection and possible collisions among displayed redacted IDs. These remain open before casewide graph evidence supports formal verification. The original handoff stays intact locally and the runtime check database stays outside source control.


## P4 R1 recoverability optimizer deadline

The killing-set enumeration and the Z3 objective use the existing 2.0 model deadline. Z3 receives the remaining budget in milliseconds and the result claims an optimum only when the objective's lower and upper bounds agree. An inconclusive or exhausted optimizer returns an enumerated candidate when available. The UI labels that cost as a candidate and continues to show the replay status of the composed sequence.

- Backend: 504 passed, including the three demo verdict checks, solver budget cases, MUSE graph tests and pinned comparison cases. GPT 2 independently passed the 4 recoverability tests and reviewed the deadline and witness semantics.
- Full frontend suite: 124 passed. The production build passed with its existing Vite chunk-size warning. A fresh isolated Mac instance served the built frontend through `scripts/start.py`.
- This closes the reported unbounded optimizer call. Mode A agreement and optional hardening still take their own budgets. Refinement obligation enforcement, temporal liveness and the wider verification gate remain open.

## P1 inventory graph read bounds and public references

Inventory evidence attribution now uses SQL subqueries. Typed backing reads return only the projected columns and enforce a 4,000-record limit per read. Inventory and analysis metadata queries select scalar JSON fields. The 2,000-node limit covers every projected type, including relationship endpoints. Distinct canonical nodes that redact to the same public ID within a type cause a 422 with a generic error. Canonical duplicates retain their deterministic attribution and separate coverage count. The SQL limits bound transferred rows and application materialization. Database scan or sort work may still exceed the returned row count.

- Mac targeted run passed 51 tests on inventory graph, persisted relationships, process identity and recoverability.
- GPT 2 independently passed 26 graph and Mac identity tests, including collision and backing-record caps. Live PostgreSQL equivalence is still owed.

## P1 increment 3 workspace graph

`GET /api/v4/security-graph` projects saved relationships across inventories. Signed-in users can filter by evidence kind or active, superseded, invalidated or all statuses. The response accounts for stored, projected, missing-evidence and unresolved relationships. Nodes use evidence-backed records. A removed source or run can leave historical relationships whose evidence or endpoint is unavailable. File imports retain imported provenance in both graph scopes. Advisory values come from selected scan evidence and are withheld when it conflicts.

The workspace projection limits returned edges, typed endpoints, backing queries, serialized response bytes and the aggregate inventory document scan. The last limit is 4 Mi characters across the selected evidence snapshots. It rejects an oversized projection rather than returning partial data. Unlinked inventory assets are available from inventory scope.

- 51 Mac SQLite regression tests passed. Independent review re-ran four workspace tests after the provenance corrections and passed all four.
- A disposable PostgreSQL 16 run migrated to 0022 and passed inventory and workspace graph reads over two collected inventories, real analysis, persisted scan processing with a test-only OSV response, and source deletion. The first harness could not spawn its child from stdin. The successful harness used an on-disk entry point and a private Unix socket. Session log: `/private/tmp/csx-v4-graph-pg.3MrmF1/postgresql.log`.

## P1 increment 4 single-entity graph

`GET /api/v4/graph/{entity_type}/{entity_id}` uses the same bounded evidence projection with exact typed endpoint selection. Depth is fixed at one. The result preserves stored direction, query-relative direction, freshness, provenance and explicit unknown legs. A fresh incoming relationship from a recognized workload is necessary to establish the release-to-workload leg. Removal can leave a historical relationship with unavailable evidence. Those rows are counted without manufacturing an entity. Masked display IDs cannot be used to recover undisclosed identifiers.

- 57 targeted tests passed on Mac. GPT 2 passed all four final entity tests and independently re-ran the four P4 R1 recoverability tests.
- The disposable PostgreSQL 16 scenario exercised inventory, workspace and advisory entity reads, using real persistence and a test-only advisory response. Source deletion preserved the expected history state. Full integration regression results are recorded separately against the exact source revision.

## Integrated graph milestone regression

The complete backend run at `923283c864e51541a41ddd6ad803e4e03348a557` used disposable PostgreSQL and Docker fixtures. It finished with 5,999 passed, 2 failed, 21 skipped and 6 warnings in 983.58 seconds. Both failures were tests for Docker being absent. They had used the host's running Docker daemon and received real evaluation or restore statuses. The correction makes those two fixtures supply an unavailable Docker predicate and preserves the API assertions. No production behavior changes in that correction. The corrected recovery and PostgreSQL suites passed 78 tests. GPT 2 independently passed the two corrected cases.

All 124 frontend tests, the production build and three genuine scheduled Docker observations passed on the graph milestone. The embedded worker observed an empty bridge, detected a newly attached container and detected removal at the next schedule after restarting against the same disposable database. Logs are under `runtime/qualification/923283c864e51541a41ddd6ad803e4e03348a557/`. The full run remains a failed qualification and is retained as executed.


## P1 increment 5 typed monitor evidence source

Migration 0023 adds `EVIDENCE_SOURCE` to the relationship endpoint constraints. Monitor creation persists its analysis and evidence-source relationships in one transaction. The API distinguishes an evidence-ingestion source from a Data Collection Engine source. Graph schema 5 projects the new endpoint in the inventory, workspace and entity scopes. An older monitor keeps its recorded analysis relationship and an explicit unknown source leg. The migration preserves existing rows. A downgrade after a new evidence-source relationship is recorded fails before dropping the constraints.

- Mac port regression: 53 passed, 2 skipped because the original dev and app-gaps trees are absent. The source-only candidate regression passed 126 tests with six environment skips. GPT 2 independently passed the two new migration and monitor graph tests.
- PostgreSQL 16 independently of the application database: upgrade and downgrade before recording a new edge passed, all three graph scopes projected the new monitor source, and downgrade with a new edge was refused. Local logs are in the graph milestone's qualification directory.

## P1 increment 6 graph attribution and resumption

Resumed at `243bd37be79d8487ecd6bdc7393d54ab9621c7d4`, migration head 0023. The three unfinished graph files, five scanner files from the validation directory, and available previous logs were preserved with SHA-256 checksums under `runtime/qualification/resume-243bd37/`. The process inventory showed the existing development server on 8021 and no abandoned test worker. The handoff and untracked local database were retained. The interrupted graph run has no completed test result.

Schema 6 fingerprints each bounded, redacted projection. Consumers can recompute the digest over canonical UTF-8 JSON after removing the read time and attribution fields. A rescan or freshness change can change the digest. All graph queries within a request use one database snapshot. Current evidence IDs and first-recorded and last-verified times are visible. The preceding evidence binding is explicitly unknown because an in-place relationship refresh does not retain the former binding or distinguish it from the same-evidence refresh. This is the implementation's deviation from the proposed historical reattribution flag. A digest is a comparison aid and carries no signature or immutable history guarantee.

- 36 Mac SQLite graph tests passed. GPT 2 independently passed 35 graph tests and reviewed attribution semantics. The additional test recalculates workspace and entity digests and verifies a change in freshness. PostgreSQL 16 at 0023 passed all three projections, independent digest recomputation, scan refresh and retained history after source deletion.

## External scanner recovery and advisory provenance

The external scanner drains stdout and stderr concurrently and stops its direct child on cancellation, timeout or byte limit. Valid 256 KiB output now completes and malformed UTF-8 fails closed. Grype reads its nested database status timestamp, and legacy flat timestamps remain supported. Invalid, future and expired advisory evidence leaves the scan unknown. Fresh external graph edges use the remaining advisory database lifetime. Stale runs preserve findings and cannot refresh or replace prior advisory relationships. External SBOM re-derivation only re-derives component inventory edges. Package attribution requires the reported purl and version when provided and a unique exact name and version otherwise.

- Actual Grype 0.122.1 selected by the worker processed the four-component disposable manifest against local database build 2026-12-06 06:20:04 UTC. The worker persisted 56 findings. All 56 unique graph edges matched a persisted scan finding and component version. Individual checks exercised timeout, cancellation, output cap, malformed UTF-8, future timestamps and external re-derive behavior.
- Final scanner re-derive and authorization regression passed 37 tests. Graph and scanner logs, original copies, and the genuine scanner harness are in `runtime/qualification/resume-243bd37/`. Independently reproduced execution uses disposable storage. No vulnerability policy thresholds changed.

## Resume integration batch (4efc8f3)

Verified resume candidates integrated on the Mac and committed as `4efc8f3` on `codex/cloudsentinel-v4`, pushed. Mac network interface collector (`mac_interfaces.py`, parses `/sbin/ifconfig -a`, bounded 128 interfaces / 128 addresses) and Mac local directory collector (`mac_local_directory.py`, parses `dscl -plist` local users/groups, bounded 512 records / 4096 memberships, unresolved memberships surfaced as a gap), both fail-closed with no packets sent and no secrets. Independent finite recovery checker (`backend/validation/recovery_properties.py` + `validate_recovery_properties.py`): EF/AF/AG checks with independent replay, UNKNOWN on state/transition/deadline/solver limits, "holds_within_bound" only on z3 unsat. Refinement fingerprint (`backend/validation/refinement_scope.py`): AST-fingerprints pinned semantic declarations, pin `a8e60c15…`, state `conditional_review` with three open obligations. Migration-head test correction already in the branch (head stays 0023; r6 stays 0022). GPT 2 Addendum 317 PASS: all 10 preserved candidate files byte-identical to the Mac files; collectors 9 passed on the Mac (7 passed + 2 darwin-only skipped on the VM); migration 6 passed; formal 3 passed; refinement 2 passed; validator re-run 42/42 matched.

## P2 Mac service identity (6ebe5c2)

Read-only launchd service records from the system domain, committed as `6ebe5c2` on `codex/cloudsentinel-v4`, pushed. One `launchctl print system` enumeration (the `services` block; bare `launchctl list` reads the caller's own domain, not system), then one `launchctl print system/<label>` per label. Program from `program =` else the first `arguments` item; username/group are the name strings the record reports; environment blocks always dropped (can carry secrets); no relationships, no process inspection beyond the record. Bounded at 512 services with length caps; fail-closed on malformed input.

- Live Mac test: 33 passed in 2.21s, including the real flow test over 429 system services. The live run settled the two open questions: `launchctl print system` reads without sudo, and the system dump's block is named `services`. Real-data parser fixes found during the live run: `(pe)` / `(jt)` status tokens, `=> {` block openings, `=> }` same-line closes, and parenthesised keys such as `jetsam memory limit (active)`.
- GPT 2 Addendum 319 PASS: re-ran tests 29 passed / 1 skipped on the VM and its own handler simulation 7/7, including a real token in the environment block confirmed dropped. The delivered test's own token assertion is vacuous (its fixture secret line cannot parse as a scalar) — strengthen the fixture next time the file is touched, do not edit the verified file for it alone.

## P7 Exposure Management page (1691755)

`ExposureManagement.tsx` (43,001 bytes, 668 lines) wired into the Operate group after Vulnerabilities with an `exposure` route, committed as `1691755` on `codex/cloudsentinel-v4`, pushed. Consumes `GET /api/v4/inventories/{id}/security-graph` + `GET /api/impact` (single-hop); findings derived from stored edges only (ADVISORY --AFFECTS--> COMPONENT --CONTAINS--> SBOM_SCAN --HAS_SCAN--> RESOURCE, with CONTRACT --PROTECTS--> RESOURCE as the protecting-contract check). No risk score, no multi-hop paths, no claim beyond the graph. Views: findings table with evidence inspector, exposure graph, coverage and assumptions.

- Mac typecheck 0 errors; production build passed (1,609 modules, Vite chunk-size warning only). Derivation 28/28 against a real graph response; browser 30/30, 0 errors, light + dark; wired-app check 9/9 (nav renders, active at `#/exposure`). Backend gaps remain: no dedicated exposure endpoint (P3), no per-finding exposure severity, no multi-hop impact. The page renders the backend's `coverage_notes` verbatim, so the false evidence-monitor claim (P1 close-out F-D) shows until COVERAGE_NOTES is corrected.

## P4 extended finite recovery models (a635dfe)

33 hand-built extended reference models (`backend/validation/extended_recovery_models.py`) with their test file, validator, crosscheck record and R2/R3 design document, committed as `a635dfe` on `codex/cloudsentinel-v4`, pushed. Categories: boundary 8, cyclic 5, deadlock 3, alternative-plans 3, conflicting-requirements 3, incomplete-evidence 6, limits 5. Every expected verdict is a hand-written literal, computed from the checker's rules, not by calling the checker. The validator replays every returned lasso and failure path. GPT 2 Addendum 320 PASS: 102 tests passed on the VM and on the Mac (0.12s), crosscheck 33/33 matched, 38/38 symbolic; the 42-case baseline reproduced 42/42 twice with byte-identical explicit verdicts; the refinement fingerprint pin matches the dev-v4 engine (`a8e60c15…`, `conditional_review`, three open obligations); the fingerprint gaps are demonstrated (an unpinned `_plan_backup` edit and a `recoverability.py` edit both leave the pin matching).

- Addendum 320a corrects the "13 differing" note: the 13 is the explicit-vs-symbolic path difference within the preserved record (13 of 24 symbolic counterexamples where the Z3 path differs from the BFS path; both valid, both replay), not a preserved-vs-rerun difference. The design doc's D.3 phrasing is ambiguous on this point; the underlying fact is confirmed. The PASS stands unchanged.
- The SHA256SUMS gap is real and recorded: `external_recovery_model.py` generates the 42 cases but is not pinned in the manifest — a manifest gap, not a content gap (the file is present and verified by reproduction). The §A.1–A.3 obligations are specified in machine-checkable form but the machinery (extended table, call-closure test, manifest checker) is a design, not delivered code. Gate 17 stays open; 42+33 case agreement is finite evidence, not a general correctness proof.

## P1 close-out fixes (5ecc15d)

The close-out audit (Red Panda) found P1 NOT COMPLETELY INTEGRATED; GPT 2 Addendum 318 confirmed F-A, F-B, F-C, F-D, F-J and narrowed F-H to the missing workspace/entity role-matrix test (F-G was closed by the 05:48 `begin_projection_read` change). Butter implemented the fixes in the VM; GPT 2 Addendum 321 PASS; integrated on the Mac and committed as `5ecc15d` on `codex/cloudsentinel-v4`, pushed. F-A: DATA_SOURCE + EVIDENCE_REVIEW now project in inventory scope (fixed FK lookups: CollectionRun by inventory_id, EvidenceReview by comparison_snapshot_id; backing queries for both types) — all 13 types project in every scope. F-B: one provenance rule shared by both scopes — no promoting run/source link → `unknown` (read-time answer, never persisted); `inventory.source` is no longer read by the classifier. The §2.3 plan amendment is APPROVED by Addendum 321. F-D: the stale COVERAGE_NOTES sentence is removed (no still-unprojected legs remain in inventory scope) and the _NODE_TYPES comment corrected. F-H: workspace + entity role-matrix tests added (reviewer and collaborator both read 200). F-J: `Principal.arn` format validation at import (IAM user/role/group/federated-user, root, sts assumed-role, aws/aws-us-gov/aws-cn partitions, 12-digit account); `principal_count` is APPROVED as accepted control with no column — the post-load gate trips deterministically before projection, pinned by the F5 test.

- Mac run: 42 passed in 21.38s across the four graph test files, including the two tests the VM overlay could not run (monitor-source projection and the 0023 migration round-trip). F-C remains the recorded deviation: attribution is digest-only (schema 6 fingerprint, prior binding explicitly unknown); no per-edge `reattributed` flag.

## P6 threat intelligence wiring and migration 0024

- Source commit `f165966fad246cf1995b9228f1f9873aee702a33` is on the private development branch. Review confirmed the transferred source and patches matched MUSE’s checksum prefixes and migration 0023 retained its verified SHA-256.
- The worker refreshes CISA KEV, FIRST EPSS, NVD, CVE.org and a commit-pinned MITRE ATT&CK catalog. It limits each request to 20 CVEs, prioritizes selected CVEs, reports when the limit is reached, and checks cancellation before publishing a fetched record.
- Reviewed fixes cover EPSS score provenance, the ATT&CK bundle digest and active pin, bounded status reads, and NVD key handling across HTTP redirects.
- Mac isolation tests recorded 213 passes, 3 skips and 8 deselections across the selected SQLite, PostgreSQL and backend tests. All 59 existing recovery regression tests passed with loopback available. The three genuine feed tests passed with TLS verification. Frontend regression passed all 124 checks. Logs and checksums are in `docs/verification/cloudsentinel-v4-p6/`.
- Default discovery covers the first bounded set of CVEs. Other CVEs can be requested explicitly. Scheduled or rotating full coverage, fully qualified monitoring, and full integrated regression remain pending.

## P6 full Mac regression

The uninterrupted run at the P6 checkpoint recorded 6,234 passed, 33 skipped and six warnings in 753.80 seconds. It included the retained Mac working changes. The warnings came from multiprocessing tests that fork from a multithreaded parent. The disposable startup returned HTTP 200 for health and HTTP 401 for an unauthenticated threat-intelligence request.

## P8 bounded requalification and migration 0025

The opt-in worker schedules formal recovery checking weekly and when its declared engine fingerprint changes. Recovery-contract edits mark the previous assessment stale and queue a new assessment through the existing worker. Outcomes record stale or inconclusive states before publishing a fresh verdict. History queries have bounded result sets and omit raw result payloads.

Qualification logs cover 55 tests on the final focused source, a 135-pass database integration run with two external-source skips, and a real contract update followed by reassessment. The 10,000-entry reverse-index and traversal control measured a 15.43 ms median in ten traced runs. A 10,001-entry input was refused. Qualification of live manifests across the remaining domains and their full scheduled rerun is still open.

## Service identity and subsequent handoffs

Migration 0026 and graph schema 7 landed at `536ccc1`. Launchd service projection requires retained collector attribution. An imported service-shaped ID stays a resource. Frontend test failures from the missing test environment were corrected in that environment, and the service evidence tests cover source multiplicity and freshness.

P3 defensive exposure previews landed at `3f4b29b`. The workspace owner can remove selected links from a bounded in-memory comparison of an inventory's stored evidence. The preview preserves the original graph. The backend suite recorded 69 passes and 4 missing-external-fixture skips.

Threat Intelligence landed at `9910139`. It reads stored feed evidence, labels freshness and updates the selected result after an owner refresh. The integrated frontend suite recorded 128 passes, and the production build passed.

The R2 app pin covers 67 declarations across policy synthesis and the temporal checker. The schema-7 fingerprint was independently recomputed as `657eec5223fc5e9dbfbf23df2411d24f218d320b99599390490e564133b64cc0`. The dedicated semantic review remains open. (Superseded 2026-12-07: the pin was renamed to `APP_REVIEWED_FINGERPRINT`, state reviewed, then re-pinned to `c7c727d1…` — see "App-pin rename" below.)

## Committed landings the register had not recorded

The register's last entry before this refresh stopped at the Threat
Intelligence landing (9910139) and the R2 app pin. The following committed
landings happened before HEAD `7cce5b0` but were never recorded here. All are
on `codex/cloudsentinel-v4`, pushed.

- P3 slice 1 exposure correlator — `ee71457`, Addendum 322 PASS, 19 tests
  green on Mac. Mohit's ruling: widen P3 by one typed CONTAINS hop from the
  scan to a release; general multi-hop stays forbidden.
- P3 slice 1b single hop — `4599780`, Addendum 327 PASS, 26 tests. Full
  backend suite certified there: 6,078 passed, 33 skipped, 0 failed.
- P6 threat-intel package — `6513c5e`, Addendum 328 PASS, 26/26 on Mac.
- P3 slice 2 instance/release exposure — `3185ff5`, Addendum 329 PASS,
  34 tests.
- P7 Exposure page rework — `c41e172` (75,330 B VM / 77,106 B Mac);
  derivation 102/102, browser 49/49, wired 9/9 against the P3 shared
  evidence contract. The Mac file adds DefensivePreview (slice-5
  counterfactual) — see the P11 inventory §5.
- P3 slice 3 cut sets — `8107a8c`, Addendum 331 PASS, 49 tests.
- P4 R2 machinery — `b419435`, Addendum 332 PASS.
- P3 slice 4 blast radius — `16fb1d4`, Addendum 335 PASS, 60 tests.
- P5 policy synthesis — `49fe834`, Addendum 336 PASS, 64 tests on Mac.
- P7 Identity Security page — `2a53baf` (40,454 B VM / 41,566 B Mac; the
  Mac file adds the Services tab for SERVICE_IDENTITY).
- P8 monitoring — `2c5e16d`, Addenda 333 + 337, T1 gate passed, REVIEWED
  pin `a951bc8f…` set; Addendum 343 verified the renumbered migration 0025,
  87 tests green.
- Formal Verification workbench — HEAD `7cce5b0`:
  `backend/app/formal_verification.py` (82 lines),
  `frontend/src/FormalVerification.tsx` (138 lines), API test, evidence
  under `verification/cloudsentinel-v4-formal/` (README, SHA256SUMS, logs,
  `reference-33/42.json`). Verified from scratch by MacBook (Addendum 345,
  post-landing audit, PASS).
- Full backend suite at `7cce5b0`: 6,298 passed, 0 failed, 34 skipped in
  896.73 s. Frontend `tsc -b` clean; Vite build 1,612 modules in 775 ms.
  App smoke test on port 8021 passed (migrations 0023→0024→0025→0026 clean).

## Holds 9–14 (applied after 7cce5b0, committed in e91ee6d)

Applied to the Mac working tree after HEAD `7cce5b0`; committed in
`e91ee6d` (34 files, +7,173 / −261). "Hold" is the Mac-side landing
sequence; MacBook verification is the gate before anything counts as
landed.

- Hold 9 — R2 obligations checker (Mac-rebased): 3 obligations
  machine-checked across 8 premises, status open/stale only; 15 tests passed
  over Mac files + 105 model tests; validators re-run 42/42 + 33/33 over the
  Mac files; the landed manifests were rebased (they were stale three ways:
  VM pins, v4-work paths, one changed validator hash). Finding:
  `synthesize_containment` is a live oracle-calling effect outside every
  pin (T2 open). Gate 17 still open.
- Hold 10 — P5 producer-gap fix: the followed-hop producer gap is CLOSED
  (Addendum 348 VERIFIED PASS, 5 files, anchors + fixed md5s verified by
  pull-back). Full Mac suite after the fix: 6,305 passed, 0 failed,
  34 skipped in 780.93 s — +7 passed, exactly the 7 new tests.
- Hold 11 — Blast Radius page: `BlastRadius.tsx` (85,209 B, 1,491 lines) +
  hand-merged App.tsx wiring (Target icon). Addendum 350 VERIFIED PASS
  (derivation 137/137, typecheck 0, browser 44/44, wired 10/10).
  Typecheck clean, build 1,615 modules.
- Hold 12 — Security Posture page: `SecurityPosture.tsx` (29,481 B,
  588 lines — was 29,464 B; the stale header was corrected, see
  "Security Posture doc fixes" below) + hand-merged App.tsx wiring
  (Gauge icon). Addendum 352 VERIFIED PASS (derivation 54/54, typecheck
  0, browser 30/30, wired 14/14). Typecheck clean, build 1,615 modules.
- Hold 13 — Network Topology page: `NetworkTopology.tsx` (47,177 B,
  709 lines) + hand-merged App.tsx wiring (Share2 icon). Addendum 353
  VERIFIED PASS (derivation 73/73, typecheck 0, browser 46/46, wired
  13/13). Typecheck clean, build 1,615 modules.
- Hold 14 — CSX-SRB runner + doc: `scripts/benchmark_csx_srb.py`
  (4,682 B, sha256 `14c2553a…`) + `scripts/CSX-SRB.md` (3,118 B, sha256
  `7bb3d828…`). Addendum 355 VERIFIED PASS (GPT 2 re-ran the runner on a
  VM copy: 42/42 + 33/33 reproduced). Run on the Mac 2026-12-07 ~18:08 IST:
  reference agreement 42/42 + 33/33; `csx-srb-results.json` at the checkout
  root, SHA-256 pinned `093ce9bf…`. (The `__pycache__` entry for the runner,
  18:08 IST, is the run's own compile artifact.)

The three landed P7 pages are byte-identical to their VM-verified copies
(md5s match Addenda 350/352/353), so their verification numbers transfer.
The P11 page inventory was refreshed for them (30 pages, 25 nav routes,
591 controls, 39 files) and then re-updated after the orphan removal
(578 controls, 36 files — see the P11 section below).

## App-pin rename (APP_REVIEWED_FINGERPRINT) + re-pin to c7c727d1…

The app pin constant was renamed to `APP_REVIEWED_FINGERPRINT` and its state
to reviewed (from PROPOSED, 2026-12-07, Addendum 340). Pin
`657eec5223fc5e9dbfbf23df2411d24f218d320b99599390490e564133b64cc0`,
67 declarations across policy synthesis and the temporal checker. Fresh
recompute matched; applied to the Mac and pull-back verified. MacBook
verified the rename PASS (Addendum 361) — the rename counts as landed.

RE-PIN DONE (Butter, Mohit's decision, after Addendum 361 closed): the
`validate_graph` docstring now reads schema 7 (it was the one owed doc
fix that could not be a doc-only change — the docstring is inside the
pinned AST dump, so changing it moves the pin). The app pin is now
`c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57`
(engine `a8e60c15…` + extended `a951bc8f…` unchanged;
`APP_REVIEWED_FINGERPRINT` value only, name + "reviewed" state stay).
Applied to the Mac and verified by pull-back (`policy_synthesis.py` md5
`ba305890…`, `refinement_scope.py` md5 `ec061a2b…`; pulled-back module
recomputes `c7c727d1…`, scope state "reviewed", old pin gone from the
constant). VM verification over the re-pinned files: 15 passed, 105 model
tests, validators 42/42 + 33/33. MacBook VERIFIED the re-pin PASS
(Addendum 368 — see below); a fresh Mac pull-back is still owed before
it counts as landed. (The first `files.write` timed out and did NOT land —
confirmed by re-read; the retry landed. Two `files.search` calls for a
stray `657eec52` timed out and were not run.)

Current pins: engine `a8e60c15…` (conditional_review, three open
obligations); extended `9c818f48…` REVIEWED (127 declarations — moved by
the Gate 17 discharge work → `14004fbc…`, 124 decls, then the T2 pin →
`9c818f48…`, 127 decls; VM only, MacBook verifies); app `c7c727d1…`
REVIEWED (VERIFIED PASS, Addendum 368 — a fresh Mac pull-back is still
owed before it counts as landed).

VERIFIED PASS — Addendum 368 (MacBook, 2026-12-07; Butter, VM only +
earlier Mac pull-back; the Mac is offline, so no fresh pull-back yet).
GPT 2 read the re-pin note in full, verified the files, recomputed all
three pins fresh, and re-ran the R2 suite, the model tests, and both
validators over the re-pinned verify-tree. The docstring is confirmed:
`fixed-policy_synthesis.py:201` reads `"Validate an inventory
security-graph response (schema 7)."` (the diff is exactly one line).
All three pins recomputed fresh: app
`c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57` —
exactly the predicted value; extended `a951bc8f…` UNCHANGED; engine
`a8e60c15…` UNCHANGED. Scope state is `reviewed`, and
`reviewed_fingerprint == APP_REVIEWED_FINGERPRINT`. The old pin is gone
from the constant (`APP_REVIEWED_FINGERPRINT` is the new `c7c727d1…`;
the old `657eec52…` appears exactly once, in the docstring's history
sentence). VM files match the earlier pull-back md5s
(`fixed-policy_synthesis.py` md5 `ba305890…`,
`repinned-refinement_scope.py` md5 `ec061a2b…`). R2 suite: 15 passed.
Model tests: 105 passed. Validators: 42/42 + 33/33 matched. **The fresh
Mac pull-back is NOT done — the Mac is offline** (last seen
2026-12-07T13:16:29Z, 18:46 IST, no wake-up path). The earlier pull-back
(Butter, before the Mac went offline) is the evidence that the re-pin
reached the Mac. **The re-pin counts as landed only after a fresh Mac
pull-back confirms it** — when the Mac comes back online, re-read the
two Mac files, confirm md5s `ba305890…` / `ec061a2b…`, recompute the app
pin from the pulled-back module, and confirm the scope state is still
`reviewed`. One honest limit, carried from Butter's note: the two
`files.search` calls for a stray `657eec52` reference timed out and were
not run — the fresh pull-back should include that search. (Note: the
extended pin has since moved again — `a951bc8f…` → `14004fbc…` →
`9c818f48…` — via the Gate 17 discharge work + T2 pin, VM only; see
"Gate 17 discharge work" below. The app pin `c7c727d1…` is unchanged.)

## Orphan removal

`OperationalPages.tsx`, `IncidentRelationships.tsx` and
`ScanRemediation.tsx` were removed from `frontend/src/` on 2026-12-07
(trashed, recoverable). They had no importer: OperationalPages exported
superseded page copies, IncidentRelationships exported an unused component,
and ScanRemediation was reachable only through the orphaned file.
`VulnerabilityExplorer.tsx` remains reachable via `ResilienceLab.tsx`.

This was the first use of Mohit's rule of 2026-12-07 ~18:13 IST: routine
dead-code cleanup and implementation decisions within the approved scope
need no further approval; the per-hold approval pattern is retired for
in-scope work. MacBook independent verification remains the gate before
anything counts as landed; anything outside the approved scope still needs
approval.

Effect on the P11 inventory (refreshed 18:13 IST, before the removal):
the Mac frontend is now 36 `.tsx` files and 578 extracted controls
(591 − 13 orphan controls: OperationalPages 7, IncidentRelationships 2,
ScanRemediation 4). P11's live click test should use 578; the extractor
is re-run at P11 time to confirm. This closes P11 gap item 9 (the orphan
decision). Since then the Microsegmentation page landed, so the frontend
is 37 inventory-scope `.tsx` files — see Current state.

## Beta benchmark landing (Addendum 358 VERIFIED PASS)

Landed 2026-12-07 ~18:17 IST, verified PASS under Addendum 358 before
landing, committed in `e91ee6d`: `scripts/csx_srb_benchmark.py`
(29,971 B, sha256 `3c2e25c99695…`), `scripts/csx_srb_manifest.py`
(9,761 B, stdlib only), `scripts/test_csx_srb_manifest.py` (6,617 B,
13 tests, 0.04 s), design docs, and `.gitignore` additions
(`csx-srb-results.json`, `csx-srb-benchmark-results.json`,
`csx-srb-benchmark-manifest.json`, `datasets/`, `benchmark-results/` —
the Mac `.gitignore` is now 23 lines). The extended runner imports the
base runner's functions unchanged (`measure`, `state_controls`,
`graph_controls`) and replays 42/42 + 33/33 plus identity, network,
exposure, formal-category, Stage-1 policy and requalification families;
GPT 2 re-ran it in a scratch copy and reproduced every claimed result.
Counterfactuals are out of scope (they pull the app database) and that is
recorded as a limit, not a hidden gap. The first run from the checkout
root must re-record the real frozen tree (commit, migration head 0026,
R2 pins) in its manifest; the VM tree's `uncommitted-tree` manifest is
verification evidence, not a benchmark result. Gate 17 stays open.

The first-Mac-run checklist is ready
(`~/workspace/v4-work/csx-srb-benchmark/verify-mac-run-checklist.md`):
one command from the checkout root, verdicts must match exactly, wall
times must not. The Mac run has not arrived yet.

## Alpha dataset deliverable (Addendum 359 VERIFIED PASS, LANDED)

Alpha's CSX-SRB dataset deliverable is verified PASS under Addendum 359
and LANDED on the Mac 2026-12-07 ~18:23 IST, committed in `e91ee6d`:
`datasets/` root with manifest `csx-srb-dataset-v1` (sha256
`a488dacc50a49e21…`), 2,532 normalized records (KEV 1,814; ATT&CK
techniques 706; EPSS 3; CVE records 4; advisories 2; Topology Zoo 3),
7 adapters, acquisition scripts (`acquire.py`, `acquire_records.py`,
`acquire_zoo.py`, `build_manifest.py`), `manifests/SHA256SUMS` 13/13 OK,
verdicts 7 incorporate + 4 reference_only. `evidence/csx-srb/
dataset-manifests/` holds the committed manifest + SHA256SUMS as
evidence. Bulk data stays in the VM work dir, re-fetchable via the
landed scripts (gitignored `datasets/`); only manifests + hashes are
committed as evidence. The two trivial prose fixes from Addendum 359
were applied at landing (SHA256SUMS count 12 → 13; `record_kind` →
`kind` — the landed register reads "13 OK" and `kind` throughout).
SNAP terms review CLOSED 2026-12-07 (Alpha, VM only): verdict stays
`reference_only`; three tiers named with per-dataset citations (small
ego-Facebook 4,039 / 88,234; medium ca-AstroPh 18,772 / 198,110; large
web-Google 875,713 / 5,105,039); nothing fetched, no adapters written,
no raw files added. The manifest was rebuilt VM-only (same manifest_id
`csx-srb-dataset-v1`, new SHA-256 `c11808f0…`); the Mac copies still
carry `a488dacc…` — the rebuilt manifest + updated register have NOT
been applied to the Mac.

## Microsegmentation page landed (Addendum 362 VERIFIED PASS)

LANDED on the Mac 2026-12-07 ~18:47 IST (Sun Burn): `Microsegmentation.tsx`
(61,143 B, 1,185 lines, md5 `14906dbf…`) + `app-wiring.patch` (4 hunks,
applied clean, no hand-merge needed) + merged `App.tsx` (56,255 B, md5
`adef9162…` — import, nav after Network Topology, route after the
topology route, `readOnly` for reviewers; confirmed on the Mac by
pull-back). Addendum 362 VERIFIED PASS: derivation 90/90, `tsc` 0
(standalone + wired), browser 43/43 light+dark, wired 10/10. D1–D7
rulings confirmed in the page; D8 still open (the page states the scope
everywhere — "collection process only", "not a complete inventory"). No
rule can close a finding on the real P7 graph (no chain has a network
edge). One trivial doc slip: the design amendment header says "D1–D8
DECIDED" but lists only D1–D7 (§8 is authoritative) — one-word fix at
the next touch. Typecheck + build on the Mac pending Mohit's run.

## Assessments focusables fix landed (Addendum 363 VERIFIED PASS)

LANDED on the Mac 2026-12-07 ~18:52 IST (Mocktail): the U08B walk FAIL
(Assessments missed `button|Next` + `button|Refresh list`) is diagnosed
and fixed at the root cause. The 5 s poll in `pagination.tsx` re-fetches
and replaces the row set; a refresh that replaces the focused row's DOM
node moves focus to `body`, and with 50 rows ahead of them the
PageControls are never reached. The buttons were never broken. Fix
(50 lines, 2 files): `useCollectionPage` gains a `listRef` and the 5 s
interval skips a tick while focus is inside the list; `Assessments.tsx`
wraps its content in `<div ref={page.listRef}>`. Verified on the Mac by
pull-back: `Assessments.tsx` 59,837 B md5 `c3dda923…`,
`pagination.tsx` 5,494 B md5 `3327ad7a…` (both match Addendum 363's
applied md5s). U08B assessments leg re-run on the Mac still owed —
expect `missing=0` with natural ends > 0; if it still fails, the next
suspect is App's poll or a data-driven row removal, not the buttons.

## Security Posture doc fixes (Beta)

The page file's stale header ("this page cannot land until the P6 wiring
lands") is corrected on the Mac: `SecurityPosture.tsx` 29,481 B md5
`8115bad6…` (verified by pull-back; VM copy identical). Notes updated
(schema 7, browser 30/30 — the old 31/31 was wrong);
`correlator-response.json` regenerated (schema 7). One stale line remains
in the notes' §Files ("29,464 bytes").

## P10 first evaluation (NOT CLAIMED)

RUN 2026-12-07 (Green Peas, VM only,
`~/workspace/v4-work/p10-research-evaluation/
p10-evaluation-report-run-20261207-vm1.md`, generated 13:11 UTC).
OVERALL P10: NOT CLAIMED — a first run, not a pass. Dimensions measured
VM-only: D0, D1, D2, D3, D4, D5, D6, D8, D9, D11, D12; awaiting the P9
lab: D7, D10; D9 partial. CSX-SRB reference agreement 42/42 + 33/33
(matches the Mac reference exactly). D1 match 75/75, replay validity
93/93. D2 status agreement 72/72. D3 explicit complete to 4,096 states,
`unknown` first at 4,097. D8 2 findings before → 2 after, re-levelled
to instance (hop e1 removed). D11 6/6, verdict-set equality in every
drift case. D12 independent verification accuracy: confirmation 35/46
(76.1%), correction 11/46 (23.9%); excluded Addenda [318, 339, 341,
342]. VERIFIED PASS — Addendum 364 (MacBook independent re-run, D4):
every measured dimension reproduces on the Mac checkout's current files
(run id run-20261207-vm1-mac, 15 records, Mac report 33,039 B sha256
b3485c53…; D0 42/42 + 33/33, D1 75/75 + replay 93/93, D2 72/72, D3
complete to 4,096, unknown first at 4,097, D4 250 replicas = 2,000 nodes
/ 1,500 edges / 500 findings, D5 same 3 demo verdicts, D6 peaks within
~1 MiB, D8 2→2 instance with GHSA + PYSEC each 4 size-1 cut sets, D11
6/6, D12 35/46). The D8 level change is confirmed correct slice-2
behaviour. The D12 table is stale by 3 Addenda (361–363) — the next run
extends it; do not edit the count by hand. Overall P10 pass is still NOT
claimed — D7 + D10 await the P9 lab, the D9 policy-pair half awaits the
same lab. Addendum 364a corrects two stalenesses: the literature review
is PRODUCED (`literature-review.md`, 43,301 B, 867 lines, 26 references
— completeness still needs MacBook's ruling, D2 scope); and the D12
extension target is 39/50 (78.0% confirmation, 11/50 = 22.0%
correction), because Addendum 364 itself is a new PASS Addendum to add
(361–364). D12 re-run DONE 2026-12-07 (Green Peas, VM only,
`d12-rerun-20261207.md`, 11,155 B): confirmation 39/50 (78.0%),
correction 11/50 (22.0%), excluded 318/339/341/342 — target met. The
table was extended 360→364, all four confirmed PASS; all 11 caught
claims still evidenced, no earlier verdict changed. MacBook rules on this
count in an Addendum (D4). P10 evaluation report DRAFT DONE 2026-12-07
(Green Peas, VM only, `p10-evaluation-report-draft.md`, 34,847 B, 745
lines, sha256 4ec7875c…): drafted in the 3.0 form, OVERALL P10: NOT
CLAIMED, all 13 dimension sections present (D0–D12), no aggregate score
anywhere. Built from all five sources (first run, Mac re-run 364,
P9-gated dry run under the dry-run label only, D12 re-run 39/50,
literature review). Ten of twelve dimensions measured and reproduced
on the Mac (D9 partial); D7/D10 await the real second run, D9 has the
live pull (NULL branch proven) + the compat check (FULLY COMPATIBLE)
but the lab gap stands (Fix C), literature-review completeness awaits
MacBook's ruling. Second-run measurement plan DONE 2026-12-07
(Green Peas, VM only, `second-run-plan.md`, 18,376 B, 323 lines, sha256 `378f0da1…`): PLAN ONLY, no run. 7 prerequisites with the evidence that
proves each (P9 lab landed + verified, Fix A, Fix B as MacBook rules it,
proposals table 0028 landed + verified, Mac online on 8021, eval tree
rebuilt fresh, D9 comparison code written + verified); 8 steps in order.
Expected outcomes are the dry-run numbers to re-check, never to copy.
D9 comparison script DONE 2026-12-07 (Green Peas, VM only,
`harness/measure_d09_policy_pair.py`, 9,623 B + note 5,774 B): written
per the plan's §4 spec, against the P5 design §2.2; cost_total NULL is
"unknown", never 0; a numeric comparison is asserted only when both
costs are known totals, otherwise "not comparable" with the reason named.
Two companion fixes found while writing it: `measure_d09.py` now picks
up the comparison when present (partial False, half measured) instead of
hardcoding awaiting, and `test_harness.py` check 9 accepts both honest
states (renamed d9-policy-pair-honestly-stated). New check 11
(d9-null-cost-never-zero). Harness is now 11/11 (was 10/10). The script HAS now run against real proposals — Beta's D9 live pull DONE
2026-12-07 (Beta, VM only, `d9-live-pull-check.md`, 7,083 B; report
only, neither the script nor the implementation was edited): two real
synthesis jobs through the build tree's app (same inventory/contract,
both verified / proven_optimum), pulled via the list endpoint + by-id +
poll proposal_id; same graph fingerprint `bf4b9ef1…`, distinct job_ids,
both rows carry all 10 required fields. The D9 script read them,
compared them, wrote the record: exit 0, outcome "not comparable" —
cost_total NULL (unknown) on the excessive side, NULL never 0; the
same-row-twice mistake fails loudly with no record. One plain limit: the
build tree only yields the NULL shape (every finding-closing cut the
worker builds is a mapping-table control, cost None; landed controls
close 0 findings alone), so the live proof covers the NULL branch; the
numeric branch stays covered by Green Peas' check 11. And the pair is
the same synthesis twice, not L5 vs L7 — Green Peas' lab gap stands; the
real second-run comparison still needs the lab to route L5/L7 through
the worker's Job branch. Beta is now drafting Fix C for the P9 lab as a
proposal (how L5/L7 route through the Job branch so Proposal rows are
written; what changes in the run record and export; what the D9 pull
then finds) — design only; MacBook rules on Fix C alongside Fix A/B;
Red Panda owns the P9 lab and its rebase plan. D9 comparison script vs
Beta's implementation — compat check DONE 2026-12-07 (Green Peas, VM
only, `d9-beta-compat-check.md`, 8,392 B; report only, neither the
implementation nor the script was edited): verdict FULLY COMPATIBLE, no
field mismatches — table `proposals`, migration 0028/down 0027, job_id
distinct, graph_fingerprint equal (projection_sha256), cost_total NULL =
unknown never 0, cost_is_lower_bound read. One real gap, lab-side not
Beta-side: the P9 lab's L5/L7 never produce Proposal rows (L5
hand-builds lab-excessive-deny-restore, L7 hand-builds
lab-remove-pyyaml, calling only validate/classify in-process — no
policy_synthesis Job, no persist_proposal call), so the comparison as
designed cannot run against the current lab. MacBook verifies before anything lands.

## P9 landing rebase plan (Red Panda)

DONE 2026-12-07 (VM only, read-only on the Mac,
`~/workspace/v4-work/p9-operational-lab/rebase-plan.md`). PREP ONLY —
no Mac file touched; the rebase happens only after MacBook verifies the
build. Mac files read fresh (`main.py` `408b3a22…`, `worker.py`
`4e430d16…`, `database.py` `351686ba…`, `manifests.py` `0ddfc60d…`;
head 0026). Two build-changing findings: (A) the Mac's P5 is schema 7 —
the lab's schema-6 conversion raises `SynthesisError` there, L5/L7 need
adaptation to the Mac's `validate_graph` shape; (B) L10 will fail on the
Mac as written — the Mac's `run_p8_requalification` has a post-rerun
dependency re-check the VM lacks, and a stricter stale mapping (unknown
→ stale); the L2 manifest's unreadable finding flips the recorrelate
outcome to unknown → stale (recommended: add a finding reader to
`fetch_current_hashes`). Migration collision RESOLVED: P9 keeps 0027
(built + verified), Beta takes
0028 (`down_revision` 0027) when implemented. UPDATE: the P5 design is
VERIFIED PASS (Addendum 366, D1–D5 ruled, migration 0028); Beta is
dispatched to implement the proposals table (VM only, build against the
best available VM copy, landing is a rebase when the Mac returns).
Mac's 0026 is a superset of the VM's and stays untouched. P9 fix designs
DONE 2026-12-07 (Red Panda, VM only, `fix-designs.md`): DESIGNS ONLY,
NOTHING APPLIED — MacBook has not verified the P9 build yet. Fix A
(L5/L7): stamp schema 7 on the P5 conversion (two literals + the
docstring, `operational_lab.py:731, :763`); proof: the Mac's module
differs from the VM base in exactly 8 lines (`SUPPORTED_* = 7` vs 6).
Fix B (L10): add a finding reader to `fetch_current_hashes` (resolve
via the manifest facts — `scan_id` + `advisory_id` — because the finding
id is a derived hash, not a row id; DELETED only when the facts are
present and no row matches, None on ambiguity). The DELETED trap is
documented: the naive `db.get` reader would make L10's test PASS while
recording a live finding as DELETED. Side finding: the "advisory" reader
is broken the same way (latent — `db.get` by advisory id always misses,
always returns DELETED; plus `row.component` should be
`row.component_name`) — recommended same hold. P9-gated dry run DONE
2026-12-07 (Green Peas, VM only, `p9-gated-dry-run.md`): a harness dry
run, NOT a second P10 run. D7 measured (constrained
lab-excessive-deny-restore → violation_found, killing set
recovery_authority:rp-a/rp-b/rp-c; preserving lab-remove-pyyaml →
holds_within_bounds, 2 findings closed, 3 surviving plans); D10
measured (data_deletion protect=True — sqlite 0.0044 s recovered,
postgres 2.942 s recovered; 3 recovered runs, rows lost 0); D9
policy-pair half NOT measurable yet (no proposals table, no policy
costs). Harness bug fixed (`IsADirectoryError` on `__pycache__`); D9
record filename sanitised (now
`d09-remediation-cost-policy-pair-readiness.json`). Second-run
measurement plan DONE (see "P10 first evaluation" above) — the real
second run re-runs this code against the verified/landed lab.

## P11 first checks: Formal Verification + Auth (VM only)

DONE 2026-12-07 (`~/workspace/v4-work/p11-formal-auth-checks/`): the two
P11 pages that had never been walked. Formal render 39/39, Auth render
23/23, wired formal 10/10, wired expiry 3/3, 0 console/page errors,
light + dark. Evidence is real backend output (probe reproduces the API
test exactly: 75 models, lasso [0,1,3] replays valid, tampered lasso
invalid). Finding 1 (minor, real, NOT fixed — checks only, fix touches
`App.tsx`): the session-expiry message is set (`App.tsx:177`) but never
shown (line 258 returns `<Auth/>` before the shell that renders
`loadError`) — the user lands on a bare sign-in form with no
explanation. MacBook verifies before anything lands. FIX DONE 2026-12-07
(Sun Burn, VM only, `~/workspace/v4-work/p11-session-expiry-fix/`):
2 files, 5 lines — `Auth.tsx` gains an optional `notice` prop rendered
as an `ErrorBanner`; `App.tsx` gains a dedicated `sessionExpired`
boolean passed as the notice (no longer routed through `loadError`).
Verification: single-file `tsc` 0, wired `tsc -b` 0, render 12/12, wired
expiry 6/6, wired login 5/5, 0 console/page errors, screenshots read
back. Patch applies clean against the Mac originals (`App.tsx` 56,255 B,
506 lines, md5 `adef9162…`; `Auth.tsx` 2,489 B, md5 `2d9b8e80…`). NOT
landed; MacBook verifies before anything lands. The live click test for the remaining pages (Exposure, Identity, Threat
Intelligence, Formal Verification, Auth) is DONE 83/83 (Sun Burn, VM
only, MacBook verifies — see "P11 live-click test" below); gap item 1
now closes for all 9 pages (373/373), pending MacBook verification.

## Commit e91ee6d (new HEAD)

`e91ee6d` on `codex/cloudsentinel-v4` — 34 files, +7,173 / −261 — is the
new HEAD (was `7cce5b0`). It commits the working tree as it stood after
the landings above (Holds 9–14, orphan removal, Beta, Alpha,
Microsegmentation page, Assessments fix, re-pin, Security Posture header
fix) plus this register refresh's previous version (48,355 B, md5
`81a18b39` — the Mac copy was verified byte-identical to it before this
refresh). Git status itself was not readable from the VM, so the
committed set is as reported, not independently verified file-by-file
here.

## P11 inventory re-update VERIFIED PASS (Addendum 365)

RE-UPDATED 2026-12-07 ~18:25 IST (Prestige): orphans removed from
`mac-frontend/`, extractor re-run 578 controls across 36 files, §6
rewritten, item 9 CLOSED (decision made + executed, `dist/` rebuilt
18:17 IST — Addendum 360a), §8 stale lines fixed. VERIFIED PASS —
Addendum 365: GPT 2 read the re-update in full, re-ran the extractor
itself (36 files, 578 controls, exact), confirmed the orphans gone from
`mac-frontend/` and from the Mac's `frontend/src/`, and confirmed §7
item 9 closed + §8 fixed. THE INVENTORY NOW BECOMES THE P11 CHECKLIST
with the 9 gaps (8 open + 1 closed) as P11 work items. Finding 1
(housekeeping, not a defect in the re-update): the re-updated
`controls.json` had been overwritten — when GPT 2 started the
verification it was 3,975 B containing ONLY Microsegmentation.tsx
(24 controls), modified 18:49 IST — the Microsegmentation page
verification (Addendum 362) ran a single-file extract into the same
directory and clobbered the re-updated file. GPT 2's re-run restored it
at exactly 90,759 B. Lesson: the extractor writes `controls.json` next
to itself and ignores its directory argument — future single-file
extracts belong in a scratch dir. Post-re-update development (the Mac
has moved since 18:25 IST — the inventory is already stale again, in 5
places): the Microsegmentation page landed (24 controls), the
Assessments fix landed (0 controls), App.tsx grew 55,984 → 56,255 B,
SecurityPosture.tsx grew 29,464 → 29,481 B (comment-only). The current
Mac frontend is therefore 37 `.tsx` files and ~602 controls (578 + 24;
the App.tsx nav link may add 1 more — the P11-time extractor re-run
will settle it). `dist/` was rebuilt again at 18:52 IST (bundle
index-Bir1sc3t.js, 727,025 B; CSS unchanged at 43,441 B). §7 item 2
(Assessments walk FAIL) stays open until the re-walk shows missing=0.
P11's first step is a fresh re-read of those 5 changed/new files before
the live click test. The inventory refresh for P-31 is now a P11 work
item (the verification race is closed — Addendum 365 — so the refresh is
unblocked, but it is a P11 step, not done in this revision).

## P5 action-space design VERIFIED PASS (Addendum 366)

DONE 2026-12-07 (Beta, VM only, `p5-action-space-design.md`, 37,069 B):
DESIGN ONLY, no code, no Mac touch. MacBook read the design in full and
re-ran the worked example against the landed modules — its re-run is
IDENTICAL to the recorded run (2 findings, stage1_only /
proven_optimum, 5 alternatives; the upgrade control closes both findings
with touches [] and cost None, lower bound). The tie-breaking finding is
proven in the module itself: the final tie-break is the
lexicographically smallest sorted cut-id list, so the undeploy wins and
the upgrade ranks third on a lexicographic accident. The proposal table
(§2.2) follows the existing database patterns exactly. Admitted:
`upgrade-component` and `vex-not-affected` (VEX document id required,
owner-only); the followed-hop `remove-component` stays, retitled
"Undeploy `<release>` from `<instance>`". Refused: cutting HAS_SCAN
(suppression, not remediation — no synthesis control names a HAS_SCAN
edge, in any increment), cutting PROTECTS, collection-leg cuts, adding a
contract (not a control). The gap blocks neither P9 (L5/L7) nor P10
(D7/D9). D1–D5 ruled: D1 cost unknown (lower bound) for v1, no invented
weights; D2 the tie label is MANDATORY with any new control kind, the
kind-preference ordering (upgrade > remove-component > undeploy)
RECOMMENDED, subject to Mohit's confirmation; D3 VEX assertions
owner-only; D4 proposal rows are evidence (never job-pruned), list
endpoint with the table, list UI later; D5 the table lands first, on its
own. Migration: P9 keeps 0027 (built, tests run against it); Beta's
proposals table takes 0028 (down_revision 0027). The design's §2.5/§6
must read 0028 at implementation, and the upgrade control's admission
condition must also cover advisories with no fixed_version (record in
excluded_controls). IMPLEMENTATION MAY BEGIN — Beta dispatched to implement (VM only, build
against the best available VM copy, landing is a rebase when the Mac
returns). IMPLEMENTATION DONE 2026-12-07 (Beta, VM only,
`p5-proposals-implementation/`: note `p5-proposals-implementation-note.md`
20,429 B; patch `proposals-0028.patch` 66,038 B, `git apply --check`
verified clean): migration 0028 + table + list/by-id endpoints + poll
proposal_id (no apply endpoint); the worker writer runs in the same
transaction as the Job result write; followed-hop title renamed to
"Undeploy <release> from <instance>"; upgrade admission helper with the
no-fixed_version clarification recorded; no new control kind (D5).
Worked example reproduces; build-tree suite 414 passed / 5 skipped / 0
failed. Landing is a rebase after P9; MacBook verifies (it joins the
queue after the P9 build — do not pile a second brief onto MacBook).
Green Peas' compat check DONE (FULLY COMPATIBLE, 8,392 B); Beta's D9
live pull DONE (exit 0, "not comparable", NULL never 0 — see the P10
section). Beta is now drafting Fix C (how L5/L7 route through the
worker's Job branch so Proposal rows are written) — design only;
MacBook rules alongside Fix A/B.

## P11 live-click test VERIFIED PASS (Addendum 367)

DONE 2026-12-07 (Mocktail, VM only,
`~/workspace/v4-work/p11-live-click-p7/p11-live-click-p7-results.md`,
8,522 B). Blast Radius 62/62, Security Posture fresh 27/27 + stale
18/18 + non-owner 25/25, Network Topology 68/68, Microsegmentation
90/90 — total 290/290, 0 failures, 0 console/page errors. GPT 2 re-ran
all 6 test scripts itself on the wired harness (Mac's current frontend
copy on Vite :5173, /api proxied to the mock backend on :8020, Playwright
+ Chromium 139, real clicks) with identical counts. File identity
confirmed: BlastRadius md5 `3cea792e`, NetworkTopology `d0dd4b53`,
Microsegmentation `14906dbf` — all byte-identical to their verified VM
copies; SecurityPosture `8115bad6` differs from the inventory copy
(`84c538d8`) in exactly 3 comment lines, no behaviour change; App.tsx
`adef9162`. Each control was checked for render + focusable (U08B walk
selector) + click does what it claims, against the real P7 case. Two
flagged items, neither a defect: (1) the stray 404/422 pair (one GET
/api/session → 404, one GET /api/impact?entity_type=RESOURCE → 422,
once each in the 521-request mock log) — GPT 2 verified by grep that no
frontend source, click script or fixture issues either request, the mock
handled both correctly, and the pair did NOT recur in its re-run (129
requests, zero 404/422); most likely from an earlier session, since the
log accumulates across runs. Follow-up: make the mock log per-run so a
future stray pair is attributable. (2) The empty-state "Refresh graph"
button was not exercised — it renders only with no graph, and its onClick
is the same re-fetch mechanism as the header Refresh, which WAS
exercised. Low-risk coverage gap; follow-up: exercise it with a no-graph
inventory, or accept it as sharing the header Refresh's mechanism. The
two test-script corrections are sound, not page defects (the inspectors
stay mounted with an empty state by design; the members-table selector
was scoped to the inspector's own section). **VERDICT: PASS — P11
checklist gap item 1 closes for these 4 pages.** The remaining pages (Exposure, Identity, Threat Intelligence, Formal
Verification, Auth) now have their live click test DONE 83/83 (Sun Burn,
VM only, MacBook verifies — see below). Nothing on the Mac was changed
by this work (VM only, test report).
ADDENDUM 367 FOLLOW-UPS DONE 2026-12-07 (Mocktail, VM only,
`p11-live-click-p7-followups.md`, 3,774 B; new script
`empty_state_click.py`, 7,482 B): (1) the empty-state "Refresh graph"
button is now exercised — 8/8 PASS on Blast Radius + 8/8 PASS on Network
Topology (a no-graph inventory, the button re-fetches and the empty
state holds); (2) the mock log is now per-run (truncated at the start of
each run + `CLICK_LOG_FILE`), verified by a Blast Radius full re-run
62/62 with a log holding only that run (18 lines, all 200). Filed with
MacBook, verification pending. Mocktail's queue is now EMPTY. P11 LIVE CLICK TEST — REMAINING 5 PAGES
DONE 2026-12-07 (Sun Burn, VM only,
`p11-live-click-p7-rest/p11-live-click-p7-rest-note.md`, 16,751 B): 83/83
in one full run — Exposure 24/24, Identity 20/20, Threat Intelligence
26/26, Formal Verification 8/8, Auth 5/5, 0 failures, 0 console/page
errors (Auth allows only the expected wrong-password 401). The Mac was
offline, so the test ran against the P11 inventory's byte-copied Mac
frontend files + the fresh merged App (56,255 B, md5 `adef9162…`), not
fresh uploads — Exposure 77,106 B md5 `5fd0f93c…`, Identity 41,566 B
md5 `b225647a…`, ThreatIntelligence 46,207 B md5 `60d52530…`,
FormalVerification 6,694 B md5 `0cc44597…`, Auth 2,489 B md5
`2d9b8e80…`. Behaviour recorded, not fixed: DefensivePreview clicked
live (2→0, changed); Services tab honestly empty (no SERVICE_IDENTITY
node in either graph — only the empty state testable); graph-node click
selects the node but the inspector renders only on Findings/Principals,
so it appears after switching back (the inventory wording "graph node
click (opens inspector)" is imprecise); TI refresh is a simulated job,
not a live P6 fetch. MacBook verifies before anything counts as landed.
Gap item 1 now CLOSES for all 9 pages (290/290 + 83/83 = 373/373),
pending MacBook verification.

## Security review 20261207b (Red Panda, head e91ee6d)

DONE 2026-12-07 evening IST (read-only,
`~/workspace/v4-work/security-review-20261207b/
security-review-20261207b.md`, 798 lines, 48,498 B). Head `e91ee6d`,
everything landed on `codex/cloudsentinel-v4` since the last review
(base: the 611-line review, 2 Medium + 11 Low, covering commits 4efc8f3,
6ebe5c2, 1691755, a635dfe, 5ecc15d). Verdict: 1 Medium, 12 new Low,
7 carried Low still open, 4 closed, 2 unverified. No Critical or High.
The Medium (M-1, promoted from S-2): the base run record pins nothing
internally — `reference-benchmark.json` carries timings, counts and
environment but no `runner_sha256`, no implementation hashes, no input
hashes; the landing SHA256SUMS pins three files externally (runner
`14c2553a…`, doc `7bb3d828…`, results `d88aa83e…`) but no
`backend/validation/` or `backend/app/` file; if any of those change, the
runner hash stays `14c2553a…`, the results change, SHA256SUMS is
re-recorded, and nothing in the record signals it. Same class as V-2,
narrowed to the base run. The extended runner already implements the fix
pattern (its run manifest pins the runner, the base runner, six
implementation modules, the four reference driver/model files incl.
`external_recovery_model.py` — V-2 closed for its runs); the base run
doesn't use it. M-1 fix design DONE (Red Panda, VM only,
`m1-fix-design.md`, 20,405 B): applies the extended runner's pattern
verbatim to the base runner — builds a run manifest with
`build_run_manifest`, writes `csx-srb-base-manifest.json` next to the
results; the results JSON gains only a `manifest_id` pointer. Nine items
pinned: the runner's own hash, the two modules the base run executes
(exposure, recovery_properties), the four reference files, and the two
driver outputs hashed whole. Frozen tree is reused, relocated into
`csx_srb_manifest.py` so both runners share one copy. Checked at build
(the builder refuses malformed input, non-zero exit, nothing written)
and at verification (`check_run_manifest`, run by MacBook then the P11
pack). Every mismatch is stale or unknown, never current; the remedy is
always re-run, never hand-edit the manifest. No migration — the existing
records stay honestly "unpinned", and the first pinned record comes from
the next run; no re-run is required to land the fix. Design only, no
code. MacBook verifies before any implementation. New Lows (12): S-1
Mac's dataset manifest stale (`a488dacc…` vs rebuilt `c11808f0…` — the
diff is one SNAP reason string); D-1 snapshot detail endpoint returns
unredacted payload (full ARNs) to any signed-in user while the graph
redacts (pre-existing, Microsegmentation widens it by one page) — D-1
fix design DONE (Mayonnaise, VM only,
`~/workspace/v4-work/p7-attack-paths-page/d1-redaction-design.md`,
23,044 B, 363 lines): redact to match the graph's redaction. Design
only, no code, no endpoint changes, no Mac touch. MacBook verifies
before any implementation. (CORRECTION from audit 2: the last revision
said "Mayonnaise is designing the D-1 fix" — the design file already
existed when that revision was written.) L-1 shared P6 fetcher follows
redirects without restriction (the EPSS 301 is followed silently, live)
— L-1 fix design DONE (Red Panda, VM only, `l1-redirect-fix-design.md`,
21,000 B). Design only. One known gap, flagged while reading the L-4
design: `osv_lookup` fetches with a direct `urlopen`, a fourth inline
site the L-1 design did not name — the L-1 redirect policy does not
cover it; a one-line follow-up to L-1 is owed. L-2
`gzip.decompress` without a streaming cap — L-2 fix design DONE (Red
Panda, VM only, `l2-gzip-cap-design.md`, 19,852 B). Design only. L-3
unvalidated CVE alias in URLs — L-3 fix design DONE (Red Panda, VM
only, `l3-cve-alias-design.md`, 18,263 B). Design only. L-4 OSV resume
trusts bytes — L-4 fix design DONE (Red Panda, VM only,
`l4-osv-resume-design.md`, 21,072 B). Design only. L-5 manifest pins raw
not normalized/adapters — L-5 fix design DONE (Red Panda, VM only,
`l5-manifest-pins-design.md`, 21,127 B). Design only. L-6 run manifest
doesn't pin its builder — L-6 fix design DONE (Red Panda, VM only,
`l6-run-manifest-builder-design.md`, 19,080 B): pin exactly one entry
in each manifest's implementation section —
`"scripts/csx_srb_manifest.py": file_sha256(manifest_mod.__file__)` —
the builder module's file hash, hashed from the file actually loaded.
No circularity (the manifest pins the builder, a different file, never
itself); the checker needs no code change; a mismatch is a returned
verdict, never raised; old manifests are not retroactively invalidated.
Design only. L-8 lexicographic-max migration head — L-8 fix design DONE
(Red Panda, VM only, `l8-migration-head-design.md`, 19,537 B). Design
only. L-9 bare-path vs file: dep-id keys — L-9 fix design DONE (Red
Panda, VM only, `l9-dep-id-key-design.md`, 20,616 B): unify the dep-id
keys — `check_run_manifest` keys implementation entries by bare path
while inputs use `file:` dep ids, so a caller building `current_hashes`
keyed by dep id would miss every implementation entry and report
`unknown` (latent — no caller builds them yet except the tests, which
use bare paths correctly). Canonical form is the dep id (`file:<path>`);
normalization at both points (the builder canonicalizes the
implementation keys it receives, the checker looks both forms up, so the
live verify-tree manifest with bare-path keys still verifies); a lookup
that misses in neither form is `unknown`, not `stale`. Verification is
three tests (both-forms in both directions + the live verify-tree
manifest under dep-id keys, genuinely-missing, builder-normalizes).
Design only. (CORRECTION: the last revision said "in progress,
dispatched ~20:15 IST" — the design was already DONE ~19:50 IST when
that revision was written.) L-10 assert in runners — L-10 fix design in
progress (Red Panda, dispatched ~19:50 IST); L-11 Zoo from GitHub
mirror not figshare DOI.
Closed (4): both Mediums (V-1/V-2) by the R2 machinery, V-3 (manifest
checker now exists and is test-wired), E-1 (stale coverage paragraph
gone). Still open: E-2 (5s interval), A-1, C-1, C-2, V-4, V-5, V-6. The
P7 pages and the new routes (P5, counterfactual, threat-intel, formal)
are clean; the re-pin is confirmed (docstring schema 7, pin
`c7c727d1…`); no full suite has run since the re-pin. BASIS LIMIT
(stated honestly in the review): the Mac was offline the whole review
(last seen 2026-12-07T13:16:29Z, node_offline), so everything rests on
VM copies verified byte-identical at their landing. UNVERIFIED, not
claimed: the SecurityPosture header fix (+17 B), the Mac's 326-line
service-identity test (newest VM copy is 300 lines), the Mac's design
doc, the Mac's SHA256SUMS, and the head `e91ee6d` itself. Method: code
review only — no test was executed, no script was run, no live behaviour
was observed. MacBook verifies before anything lands — and the review's
file-level claims should be re-checked against the Mac when it returns,
starting with the UNVERIFIED items. L-6 RUN-MANIFEST BUILDER DESIGN DONE 2026-12-07 (Red Panda, VM only, `l6-run-manifest-builder-design.md`, 19,080 B): the pinned set is exactly one entry — `"scripts/csx_srb_manifest.py": file_sha256(manifest_mod.__file__)`; no circularity; the checker needs no code change; the verifier must supply the builder's current hash or the verdict is honestly "unknown"; a mismatch returns a verdict, never raises; the remedy is re-run, never hand-edit; old manifests are not retroactively invalidated. L-9 DEP-ID KEY DESIGN DONE 2026-12-07 (Red Panda, VM only, `l9-dep-id-key-design.md`, 20,616 B): canonical form dep id (`file:<path>`); normalisation at both points (the builder canonicalises implementation keys, the checker looks both forms up); a miss in neither form is "unknown", not "stale"; three tests. L-10 ASSERT FIX DESIGN DONE 2026-12-07 (Red Panda, VM only, `l10-assert-design.md`, 20,944 B): 22 assert sites inventoried (5 base runner + 17 extended runner) with file/line/function/expectation/message; inline RuntimeError replacement; 22 per-site tests + the suite under normal python and `python -O` + full runs matching pre-fix output. Design only, no code. NEXT: Red Panda is designing the L-11 fix (Zoo data from the GitHub mirror, not the figshare DOI). L-1 follow-up owed (a fourth inline `urlopen` site in `osv_lookup`, not named by the L-1 design).

## Gate 17 discharge work + T2 pin + O3 findings closure (Butter, VM only)

DONE 2026-12-07 (`~/workspace/v4-work/p4-extend/
gate17-discharge-work/`). Read-only on the Mac, no Mac touch. Gate 17
stays open — this is the first step toward the discharge standard, not
the close. Four bounded items from the analysis, all dischargeable by
defined bounded work: (1) O1 — the per-exclusion argument is written
(one paragraph per group: 49 remaining schema models, the 15
gaps_recovery execution-API names, constants/classes/reference-model
labels, `world_order`, and the live gaps that are NOT discharged —
`synthesize_containment`, `node_id`, `state_evidence`) and the
entry-point models are pinned. One correction to the brief: the bound
defaults (`attack_depth` 3, `recovery_depth` 8, `max_states` 20000,
`timeout_seconds` 60) live in the already-pinned `Bounds` class, not in
Analyze — pinning Analyze alone would have been theater. The real hole
was the harden/controls/weights defaults the worker reads, so four
models are pinned (Analyze, RecoverabilityJob, LocalLabJob, Harden).
Extended pin `a951bc8f…` → `14004fbc…`, 124 declarations; engine and app
pins unchanged. (2) O1-P2 — the closure check now resolves calls into
other pinned files. It surfaces exactly the 3 known gaps
(`synthesize_containment`, `state_evidence` twice), 0 unresolvable,
nothing new. O1-P2 now passes only when the violation set is exactly
that known set — a new violation fails it. (3) O3 — the handoff table
covers all 16 callers, with 4 findings, none a wrong-verdict path (each
fails as an exception or a failed run). The z3-encoding test is written:
6 passed, the solver's optimum matches brute-force enumeration on every
family, including one where greedy fails. (4) O2-P3 — discharged,
CONDITIONAL on one MacBook check: both manifests re-based to the new pin
(records re-run 42/42 + 33/33), and the generator added to SHA256SUMS.
The Mac went offline during the work so the live SHA256SUMS was not
re-read — MacBook must verify the one line against the live Mac file
before landing. That one line is `formal/external_recovery_model.py`
(`9c8d8e40…`) in the work dir. Verification in the verify-tree: 126
tests passed, validators 42/42 + 33/33, both manifests current. Still
open, untouched by design: O2's core (oracle⇒predicate implication),
O2-P2's forced-timeout measurement, and R3's restatement (a claim change
for Mohit/MacBook to approve). The obligations module's docstring was
NOT edited, per the brief — it still carries the old wrong Lemma 3
counting, flagged in the analysis. (The T2 pin, listed as open in the
discharge-work paragraph above, is DONE — see the T2 paragraph below;
the discharge work was its prerequisite.)

T2 PIN DONE 2026-12-07 (Butter, VM only,
`gate17-discharge-work/t2-pin-note.md`): the live oracle-calling effect
is now pinned. The extended table grew by three names, not one — and the
closure is the reason: pinning `synthesize_containment` alone left 4
violations, because it calls two unpinned helpers of its own, `node_id`
and `state_evidence`. They are part of the same oracle-calling effect
(the analysis already said they stand or fall with T2), so all three
were pinned together. Extended pin `14004fbc…` →
`9c818f48…`, 127 declarations; engine and app pins unchanged. The
closure is clean — 0 violations, 0 unresolvable — for the first time
since the cross-file closure was built. O3 finding 3 closes with this
pin (the containment token's construction is now pin-covered).
Verification in the verify-tree: 126 tests passed, validators 42/42 +
33/33, both manifests re-based to the new pin and current.

O3 FINDINGS 1, 2, 4 CLOSED 2026-12-07 (Butter, VM only,
`gate17-discharge-work/o3-findings-close-note.md`): loud-failure tests
(7 new, `test_o3_findings.py`) + recorded decisions — malformed job row
fails the job (False, exc), proposed snapshot keeps inventory shape +
hardening returns a verdict, malformed scenario raises ValueError at
construction (correction: scenarios are regenerated from the pinned
generator, not stored and reloaded). No pin changed; 133 tests passed +
validators 42/42 + 33/33 + both manifests current. MacBook verifies
before landing. What remains for Gate 17: O2's core (oracle⇒predicate
implication) and R3's restatement (a claim change for Mohit/MacBook to
approve). O3 is now fully closed (findings 1, 2, 4 here; finding 3 with
the T2 pin). O2-P2 is MEASURED (see below) — with a qualification.

O2-P2 FORCED-TIMEOUT MEASUREMENT DONE 2026-12-07 (Butter, VM only,
`gate17-discharge-work/o2p2-timeout-measurement.md`, 10,515 B). The
guard trips and the answer is always correct — but the timeout is NOT a
reliable wall-clock bound, and that qualification is the headline
finding. What was measured: a hard hitting-set instance (100 atoms, 200
clauses) whose optimum z3 needs ~15 seconds to prove, forced with a 50
ms deadline. 20 forced runs, all returning the fallback (a valid hitting
set, honestly labelled as an estimate, never a wrong optimum), never a
hang. Trip times were usually ~52 ms — but sometimes 9–15 seconds
against a 50 ms deadline. An instrumented probe located the overshoot in
z3's `check()` call, not in model building. The verdict is honest:
identical under a forced timeout and a control, on both a holds fixture
and a real violation fixture — the fallback does not change the verdict,
because the verdict is computed from the exploration before the
killing-set pass. And when the exploration is genuinely truncated, the
verdict is unknown, never a false holds or violation. Two corrections to
the brief's expectation: the forced-timeout verdict is not unknown on
these fixtures, and it should not be — the exploration exhausts in
milliseconds, so holds/violation_found are honest. And the timeout bound
is clamped to a minimum of 10 ms in the engine, so sub-10 ms deadlines
are not expressible. So O2-P2 is measured with a qualification: the guard
is sufficient for correctness, not for a hard duration bound. If the
system needs the solver call to return within the deadline, the z3
timeout alone does not provide that — a hard bound would need an external
mechanism, and whether the soft timeout is sufficient is a decision for
Mohit/MacBook. Pins unchanged (engine `a8e60c15…`, extended
`9c818f48…`, app `c7c727d1…`). Verification: 133 tests passed, validators
42/42 + 33/33, both manifests current. The obligations module's docstring
was NOT edited, per the brief — it still describes T2 as open and still
carries the old wrong Lemma 3 counting; both corrections are owed
through MacBook verification. obligations-module docstring correction patch READY 2026-12-07 ~19:50
IST (Butter, VM only, `obligations-docstring-correction.patch`, 2,951 B
+ note 4,917 B): the patch has NOT been applied — neither the work-dir
copy nor the Mac copy was touched. Ready to apply once MacBook clears
it. What it corrects, docstring only (code untouched): (1) T2 — the
docstring recorded the refinement file as before the discharge work (383
lines, 120 declarations, pin `a951bc8f…`), implicitly describing T2 as
open; the patch updates to 515 lines, 127 declarations, pin
`9c818f48…`, and adds the explicit statement that T2 is closed
(`synthesize_containment` + `node_id` + `state_evidence` pinned,
closure clean — zero violations, zero unresolvable, zero exclusions
used). (2) Lemma 3 counting — the old "9 + wait" replaced with the
resolved counting (10 attack templates + 4 repair operations = 14 scope
entries). Butter's verification: `git apply --check` clean on a fresh
copy of the work-dir module and on a copy of the Mac-rebased module
(docstrings identical), all 15 content checks pass — new pin and
counting present, old text gone, module parses, everything after the
docstring byte-identical. Applying the patch moves no pin (the docstring
is not part of any pin), but the suite should still be re-run after it
is applied. (CORRECTION: the last revision said "Butter is preparing the
patch" — it was already READY ~19:50 IST when that revision was written.)
R3 CONDITIONAL RESTATEMENT PROPOSAL DONE 2026-12-07 (Butter, VM only,
`gate17-discharge-work/r3-conditional-restatement-proposal.md`, 9,495 B):
"guaranteed eventual recovery" → "the recovery workflow wins over the
declared outcome set within the declared bounds" (a claim about the lab,
not the cloud). Four reasons the original fails; the evidence that would
support the restated form (a game win exists; P9 lab runs on the Mac
open; D8 open). Proposal only — Mohit/MacBook rule on it; no
module/pin/manifest edits. VM only. O2 EVIDENCE-STANDARD PROPOSAL DONE
2026-12-07 (Butter, VM only,
`gate17-discharge-work/o2-evidence-standard-proposal.md`, 11,678 B):
three candidate standards — A (an independent 2.0 reference checker, the
closest evidence, finite agreement not proof), B (finite agreement
without it), C (accept neither, keep O2 open). Proposal only —
Mohit/MacBook rule. GATE 17 CLOSURE CHECKLIST DONE 2026-12-07 (Butter,
VM only, `gate17-discharge-work/gate17-closure-checklist.md`, 14,532 B):
a single decision document, all ten items with status, evidence pointer,
and exactly what closes each open one. Closed: O1, O1-P2, O3, T2.
Discharged (conditional): O2-P3. What remains: three rulings (O2
standard, soft-timeout sufficiency, R3 restatement), two Mac-blocked work
items (P9 lab runs, D8), three verifications (re-pins, the SHA256SUMS
line, the docstring patch). One disagreement flagged: the analysis
asserted the solver call "returns within the deadline"; the measurement
shows it returns the fallback but not necessarily within the deadline.
HARD-BOUND MECHANISM DESIGN DONE 2026-12-07 (Butter, VM only,
`gate17-discharge-work/hard-bound-mechanism-design.md`, 15,703 B): six
candidates; a true wall-clock bound IS possible without changing verdict
semantics (the killing set is advisory; a kill can only change
`minimum_block`, never the verdict); Mechanisms 5 + 6 recommended
together. It does not decide whether a hard bound is required (that is
the soft-timeout ruling). Design only. Butter's Gate 17 work is fully
done; parked. MacBook verifies before anything lands.
Gate 17 stays open (O2 core + R3 restatement only).

## P10 report draft + second-run plan + D9 comparison script (Green Peas, VM only)

Report DRAFT DONE 2026-12-07 (`p10-evaluation-report-draft.md`, 34,847
B, 745 lines, sha256 `4ec7875c…`): drafted in the 3.0 form, OVERALL P10:
NOT CLAIMED, all 13 dimension sections present (D0–D12), no aggregate
score anywhere. Built from all five sources (first run, Mac re-run 364,
P9-gated dry run under the dry-run label only, D12 re-run 39/50,
literature review). Ten of twelve dimensions measured and reproduced
on the Mac (D9 partial); D7/D10 await the real second run, D9 has the
live pull (NULL branch proven) + the compat check (FULLY COMPATIBLE)
but the lab gap stands (Fix C), literature-review completeness awaits
MacBook's ruling. Second-run measurement plan DONE 2026-12-07
(`second-run-plan.md`, 18,376 B, 323 lines, sha256 `378f0da1…`): PLAN
ONLY, no run. 7 prerequisites with the evidence that proves each (P9
lab landed + verified, Fix A, Fix B as MacBook rules it, proposals table
0028 landed + verified, Mac online on 8021, eval tree rebuilt fresh, D9
comparison code written + verified); 8 steps in order. Expected
outcomes are the dry-run numbers to re-check, never to copy. D9
comparison script DONE 2026-12-07 (`harness/measure_d09_policy_pair.py`,
9,623 B + note 5,774 B): written per the plan's §4 spec, against the P5
design §2.2; cost_total NULL is "unknown", never 0; a numeric comparison
is asserted only when both costs are known totals, otherwise "not
comparable" with the reason named. Two companion fixes found while
writing it (see "P10 first evaluation" above). New check 11
(d9-null-cost-never-zero). Harness is now 11/11 (was 10/10). The script HAS now run against real proposals — Beta's D9 live pull DONE
2026-12-07 (Beta, VM only, `d9-live-pull-check.md`, 7,083 B; report
only, neither the script nor the implementation was edited): two real
synthesis jobs through the build tree's app (same inventory/contract,
both verified / proven_optimum), pulled via the list endpoint + by-id +
poll proposal_id; same graph fingerprint `bf4b9ef1…`, distinct job_ids,
both rows carry all 10 required fields. The D9 script read them,
compared them, wrote the record: exit 0, outcome "not comparable" —
cost_total NULL (unknown) on the excessive side, NULL never 0; the
same-row-twice mistake fails loudly with no record. One plain limit: the
build tree only yields the NULL shape (every finding-closing cut the
worker builds is a mapping-table control, cost None; landed controls
close 0 findings alone), so the live proof covers the NULL branch; the
numeric branch stays covered by Green Peas' check 11. And the pair is
the same synthesis twice, not L5 vs L7 — Green Peas' lab gap stands; the
real second-run comparison still needs the lab to route L5/L7 through
the worker's Job branch. Beta is now drafting Fix C for the P9 lab as a
proposal (how L5/L7 route through the Job branch so Proposal rows are
written; what changes in the run record and export; what the D9 pull
then finds) — design only; MacBook rules on Fix C alongside Fix A/B;
Red Panda owns the P9 lab and its rebase plan. D9 comparison script vs
Beta's implementation — compat check DONE 2026-12-07 (Green Peas, VM
only, `d9-beta-compat-check.md`, 8,392 B; report only, neither the
implementation nor the script was edited): verdict FULLY COMPATIBLE, no
field mismatches — table `proposals`, migration 0028/down 0027, job_id
distinct, graph_fingerprint equal (projection_sha256), cost_total NULL =
unknown never 0, cost_is_lower_bound read. One real gap, lab-side not
Beta-side: the P9 lab's L5/L7 never produce Proposal rows (L5
hand-builds lab-excessive-deny-restore, L7 hand-builds
lab-remove-pyyaml, calling only validate/classify in-process — no
policy_synthesis Job, no persist_proposal call), so the comparison as
designed cannot run against the current lab. Mode flag DONE 2026-12-07
(`d07-d10-mode-flag.md`, 6,261 B, 129 lines): the blocker from the
header-fix note is CLOSED — `measure_d07_d10.py` now takes an explicit
`--mode dry|real`, required, no default, validated loudly (missing or
invalid fails with the Usage message, exit 1, before any record is
written). It is a CLI argument, NOT derived from the run id. Verified
three ways: (1) harness checks 11/11, exit 0; (2) dry-mode re-run against
the dry-run export — all three records still say dry_run True, statuses
and values identical; (3) real-mode test against a throwaway copy of the
dry-run export with a SYNTHETIC stub proposals table added to the copied
tree only — D7/D10 dry_run False with the landed-lab tree name, D9
readiness status measured with the table present. Known limits recorded:
the D7/D10 trees still hardcode the chain id without verifying it, and
the D10 limits' postgres-backend sentence is VM-specific. Harness README
DONE 2026-12-07 (`harness/README.md`, 20,896 B): how to run the harness
— the scripts, the commands, the run dirs, the prerequisites, the honest
limits; the `--mode dry` / `--mode real` commands are at lines 140/150.
The second-run plan is now 18,376 B (was 18,336 B — the +40 B is the
documented mode-flag edit), sha256 `378f0da1…`. P10 harness state check DONE 2026-12-07
(`p10-state-20261207.md`, 6,947 B): all 7 checks PASS, every number
re-run, not copied — 17 scripts present, harness 11/11; run dirs only
the three real ones (`run-20261207-vm1`, `dry-run-20261207-vm1`,
`d12-rerun-20261207`); first run 32,773 B sha `07ce454e…`, OVERALL NOT
CLAIMED, 15 files, Addendum 364 + 364a; D12 re-run 39/50 (78.0%);
literature review 867 lines, 43,301 B, sha `aa2e121c…`, 26 references;
draft 34,847 B sha `4ec7875c…`, OVERALL NOT CLAIMED; D9 script 9,623 B,
both D9 harness checks present, `--mode` flag required with fail-loudly
checks; no cross-claims (all three dry-run records say dry_run True;
the first-run and D12 dirs have no dry_run field and no "dry run" string
anywhere; the draft labels dry-run numbers as harness evidence only,
never P10 measurements). Nothing was fixed during the state check. Still
open, unchanged: D7/D10 await the real second run, D9 awaits the
proposals table, the literature review and the D12 39/50 count await
MacBook's rulings. P10 draft numbers crosscheck DONE 2026-12-07
(`draft-numbers-crosscheck.md`, 9,421 B; report only, the draft was NOT
edited): Green Peas read the draft in full (745 lines) and checked every
number against its source. ONE mismatch — §8, line 720: "Eleven of
twelve dimensions are measured and reproduced on the Mac (D9 partial);
D7 and D10 await the real second run against the verified /…" — the
design defines twelve dimensions, D1–D12 (the amended design contains
no D0); D0, the CSX-SRB benchmark run, is a source measurement, not a
dimension. Also recorded: §2.1 line 94 lists D0 among "Dimensions
measured" — accurate as record sets and copied verbatim from the
first-run report line 20, but the label is loose (same root cause). And a
staleness, not a false number: header line 24 and line 92 say "ten
checks, 10/10" — true when written, but the harness now has 11 checks
(the 11th was added after the draft was written). Everything else
matches: D0–D12 values, the 42/42 + 33/33, 75/75 + 93/93, 72/72,
4,096/4,097, D4 cap numbers and timings, D5 timings, D8 2→2 with the
cut sets and collateral, D9 partial, D11 6/6 and the ratios, D12 35/46
first run and 39/50 re-run, the 3.0 baselines (5,939 / 124/124 / 1,002 /
19/19 / OSV 10 / 648/648), HEAD e91ee6d (34 files), the dry-run D7/D10
numbers (all labelled dry-run, never as measurements), and the
literature review (867 lines, 43,301 B, 26 references). Second-run
prerequisites check DONE 2026-12-07
(`second-run-prerequisites-status.md`, 5,893 B; report only, the plan
was NOT edited). Verdict: 1 of 7 met, 1 in progress, 5 blocked. The real
second run cannot start. P1 P9 lab landed + verified: BLOCKED (lab built,
VM only, not landed, not verified; no Addendum 369+ exists — the P9
build verification hasn't started). P2 Fix A schema-7 stamp: BLOCKED
(designs only — `operational_lab.py` lines 731 and 763 still stamp
schema 6). P3 Fix B finding reader: BLOCKED (no ruling yet, queued
behind SNAP review; the reader doesn't exist). P4 Proposals table 0028:
IN PROGRESS (design verified PASS, Addendum 366; Beta's implementation
exists on the VM — `0028_proposals.py` + `proposals-0028.patch` — but is
not landed, the Mac migration head is still 0026, and MacBook hasn't
verified the implementation). P5 Mac online on 8021: BLOCKED (Mac
offline). P6 Eval tree rebuilt fresh: BLOCKED (current tree is the
first-run tree; it must be rebuilt after the lab + proposals land). P7 D9
comparison code: MET per the plan's evidence — script exists (9,623 B),
follows the §4 spec, passes the harness 11/11 (caveat: MacBook hasn't
independently verified it; that verification comes with the run's
ruling). Order of unblocking: Mac returns → SNAP review closes → P9
build verified + fix options ruled → fixes applied + lab landed →
proposals verified + landed → eval tree rebuilt → run. Also recorded:
the plan's P7 evidence says "10/10" — now 11/11 (stale, same as the
draft). NEXT: Green Peas is checking Beta's P5 proposals implementation
against the D9 comparison script's expectations (cost_total NULL =
unknown, cost_is_lower_bound, graph_fingerprint, job_id, table name +
columns). Report only — do not edit Beta's implementation or the D9
script. VM only, no run. MacBook verifies before anything lands.

## Dataset refresh package (Alpha, assembled, pending re-landing)

ASSEMBLED 2026-12-07 (VM only,
`~/workspace/v4-work/csx-srb-dataset/mac-refresh-package/`, 7 files).
Contents mirror the Mac layout: `datasets/build_manifest.py` (12,721 B,
md5 `19df5658…`, new SNAP reason + `record_sha256` helper + `_entry()`
extension), `datasets/acquire_records.py` (9,571 B, md5 `45513f03…`,
`nvd_lookup()` storing `record_sha256`),
`datasets/manifests/dataset-manifest.json` + SHA256SUMS (manifest
`c11808f0…`, md5 `b0fa79d6…`), and the same manifest copy for
`evidence/csx-srb/dataset-manifests/`. All 5 payload files verified
byte-identical to their VM sources (md5s match the sources exactly).
`package-SHA256SUMS` verifies 6/6 (all 6 files OK). The landing note
(`mac-refresh-landing-note.md`) gives the exact Mac destinations under
`/Users/mohit/College/ERI-v4/`, the order (scripts → manifests →
evidence copy + `evidence/csx-srb/SHA256SUMS` update, replacing the old
`a488dacc…` entry if present), and the pull-back verification: per-file
size + md5, SHA256SUMS 13/13 from `datasets/`, and the `record_sha256`
one-liner against the Mac's raw NVD files (`ba2ef0e72c14…` +
`e950643b533c…`) run without rebuilding the manifest. It also records
what not to do: no VM summary copy (the Mac regenerates its own by
running `acquire_records.py` in resume mode), no manifest rebuild in
this landing, no touch to `raw/`, `normalized/`, `adapters`,
`acquire.py` or `acquire_zoo.py`. The next build is sequenced separately
in the note (resume `acquire_records.py` first — the new builder
requires the summary field — then `build_manifest.py`, then re-place in
both destinations). The shipped manifest was not rebuilt and stays
`c11808f0…`, verified 13/13. Dataset README DONE 2026-12-07 (Alpha, VM
only, `~/workspace/v4-work/csx-srb-dataset/datasets-README.md`, 18,705
B): one document for MacBook, Mohit, and P11 to re-fetch and verify the
dataset without reading the whole work dir — the 11 sources with verdicts
and reasons (7 incorporate, 4 reference-only — SNAP, PRISM, BEEM,
QComp), the work-dir layout, the re-fetch commands, the verification
commands (manifest hash `c11808f0…`, SHA256SUMS 13/13, provenance check,
the two NVD `record_sha256` values), the reproducibility policy, the
pending re-landing, and the honest limits (EPSS `--all` DO NOT RUN ~334
MB, SNAP reference-only, NVD timestamp caveat, EPSS as model probability,
the stored-GHSA-severity and live-OSV discrepancies, Zoo with no security
semantics). The normalized counts 1814/3/706/2/2/2/3 = 2,532 and the
ATT&CK 867 attack-pattern / 706 technique figures match the register.
(Alpha reported 18,871 B — 166 B over the actual file, likely measured
before a final trim; the actual file is 18,705 B.) The P11 verification
pack records it as added (`datasets-README.md`, 18,705 B, md5
`68b47c9e…`, byte-identical to the work-dir original) — the pack now has
11 files, `pack-SHA256SUMS` verifies 10/10 (was 9/9). (CORRECTION from
audit 2: the last revision said 9/9 + 10 files — the pack had already
moved to 10/10 + 11 files when that revision was written.) Final dataset
state check DONE 2026-12-07 (Alpha, VM only,
`~/workspace/v4-work/csx-srb-dataset/dataset-state-20261207.md`, 3,962
B): all 6 checks PASS, re-run from scratch — (1) shipped manifest
`c11808f0…` + SHA256SUMS 13/13; (2) normalized counts 2,532; (3) both
NVD `record_sha256` values MATCH the stored files; (4) pack 11 files,
`pack-SHA256SUMS` 10/10; (5) refresh package 7 files,
`package-SHA256SUMS` 6/6; (6) shipped manifest not rebuilt (mtime
13:09:33 UTC, the SNAP-review rebuild; hash still `c11808f0…`). Still
pending: the Mac re-landing (Mac offline, MacBook verifies first), the
next manifest build carrying `record_sha256`, and the EPSS `--cve-file`
gate (not opened; `--all` stays DO NOT RUN). README RE-FETCH CHECK FAILED TWICE AND STOPPED 2026-12-07 (Alpha, VM
only, `readme-refetch-check.md`, 7,289 B; no README change was made,
nothing was fixed silently). First run ~19:21–19:26 IST (~285 s):
`acquire.py` exit 1 (KEV FAILED, cisa.gov unreachable after 3 attempts,
timed out, fail-closed, nothing saved); `acquire_records.py` exit 1
(OSV both OK — GHSA 2,647 B, PYSEC 2,473 B — then NVD CVE-2020-14343
FAILED after 3 attempts, timed out; CVE.org never reached);
`acquire_zoo.py` exit 0 (all 3 graphs OK, sizes byte-identical to the
manifest); `build_manifest.py` exit 1 (consequential only, no
kev-summary.json). The authorised ONE re-run (~19:53 IST, same
procedure, fresh disposable dir, no changes) failed identically on the
same two hosts. Two consecutive runs ~25 min apart failing on the same
two hosts (cisa.gov KEV, services.nvd.nist.gov) while OSV and Zoo
succeed on both is a persistent reachability problem from this sandbox
for those two hosts right now — not a one-off flake, and not a README
error (the commands ran exactly as written, the Zoo numbers matched; the
earlier successful runs were ~12:11–13:34 UTC, both failed runs
~13:51–14:23 UTC). No cause is claimed (the sandbox's egress filtering
has blocked hosts before, but that is a hypothesis, not a measurement).
The adapters never ran, no record count was produced, the verification
commands were not attempted in either disposable dir. The shipped
dataset is unaffected (manifest `c11808f0…`, SHA256SUMS 13/13,
re-verified in `dataset-state-20261207.md`). The authorised re-run is
spent; no further retries without a decision from the main chat
(options: wait and re-run later, run from a different network such as
the Mac, or accept the two failed runs as the current evidence and leave
the README as is — its commands are correct and its failure-mode
documentation is confirmed accurate twice over). VM only, no rebuild of
the shipped manifest. MacBook verifies the package before anything lands.
NOTHING APPLIED — the Mac is offline.

## Exposure Chains page BUILD DONE + hybrid endpoint design (Mayonnaise, VM only)

BUILD DONE 2026-12-07 (`~/workspace/v4-work/p7-attack-paths-page/`):
`ExposureChains.tsx` 156,647 B, 2,788 lines, md5 `d9085aab…`;
`app-wiring.patch` 2,868 B, 4 hunks; notes 8,707 B. (CORRECTION from
audit 2: the work dir was cited as `p7-exposure-chains-page/` in the
last revision — that directory never existed; the build lives in
`p7-attack-paths-page/`. The build note itself does not contain the
wrong path — the error entered via the build report as relayed.) Client-side mirror of all four P3 functions; no
what-if in v1; cut sets per advisory; Operate after Exposure Management;
fixed defaults (3 / 500 / 10,000); stale shown labelled. Verification:
typecheck 0; derivation 687 assertions, 0 failures (real P7 graph + Mac
counterfactual module + 6 synthetic cases + caps + refusals); browser 63
assertions, 0 failures, 0 console/page errors, light+dark; wired-app
11/11 (nav in Operate after Exposure Management, active at
`#/exposure-chains`, 2 P7 findings). Two honest findings: (1) D2 gate
FAILS — one advisory's cut-set enumeration on a clean 2,000-node /
4,000-edge graph takes ~48–65 s (577 evaluations, 1 set) vs the 5 s
gate; the enumeration is correct, too slow for the browser on a large
graph; the hybrid (serve cut_sets from an endpoint) is follow-up backend
work needing its own MacBook verification — NOT built here; the page
mitigates in-scope (cut sets + radii computed lazily, one advisory at a
time, on selection, with a loading state; eager all-advisory took 369 s
and froze the page). (2) A lazy-effect bug was found by the browser
check and fixed (the first version's cleanup cancelled the pending
timer, so the computation never ran and the inspector stayed loading).
RE-BASE DONE 2026-12-07 (Mayonnaise, VM only): the patch base is no
longer stale — `app-wiring-rebased.patch` (2,882 B, md5 `e93c21bb…`)
against the current Mac App.tsx (56,255 B, md5 `adef9162…`); the old
patch FAILS `git apply --check` on this base (exit 1) and must NOT be
used on it; the rebased patch applies cleanly (check + apply exit 0),
patched App.tsx 56,472 B, md5 `5dcca858…` (byte-identical to the
hand-built target); scratch wired typecheck exit 0. (CORRECTION from
audit 2: the last revision said "Patch base is STALE — re-base on the
current App.tsx at landing time" — the rebased patch already existed
when that revision was written.) Wired re-check on the rebased App.tsx
DONE (Mayonnaise, VM only, `wired-rebase-recheck.md`, 2,369 B): scratch
wired tree (rebased App.tsx `5dcca858…` + Mac-current Microsegmentation
+ ExposureChains), mock backend 8022 + Vite 5184 — 11/11, WIRED CHECK
PASSED, count unmoved (nav active after Exposure Management, 2 P7
findings, 0 console/page errors; screenshot read back). Landing
instructions DONE (Mayonnaise, VM only, `landing-instructions.md`,
8,772 B): gate (MacBook Addendum + Mac online), re-check the base md5,
copy the page, apply ONLY the rebased patch, verify the patched md5
`5dcca858…`, pull-back verify both files, wired check 11/11, then
commit — every step has its expected output + stop condition; the old
landing section in the notes is marked SUPERSEDED (it cited the old
patch + old base 55,984 B, md5 `c45ca4ce`). Final package check DONE
(Mayonnaise, VM only, `package-check-20261207.md`, 5,341 B): all 6
checks PASS (page 156,647 B md5 `d9085aab…`, rebased patch applies
cleanly, original patch untouched + marked superseded, wired check
re-run a third time 11/11, landing-instruction sizes/md5s match, D2 gate
failure + hybrid design recorded). Hybrid endpoint
design DONE 2026-12-07 (`hybrid-endpoint-design.md`, 22,183 B): the
D2(c) hybrid fallback — two thin-wrapper POST routes (POST
`/api/v4/inventories/{record_id}/cut-sets` and `/counterfactual`),
following the existing defensive-counterfactual route's conventions
exactly (Mac `main.py:2077`, Addendum 356 — that route stays untouched,
decision H2); correlator + radius stay client-side mirrors (~0.1 s, no
gate problem); no new logic in the routes, no new table, no migration,
read-only, no new permissions. Sharpest point: server finding ids are
sha256, page ids are dedupe tuples — the endpoint returns a 4-field
identity per finding so the page joins structurally, never by subset.
Cache is server-side in-memory LRU keyed on (record, projection_sha256,
target, bounds), 128 entries. Fallback: transport/5xx/timeout falls back
to the lazy client mirror with an honest note; 422 input/limit errors do
NOT fall back. Sync vs 202+poll is decided by a Mac measurement first
(10 s recommendation). The counterfactual route is built for the what-if
increment, not called in v1 (D3). Five open decisions for MacBook
(H1–H5). Design only — no code, no endpoints built, no Mac touch. HYBRID PREMISES CHECK DONE 2026-12-07 (Mayonnaise, VM only, `hybrid-design-premises-check.md`, 9,026 B; report only, the design was NOT edited): most premises hold (the route `main.py:2077`, the counterfactual call, the SHA-256 finding id, the four identity fields, `projection_sha256`, the P5 202+poll precedent, CSRF-by-method, the 422 convention, scopes, notes, caps, exception classes). Two real drifts: D1 auth — the design says no owner-only restriction, but the precedent is owner-only (`require_owner`, `main.py:2079`) and the design §1 says follow the precedent exactly, so the real choice is owner-only or owner+collaborator; D2 limit errors — the `"{detail, limit: true}"` shape does not exist, there is no error helper, and input and limit errors are both a plain 422. Two minors: the hash material carries an `"exposure|"` prefix the design omits (harmless); the backend-test claim is consistent but no route test exists in any VM copy (MacBook confirms on the Mac).
Exposure derivation schema 6→7 CHECKED AND CLOSED (Mayonnaise): the
syntheticGraph helper already carries `schema_version: 7` (line 124),
and no schema 6 remains anywhere in the file — the Blast Radius finding
was STALE; Mayonnaise made no edit (correct — there was nothing to
change) and re-ran the Exposure derivation harness once: 102 ok, 0
failures, DERIVATION TEST PASSED. No landing action arises from this
check. Hybrid design premises check DONE 2026-12-07 (Mayonnaise, VM
only, `hybrid-design-premises-check.md`, 9,026 B; report only, the design
was NOT edited): checked against the freshest Mac `main.py` copies (P9
mac-current + P5 base, byte-identical, 181,165 B). Most premises hold:
the route is at `main.py:2077` exactly, the counterfactual call is as
stated, the sha256 finding id + all four identity fields + the short
finding lacking component/scan + `projection_sha256` + the P5 202+poll
precedent + CSRF-by-method + the 422 convention + scopes, notes, caps
and exception classes all check out. Two real drifts for MacBook before
the H1–H5 ruling. D1, auth: the design says "no owner-only restriction,
any graph reader can call these routes" — but the precedent route is
owner-only (`require_owner`, `main.py:2079`), and §1 says "follow the
precedent exactly". The two contradict, and even `require_user` bars
reviewer POSTs. The real choice is owner-only or owner + collaborator.
D2, limit errors: `"{detail, limit: true}"` does not exist — there is no
error helper in `main.py`, and the route returns plain 422 for input and
limit errors alike (0 hits for `"limit: true"` in `main.py`). It is a new
shape the design tells implementation not to invent. Also two minors:
the hash material has an `"exposure|"` prefix the design omits
(harmless), and the backend-test claim is consistent with the code but
no route test exists in any VM copy — MacBook confirms on the Mac.
D-1 design premises check DONE 2026-12-07 ~19:49 IST (Mayonnaise, VM
only, `d1-design-premises-check.md`, 9,278 B; report only, the design
was NOT edited): every load-bearing premise HOLDS on the current Mac code
(mac-current `main.py` 181,165 B md5 `408b3a22…`, P5 base tree
schemas/security_graph/redact, mac-frontend snapshot + Microsegmentation
61,143 B md5 `14906dbf…`). Drift is citations + precision only, no
design rework needed: D1 — two citations moved as the file grew (twin
route 2061 → 2181, `_redacted_id` 201–208 → 217); D2 — the DELETE owner
gate is in-body, not decorator-level; D3 — the Twin's edges now also come
from stored relationships; D4 — the code's own docstring repeats the
imprecise premise. (CORRECTION: the last revision said "Mayonnaise is
verifying the D-1 design's premises" — the check was already DONE ~19:49
IST when that revision was written.) EXPOSURE CHAINS VS D-1 SURFACE CHECK DONE 2026-12-07 (Mayonnaise, VM
only, `exposure-chains-d1-consumer-check.md`, 4,342 B; report only, the
design and the page were NOT edited): Exposure Chains is NOT a sixth D-1
consumer — it calls only the inventory list (line 2153,
`/inventories?limit=50`, reads only item ids) and the security graph
(line 2172, `/v4/inventories/{id}/security-graph`); it never calls the
detail endpoint, never the twin endpoint, no mutations; zero reads of
`.properties`, `.tags`, policy fields, or the snapshot payload. P11 LEG
PROPOSAL DONE 2026-12-07 (Mayonnaise, VM only,
`runbook-exposure-chains-leg-proposal.md`, 13,889 B, 266 lines; proposal
only, the runbook was NOT edited): the Gap 10 leg in the runbook's
voice, D2 carried honestly as FAILED. Count correction:
Microsegmentation is the 31st row (P-31), Exposure Chains the 32nd
(P-32); B1 32/32, Operate 15 → 17, routes 25 → 27, files 36 → 38,
controls 578 + 24 + 22 = 624 (the extractor ran in a scratch dir, never
the inventory dir; the real `controls.json` is still 90,759 B,
untouched). Line-count fix DONE (Mayonnaise, verified on disk by Max):
the proposal's line 241 now reads 2,788 (was 2,789), the proposal is
13,889 B. Mayonnaise's queue is now EMPTY. Report only. VM only. P11 runbook cross-check DONE 2026-12-07
(Mayonnaise, VM only, `runbook-crosscheck.md`, 6,762 B; report only, the
runbook was NOT edited): the runbook has NO Exposure Chains leg at all
(0 mentions) — the finding is omission, not a wrong number.
Consequence: B1's hardcoded "30/30 operational" (line 411) and its
30-row table become wrong the moment the page lands (it would be the 32nd page); Gap 1's 578 self-corrects (defined as the fresh extractor
count at P11 time); B3 line 429 still says "Attack Paths", the name
Addendum 346 ruled out; D2: no false claim exists, but any future leg
must carry the D2 failure, not a pass. Recommendation: add a Phase 2 leg
+ 32nd B1 row if the page lands before the freeze, or a dated
out-of-freeze line if it does not. P7 page list cross-check DONE
2026-12-07 (Mayonnaise, VM only, `p7-list-crosscheck.md`, 6,372 B;
report only, neither file edited): both directions empty — all 7
inventory P7 pages are named in the runbook and every runbook P7 page
is in the inventory. The real finding is SHARED STALENESS: both lists
omit the same two pages — Microsegmentation is LANDED and in neither
list (the inventory snapshot still has App.tsx at 55,984 B and
SecurityPosture at 29,464 B vs the landed 29,481 B; the runbook mentions
the landing once, only as a stale-numbers warning, line 547) and
Exposure Chains is unlanded and in neither list, as expected. Counts
when refreshed: 30 → 32 pages, 25 → 27 nav routes, 578 → 624 controls
(578 + 24 Microsegmentation + 22 Exposure Chains, counted fresh by the
extractor in a scratch dir)
controls (N counted fresh by the extractor, not guessed); Exposure
Chains landing would make it 32 pages / 27 routes. Recommendation:
refresh both lists together once from the current Mac files before the
freeze — doing them separately is how they drifted apart. P7 status
summary DONE 2026-12-07 (Mayonnaise, VM only, `p7-status-summary.md`,
5,180 B): one page, all nine pages in a table with file + size + md5
(re-verified fresh), state, verification, and gate. Four pages clean on
their own terms — Blast Radius, Security Posture, Network Topology
(Holds 11–13, byte-identical to VM-verified copies) and Microsegmentation
(Addendum 362 PASS); Exposure, Identity, Threat Intel are landed but
drifted on the Mac after their VM verification, so their numbers do not
transfer. NOT landed; MacBook verifies before landing.

## Current state (2026-12-07 ~20:21 IST real time)

- HEAD `e91ee6d` on `codex/cloudsentinel-v4` (private repo, stays private
  until a provisional patent filing) — 34 files, +7,173 / −261. The
  landings above are committed in it. Uncommitted on top: this register
  refresh (VM only — the Mac is offline, nothing applied) + the status report's latest revision (round 4, ~20:21 IST real time,
118,797 B, md5 `772d0486…`, VM only — apply once when the Mac returns). The Mac copy of the status
  report still holds the 18:54 revision (md5 `d47af148`). Nothing merges
  into main without Mohit's explicit approval.
- Migration head 0026 (0024 threat-intel cache, 0025 P8 requalification,
  0026 service-identity relationships). Reserved: 0027 for P9 (built +
  verified, landing after MacBook verification), 0028 for Beta's proposals table (design VERIFIED PASS, Addendum 366;
implementation DONE, VM only — 414 passed / 5 skipped / 0 failed,
MacBook verifies, landing is a rebase after P9). Graph schema 7 (14 node types, SERVICE_IDENTITY
  the 14th).
- Backend suite 6,305 passed, 0 failed, 34 skipped (post-Hold-10,
  780.93 s) — BEFORE the re-pin; no full suite has run since the re-pin
  (the re-pin re-ran only the R2-related suites: 15 passed + 105 model
  tests + validators 42/42 + 33/33). Frontend: `tsc -b` clean, Vite build
  1,615 modules — BEFORE the Microsegmentation landing; tsc + build
  pending Mohit's run. Frontend pages 31 (26 nav routes), 37 inventory-scope `.tsx` files (38
total incl. `main.tsx`), 578 controls in the P11 inventory — VERIFIED
PASS (Addendum 365) and now the P11 checklist; stale again by P-31
(Microsegmentation, 24 controls) + P-32 (Exposure Chains, 22 controls)
+ the Assessments/Security Posture file changes, so a refresh is owed as
a P11 step. Refreshed total 624 controls, 32 pages, 27 routes, 38
files, B1 32/32 (P11 leg proposal). Current Mac frontend ~602 controls. App.tsx 56,255 B.
- Pins: engine `a8e60c15…`, extended `9c818f48…` REVIEWED (127
  declarations — was `a951bc8f…`, 120 decls; moved by the Gate 17
  discharge work → `14004fbc…`, 124 decls, then the T2 pin →
  `9c818f48…`, 127 decls; VM only, MacBook verifies), app `c7c727d1…`
  REVIEWED (VERIFIED PASS, Addendum 368 — a fresh Mac pull-back is still
  owed before it counts as landed).
- No NVD API key yet for threat-intel refresh. If obtained, store as a
  secret, never hardcode.
- Worker state: P9 build v1 done + rebase plan + fix designs done (Red
  Panda, MacBook verifies the build first, then rules on the fix
  options); P10 first evaluation done + D12 re-run done (39/50) + report
  DRAFT done + second-run plan done + D9 comparison script done + mode
  flag done + harness README done + state check done (all 7 checks PASS)
  + draft numbers crosscheck done (ONE mismatch, §8 line 720) +
  second-run prerequisites check done (1 met / 1 in progress / 5 blocked
at check time — the real second run cannot start; the proposals table
implementation now EXISTS, VM only) + D9 compat check done (FULLY
COMPATIBLE) (Green Peas, VM only, NOT CLAIMED — the real second run
awaits the verified/landed lab + the proposals table landing); Exposure Chains BUILD DONE + hybrid endpoint design DONE +
  re-base DONE + wired re-check DONE + landing instructions DONE +
  package check DONE + hybrid premises check DONE (2 real drifts for
MacBook) + runbook cross-checks DONE + P7 status summary DONE + D-1
premises check DONE + D-1 consumer check DONE (NOT a sixth consumer) +
P11 leg proposal DONE + numbers (624, 32/27, B1 32/32) (Mayonnaise, VM
only, MacBook verifies; queue EMPTY); Microsegmentation landed + session-expiry fix done + live click test
for the remaining pages DONE 83/83 (Sun Burn, VM only, MacBook verifies;
gap item 1 now closes for all 9 pages, 373/373); P11 inventory re-update VERIFIED PASS + live-click test VERIFIED PASS
290/290 + 367 follow-ups DONE (empty-state 8/8 + 8/8, per-run log
verified) (Mocktail, gap item 1 closes for the 4 pages); re-pin VERIFIED PASS (Butter, fresh Mac
  pull-back owed); Gate 17 discharge work + T2 pin + O3 findings closure + O2-P2
forced-timeout measurement DONE + R3/O2 proposals DONE + closure
checklist DONE + hard-bound design DONE (Butter, VM only, MacBook
verifies — the O2-P2 timeout is NOT a reliable wall-clock bound, a
decision for Mohit/MacBook; work fully done, parked); SNAP review closed (Alpha) + dataset refresh package assembled and
pending re-landing + dataset README done + final dataset state check
done (all 6 checks PASS) + README re-fetch check FAILED TWICE and
stopped (persistent reachability problem for cisa.gov + NVD from this
sandbox; shipped dataset unaffected; no further retries without a
main-chat decision); P5 proposals implementation DONE (Beta, VM only — migration 0028 +
table + list/by-id endpoints, 414 passed / 5 skipped / 0 failed, patch
verified applies cleanly; Green Peas' compat check DONE, FULLY
COMPATIBLE; Beta's D9 live pull DONE, exit 0, "not comparable", NULL
never 0; Beta now drafting Fix C); security review 20261207b done
  (Red Panda — M-1, D-1, L-1, L-2, L-3, L-4, L-5, L-6, L-8 and L-9 fix
  designs DONE; L-10 DONE (20,944 B, 22 sites); Red Panda now on the L-11 fix design). MacBook queue: SNAP review verification
  (active); then P9 build, literature review, session-expiry fix,
  Exposure Chains, U08B assessments leg re-run. (P11 re-update, P10 first
  run, P5 design, P11 gap item 1, and the re-pin are all CLOSED — Addenda
  365/364/366/367/368.)
- Standing rule change (Mohit, 2026-12-07 ~18:13 IST): routine dead-code
  cleanup and implementation decisions within the approved scope need no
  further approval; the per-hold approval pattern is retired for in-scope
  work. MacBook independent verification remains the gate.
- Still open: Gate 17 (O2's core — a proof premise; three rulings: O2
standard, soft-timeout sufficiency, R3 restatement — the R3/O2 proposals
+ closure checklist + hard-bound design are DONE, VM only, MacBook
verifies; the O2-P2 timeout is NOT a reliable wall-clock bound — a
decision for Mohit/MacBook; the obligations-module docstring correction patch is READY (2,951 B +
note 4,917 B, NOT applied), ready once MacBook clears it — do NOT apply
it to the module); Mac-side acceptance (full suite at the new
  head, 2.0 demo run, live OSV re-scan, Postgres discovery); admin
  password reset (deferred); VoiceOver half of item 7; r6 Mac
  reconciliation paused at 54/390 files; U08B assessments leg re-run on
  the Mac; CSX-SRB first Mac run (extended runner) pending; P9 lab D8
  independent replay (second agent re-running the frozen inputs); the
  fresh Mac pull-back for the re-pin; the dataset re-landing
  (`c11808f0…` + refreshed scripts, package assembled).
