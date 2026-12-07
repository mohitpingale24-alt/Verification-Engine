# CloudSentinel-X 4.0 implementation register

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
| P3 exposure, paths and blast radius | Open. Derived impact requires explicit model assumptions and provenance. |
| P4 formal model checking | R1 solver deadline corrected. Refinement obligations, temporal fragments and independent reference verification remain open. |
| P5 recovery-aware policy synthesis | Open. Reuse existing authorization, recovery checks and certificate replay where their semantics apply. |
| P6 threat intelligence and posture | Open. Existing advisory data remains available through the r6 pipeline. |
| P7 enterprise interface | Open. The existing 18 pages remain in place. |
| P8 continuous monitoring and evidence | Open. Existing job, relationship and monitoring paths supply integration points. |
| P9 operational laboratory | Open. Prior disposable r6 qualification applies to its tested inputs. |
| P10 research evaluation | Open. No originality, performance or patentability claim is made in this increment. |
| P11 final qualification and delivery | Open. Private main remains the r6 baseline. |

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
