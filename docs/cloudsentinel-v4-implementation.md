# CloudSentinel-X 4.0 implementation register

> **Refreshed 2026-12-07 ~18:22 IST (Prestige, read-only read first).**
> Amended ~18:27 IST: the Alpha dataset section (landed 18:23 IST, not
> pending) and the MacBook queue corrected — see those sections.
> The file as it stood (35,887 B, last modified 2026-12-07 16:24 IST, with an
> uncommitted modification of unknown authorship) was read in full before
> editing; no existing section was discarded or rewritten — the refresh
> updates the phase table to the current state and appends the landings and
> state changes since, under "Committed landings the register had not
> recorded" and "Holds 9–14". Current HEAD is `7cce5b0`; Holds 9–14, the
> orphan removal and the Beta benchmark landing are uncommitted on top of it.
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
| P4 formal model checking | Extended models landed (a635dfe); R2 machinery landed (b419435); R2 obligations checker applied, Hold 9, uncommitted; Lemma 3 counting settled — "ten-template" exactly right (Addendum 354). Gate 17 still open. |
| P5 recovery-aware policy synthesis | Landed (49fe834); producer gap CLOSED (Addendum 348, Hold 10); app pin 657eec52… REVIEWED (renamed from PROPOSED, see below). |
| P6 threat intelligence and posture | Package landed (6513c5e); wiring landed (f165966, migration 0024). No NVD API key yet. |
| P7 enterprise interface | Exposure (1691755) + rework (c41e172), Identity (2a53baf), Threat Intelligence (9910139), Formal Verification workbench (7cce5b0), Blast Radius (Hold 11), Security Posture (Hold 12), Network Topology (Hold 13). 30 pages, 25 nav routes; P11 inventory refreshed (591 controls, 39 files at refresh). |
| P8 continuous monitoring and evidence | Landed (2c5e16d, migration 0025, REVIEWED pin a951bc8f…); index bound measured (10,000 kept, 12.8× headroom); weekly full re-run manual by Mohit's decision. |
| P9 operational laboratory | Design done (Red Panda, VERIFIED PASS Addendum 349); build in progress (Red Panda). |
| P10 research evaluation | Design done, VERIFIED PASS (Addendum 357); harness build started (Green Peas). |
| P11 final qualification and delivery | Page inventory done (Sun Burn) and refreshed (Prestige, 30 pages / 591 controls); MacBook verifies the refresh before it becomes the checklist. Private main remains the r6 baseline. |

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

The R2 app pin covers 67 declarations across policy synthesis and the temporal checker. The schema-7 fingerprint was independently recomputed as `657eec5223fc5e9dbfbf23df2411d24f218d320b99599390490e564133b64cc0`. The dedicated semantic review remains open. (Superseded 2026-12-07: the pin was renamed to `APP_REVIEWED_FINGERPRINT`, state reviewed — see "App-pin rename" below.)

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

## Holds 9–14 (working tree, uncommitted on top of 7cce5b0)

Applied to the Mac working tree after HEAD `7cce5b0`; none is committed.
"Hold" is the Mac-side landing sequence; MacBook verification is the gate
before anything counts as landed.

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
- Hold 12 — Security Posture page: `SecurityPosture.tsx` (29,464 B,
  588 lines) + hand-merged App.tsx wiring (Gauge icon). Addendum 352
  VERIFIED PASS (derivation 54/54, typecheck 0, browser 30/30, wired
  14/14). Typecheck clean, build 1,615 modules.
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
591 controls, 39 files — see the P11 section above).

## App-pin rename (APP_REVIEWED_FINGERPRINT)

The app pin constant was renamed to `APP_REVIEWED_FINGERPRINT` and its state
to reviewed (from PROPOSED, 2026-12-07, Addendum 340). Pin
`657eec5223fc5e9dbfbf23df2411d24f218d320b99599390490e564133b64cc0`,
67 declarations across policy synthesis and the temporal checker. Fresh
recompute matched; applied to the Mac and pull-back verified. MacBook
verifies before it counts as landed.

Current pins: engine `a8e60c15…` (conditional_review, three open
obligations); extended `a951bc8f…` REVIEWED (120 declarations); app
`657eec52…` REVIEWED.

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
decision).

## Beta benchmark landing (Addendum 358 VERIFIED PASS)

Landed 2026-12-07 ~18:17 IST (working tree, uncommitted), verified PASS
under Addendum 358 before landing: `scripts/csx_srb_benchmark.py`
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

## Alpha dataset deliverable (Addendum 359 VERIFIED PASS, LANDED)

Alpha's CSX-SRB dataset deliverable is verified PASS under Addendum 359
and LANDED on the Mac 2026-12-07 ~18:23 IST (working tree, uncommitted):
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
SNAP terms review is the only gated acquisition.

## Current state (2026-12-07 ~18:22 IST)

- HEAD `7cce5b0` on `codex/cloudsentinel-v4` (private repo, stays private
  until a provisional patent filing). Uncommitted on top: Holds 9–14,
  orphan removal, Beta benchmark landing, Alpha dataset landing. Nothing
  merges into main without Mohit's explicit approval.
- Migration head 0026 (0024 threat-intel cache, 0025 P8 requalification,
  0026 service-identity relationships). Graph schema 7 (14 node types,
  SERVICE_IDENTITY the 14th).
- Backend suite 6,305 passed, 0 failed, 34 skipped (post-Hold-10,
  780.93 s). Frontend: `tsc -b` clean, Vite build 1,615 modules.
  Frontend pages 30 (25 nav routes), 36 `.tsx` files, 578 controls after
  the orphan removal. App.tsx 55,984 B / 503 lines.
- Pins: engine `a8e60c15…`, extended `a951bc8f…` REVIEWED, app
  `657eec52…` REVIEWED.
- No NVD API key yet for threat-intel refresh. If obtained, store as a
  secret, never hardcode.
- Worker state: P9 build (Red Panda, in progress); P10 harness build
  (Green Peas, started); Attack Paths build as Exposure Chains
  (Mayonnaise, started); Microsegmentation build (Sun Burn, in progress);
  P11 re-update done (Prestige, MacBook verifies); app-pin rename
  (Butter, MacBook verifies). MacBook queue: app-pin rename
  verification (active), Microsegmentation page verification, P11
  re-update verification.
- Standing rule change (Mohit, 2026-12-07 ~18:13 IST): routine dead-code
  cleanup and implementation decisions within the approved scope need no
  further approval; the per-hold approval pattern is retired for in-scope
  work. MacBook independent verification remains the gate.
- Still open: Gate 17 (R2 obligations undischarged, R3 liveness caveat,
  `synthesize_containment` outside every pin — T2); Mac-side acceptance
  (full suite at the new head, 2.0 demo run, live OSV re-scan, Postgres
  discovery); admin password reset (deferred); VoiceOver half of item 7;
  r6 Mac reconciliation paused at 54/390 files.
