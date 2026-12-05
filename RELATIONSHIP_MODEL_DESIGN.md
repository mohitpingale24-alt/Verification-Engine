# CloudSentinel-X — Persistent Typed Relationship Architecture (P1)

**Status:** Design only. No code, no migration file, no change to any source file.
**Target revision:** Alembic `0012` (head was `0011` after the Step 1 R1 seal; `backend/migrations/versions/0011_sbom_target_sealed.py`). The design doc originally said 0011; that number was taken by the Step 1 migration, so the implementation is 0012.
**Scope:** `~/workspace/eri_data_collection/dev/` only. Nothing in `qual-r4/` (accepted r4 candidate — immutable) is read for change or written.
**Date:** 2026-11-30.

## 1. Goals / non-goals

### Goals

1. One persistent, typed edge table connecting the ten domains the user named —
   resources, identities (principals), workloads, releases, software components,
   vulnerabilities (advisories), backups, recovery contracts, assessments
   (analyses), evidence — so a cross-domain question is answered by a query,
   never by re-scanning JSON blobs or string-matching at read time.
2. Stable identifiers: every edge endpoint is a canonical id produced by exactly
   one function per entity type (Section 5). The G3 id-space mismatch is fixed
   by design, not by another comparison-time shim (Section 5.1).
3. Workspace isolation from day one, even though today there is exactly one
   workspace (`"primary"`).
4. Provenance on every edge: no edge without a producing operation and an
   evidence row id.
5. Evidence freshness: every edge carries `last_verified_at` and a per-type
   staleness policy, so a query can say "fresh", "stale", or "unknown" instead
   of silently presenting old links as current.
6. Assessment invalidation consumes edges (Section 8), replacing the current
   string-set intersection over snapshot payloads.
7. `requalify_osv_scans` becomes wired: requalification invalidates edges, it
   does not only flip a scan row.

### Non-goals

- No inferred transitive dependency relationships. A chain is reported as a
  chain of single evidenced hops; a missing hop is reported as `unknown`
  (Section 7).
- No edges without a provenance evidence id (Section 4).
- No cross-workspace edges.
- No string-contains / substring / fuzzy matching as a relationship source
  (Section 9). Exact equality on stored canonical ids only.
- No rewrite of stored history: frozen snapshot payloads, contract bodies,
  analysis rows, and scan rows keep their stored ids byte-for-byte. Edges
  canonicalize at write time; they do not migrate old payloads.
- No public REST writer for edges. Edges are written only by named producers
  inside server transactions (Section 6).
- No ML, no scoring, no new verdict semantics. This is persistence and
  traversal only; the engine still reads `InventoryPayload.relationships`
  for a single assessment run (see Open Question 3).

## 2. Current-state findings

All paths are under `dev/backend/app/` unless stated otherwise. Line numbers
verified against the dev workspace on 2026-11-30.

### 2.1 There is no cross-domain link table

`database.py` defines 25 models and **zero** tables whose job is linking
domains. The only cross-domain references are:

| Link today | Where | Form |
|---|---|---|
| Contract → snapshot / workload / backups / keys / principals | `database.py:64-76` (`RecoveryContract.body` JSON) + `schemas.py:170+` (`ContractBody.workload_id`, `backup_ids`, `required_key_ids`, `*_principal_arn`) | Plain strings inside a JSON column; validated only at creation by membership test (`main.py:160-175` `validate_contract_references`) |
| Analysis → contract / snapshot | `database.py:77-93` (`Analysis.contract_id`, `snapshot_id` FKs, `contract_snapshot` JSON) | Real FKs for contract/snapshot; everything *inside* the snapshot is JSON |
| Analysis staleness | `database.py:77-93` + `service.py:339-374` | A boolean `reassessment_needed` inside `Analysis.summary` JSON, plus `stale_as_of_run_id` / `stale_reason` |
| Scan → components / findings | `database.py:299-347` (`SbomScan`, `SbomComponent.scan_id` FK, `VulnerabilityFinding.scan_id` FK) | Real FKs to the scan; but `VulnerabilityFinding` carries `component_name` / `component_version` as **strings** with no FK to `SbomComponent` and no ecosystem column, and `SbomComponent` has no uniqueness on `(name, version, ecosystem)` — every scan mints fresh UUID rows |
| Advisory identity | `database.py:349-361` (`AdvisoryCache`, unique on `(advisory_id, ecosystem, package, version)`) | The only component-keyed identity in the schema |
| Inventory → resources / relationships | `database.py:50-63` (`Inventory.payload` JSON) + `schemas.py:109-116` | `payload["resources"]` and `payload["relationships"]` are JSON; `Relationship.kind` is a free string (`schemas.py:95-97`) |
| Job → entity | `database.py:115-134` (`Job.params` JSON) | References live as `params["source_id"]` / `params["scan_id"]` / `params["contract_id"]` strings; delete-guards and dedupe re-scan jobs in Python (`main.py:469-473`, `main.py:636-640`, `main.py:895`) |

### 2.2 Identity is formed differently in every domain

- **Collected resources.** `CollectedResource.id` is `stable_id(kind, source_id,
  external_id)` = `sha256(kind + source_id + external_id)`
  (`service.py:31-33`, `database.py:259-274`). It is **source-scoped**: the
  same logical resource discovered by two sources gets two different PKs, and
  the PK is an opaque hash — it cannot be reversed to the resource it names.
  Uniqueness is `(source_id, kind, external_id)` (`database.py:272-273`).
- **Snapshot (inventory payload) resources.** Local promotion builds ids as
  `local://{kind}/{external_id}` (`service.py:267-296`, `_build_inventory_payload`,
  lines 281-284). Cloud import keeps **native ids verbatim** (`"i-payments"`,
  `"key-x"`) (`adapters.py:921-977`, `_cloud_import`, which stores the
  validated payload as-is). So the same EC2 instance is `local://ec2_instance/i-payments`
  in one snapshot and `i-payments` in another.
- **The G3 mismatch (comparison-only fix).** `canonical_resource_id()` /
  `canonical_snapshot_resource_id()` (`service.py:86-125`) canonicalize to
  `local://{kind}/{id}` **only as a comparison key** for change detection.
  The docstring at `service.py:88-102` states the reason explicitly: stored
  snapshot ids are NOT rewritten because contract bodies reference them
  verbatim and the engine/Twin key off stored ids. Consequences: (a) the
  canonical form exists in no persisted column; (b) every consumer must
  remember to call the canonicalizer, in the right direction, on both sides;
  (c) `canonical_resource_id` is idempotent only because of the `startswith("local://")`
  guard (`service.py:103-111`) — a second canonicalization pass would
  otherwise double-prefix. This is the exact gap the edge table closes:
  edges store the canonical id once, at write time, produced by one function.
- **Components.** Identity is `(ecosystem, name, version)` matched in memory
  (`service.py:608-625` `_refresh_advisories_for_known_components` dedupes on
  that triple; `sbom.py:370-398` `_detail_matches_component` matches on
  `(ecosystem, name)`). `SbomComponent` rows are per-scan UUIDs with no
  cross-scan identity; a component's only stable key is its purl when present
  (`database.py:324-335`, `purl` nullable, no uniqueness).
- **Advisories.** `advisory_id` string (`GHSA-…` / `CVE-…`) on
  `VulnerabilityFinding` (`database.py:336-347`) and `AdvisoryCache`
  (`database.py:349-361`). No advisory row is ever referenced by an analysis
  or contract.
- **Contracts / analyses / inventories / scans / runs.** UUID row ids
  (`database.py:52, 66, 79, 243, 301`, all `String(36), default=uid`). Stable,
  but a contract's *contents* (workload, backups, keys) are strings inside
  `body`, not rows.
- **Principals.** ARN strings inside `payload["principals"]`
  (`schemas.py:82-93`); the engine resolves them through an in-memory alias
  map (`engine/inventory.py:61-82`, `aliases` / `typed_aliases` keyed by ARN
  and `key_id`).
- **Scans vs releases.** `SbomScan.target` is a raw filesystem path string
  (`database.py:299-322`, `String(2048)`). Nothing links a scan to the
  `release_artifact` collected resource for the same path, so the
  release → scan → assessment chain does not exist in storage.
- **Workspace.** There is exactly one workspace row, id `"primary"`
  (`database.py:44-48`, `main.py:258-276`). **No domain model has a
  `workspace_id` column** (grep: 0 occurrences in `database.py`). Isolation
  today is "there is only one workspace", not a constraint.

### 2.3 Relationships live only as strings inside JSON, or are recomputed by matching

1. **Snapshot relationships.** `InventoryPayload.relationships` is a list of
   `{source, target, kind}` with free-text `kind` (`schemas.py:95-97`).
   The engine consumes them by string equality at assessment time
   (`engine/inventory.py:84-99` `related()`, keyed on `(source, kind)`), and
   hard-codes the kinds it understands: `depends_on`, `encrypted_by`,
   `stored_in` (`engine/inventory.py:100-116` `backup_keys()`, `vault()`).
   A typo'd kind is silently invisible to the engine; a kind the engine
   doesn't know is silently ignored.
2. **Discovery relationships are lossy.** `_build_inventory_payload`
   (`service.py:267-296`) drops any adapter relationship whose target is not
   in the discovered set (lines 289-291) and `discover()` truncates
   relationships/principals/gaps at central caps
   (`adapters.py:355-414`). Only the `contains` kind is ever produced by
   local adapters (`adapters.py:448, 544, 596` — directory→file,
   sqlite_db→table, postgres_db→table). Cloud import passes through
   whatever kinds the file declares (`adapters.py:921-977`).
3. **Reassessment is a string-set intersection, recomputed per run.**
   `_reassessment_contracts` (`service.py:317-336`) loads *every* contract and
   *every* snapshot payload, canonicalizes stored ids in Python, and
   intersects with changed ids. It works (G3 tests pass) but it is O(contracts
   × snapshot size) per collection run, has no persisted record of *which*
   resource changed against *which* contract, and cannot answer "what changed
   for this contract" without re-reading all payloads.
4. **Staleness is a JSON flag with one consumer.** `_mark_flagged_analyses_stale`
   (`service.py:339-374`) writes `summary["reassessment_needed"] = True` plus
   `stale_as_of_run_id`. The only consumer in the product is one table cell
   (`frontend/src/DataSources.tsx:428` renders `summary?.reassessment_needed ?
   'Yes' : 'No'` on the runs table; `frontend/src/types.ts:146`). No page,
   no API, and no worker reads it as a queue.
5. **`requalify_osv_scans` is unwired.** It is defined at `service.py:885-925`
   and called only from tests
   (`backend/tests/test_data_collection_g2_osv_correctness.py:331`). No route,
   no worker kind, no scheduled job calls it. Its own docstring states the
   reason invalidation stops at the scan row: *"no Analysis or
   RecoveryContract row references a SbomScan (there is no scan FK anywhere
   in the schema), so no approval can be invalidated by reference."*
6. **`vuln_intel` is a dead end.** `_vuln_intel` (`adapters.py:980-987`)
   returns zero resources and one coverage gap; the refresh path
   (`service.py:608-625`) dedupes known components in memory from the latest
   500 `SbomComponent` rows and never persists which advisory affects which
   component outside a single scan's `VulnerabilityFinding` rows.
7. **Advisory freshness exists only on the scan row.** `SbomScan.advisory_stale`
   / `advisory_fetched_at` (`database.py:299-322`) and
   `ADVISORY_MAX_AGE_SECONDS = 7 * 24 * 3600` (`sbom.py:23`) govern whether a
   scan verdict is trusted. Nothing equivalent exists for any other link.
8. **Route/worker inventory (for the API spec).** `main.py` has 80 route
   decorators (survey said 78; recount on 2026-11-30: 80 `@app.*`). Worker
   kinds are `scan, analysis, hardening, recoverability, local_lab,
   evidence_review, collection, sbom_scan` — 8 kinds (`worker.py:42, 46, 226,
   244, 269, 273, 287, 309`).

## 3. Edge model

### 3.1 Table name

**`domain_relationships`.**

Justification: (a) it says what the rows are — relationships *between
domains* (resource ↔ advisory ↔ contract ↔ assessment), not generic graph
edges and not the per-snapshot `InventoryPayload.relationships` list, which
keeps its name and its per-assessment-run role; (b) `relationships` alone
would collide conceptually with the payload field and with SQLAlchemy
relationship attributes; (c) `edges` / `links` / `graph_edges` describe a
mechanism, while `domain_relationships` describes the product meaning and
matches the program language ("cross-domain", "relationship architecture").

### 3.2 Columns

All timestamps are Unix epoch floats, matching every other model
(`database.py`, `created_at: Float, default=time.time`). All ids are strings.

| Column | Type | Null | Meaning |
|---|---|---|---|
| `id` | `String(36)`, PK, `default=uid` | No | Edge row id (UUID). Never used as an endpoint; endpoints are canonical ids. |
| `workspace_id` | `String(20)` | No, default `"primary"` | Scope. See §3.5. |
| `source_type` | `String(32)` | No | Entity type of the source endpoint (§4.1). CHECK against the closed enum. |
| `source_id` | `String(2048)` | No | Canonical id of the source endpoint (§5). |
| `source_version` | `Integer` | No, default `0` | Version of the source entity when versioned (contract `version`; else `0`). Part of the uniqueness key so a contract update can write new edges without colliding with the old version's edges. `0` = unversioned; never NULL (NULLs compare as distinct in UNIQUE constraints on both PostgreSQL and SQLite, which would silently defeat dedupe). |
| `rel_type` | `String(32)` | No | Closed enum (§4.2). CHECK constraint. |
| `target_type` | `String(32)` | No | Entity type of the target endpoint (§4.1). CHECK against the closed enum. |
| `target_id` | `String(2048)` | No | Canonical id of the target endpoint (§5). |
| `status` | `String(16)` | No, default `"active"` | `active` / `superseded` / `invalidated`. CHECK constraint. Never delete an edge row: invalidation and supersession are status changes, so history survives. |
| `producer` | `String(32)` | No | Which named producer created the edge (§6.1). CHECK against the closed producer enum. |
| `producer_ref` | `String(36)` | No | Row id of the producing operation's record (collection run id, scan id, contract id, analysis id, review id, monitor id). |
| `evidence_id` | `String(36)` | No | **Required.** Row id of the evidence justifying the edge (run id, scan id, inventory id, contract id, analysis id). Usually equal to `producer_ref`; differs when the evidence is a different row than the producer (e.g. promotion: `producer_ref` = run id, `evidence_id` = promoted inventory id). An edge with no evidence id cannot be inserted (NOT NULL + writer validation). |
| `evidence_kind` | `String(32)` | No | Which table `evidence_id` points at: `collection_run`, `sbom_scan`, `inventory`, `contract`, `analysis`, `evidence_review`, `advisory_cache`. CHECK constraint. |
| `created_at` | `Float` | No | Edge creation time. |
| `updated_at` | `Float` | No | Last status / re-verification time. |
| `last_verified_at` | `Float` | No | Last time a producer confirmed this link still holds. Set to creation time on insert; refreshed by re-verification upserts. |
| `verified_by` | `String(36)` | Yes | Row id of the run/scan that last re-verified the edge (NULL until first re-verification). |
| `stale_after_seconds` | `Integer` | Yes | Time-based TTL snapshot at write time, per §3.6. NULL = no time-based expiry; the edge goes stale only by lifecycle event (supersession / invalidation / removal). |
| `invalidated_at` | `Float` | Yes | Set when `status` becomes `invalidated`. |
| `invalidated_by` | `String(36)` | Yes | Row id of the operation that invalidated the edge (run id, requalification invocation, contract update). |
| `invalidation_reason` | `String(500)` | Yes | Short machine-stable reason code + human text, e.g. `g2_requalification`, `resource_removed`, `advisory_superseded`. |
| `detail` | `JSON`, default `{}` | No | Small structured facts only (e.g. `{"fixed_version": "1.2.3"}` on an `AFFECTS` edge). Must NOT contain resource ids, ARNs, paths, or anything that duplicates a column — ids live in columns, never inside JSON. |

### 3.3 Constraints

- `uq_domain_relationship`: `UNIQUE (workspace_id, source_type, source_id,
  source_version, rel_type, target_type, target_id)`. One active-or-historical
  row per (source, version, type, target) per workspace. Re-verification
  upserts into this row; it never inserts a duplicate.
- `ck_domain_relationship_status`: `status IN ('active', 'superseded',
  'invalidated')`.
- `ck_domain_relationship_types`: `source_type`, `target_type` in the §4.1
  enum; `rel_type` in the §4.2 enum; `producer` in the §6.1 enum;
  `evidence_kind` in the §3.2 list. (SQLite/PostgreSQL CHECKs, same style as
  `ck_user_role`, `database.py:27`.)
- `ck_domain_relationship_no_self_edge`: `NOT (source_type = target_type AND
  source_id = target_id)`. No edge points at itself.
- `ck_domain_relationship_invalidation`: `status = 'invalidated'` implies
  `invalidated_at IS NOT NULL AND invalidation_reason IS NOT NULL`;
  `status <> 'invalidated'` implies `invalidated_at IS NULL`. Enforced in the
  writer as well (CHECKs with NULL semantics are easy to get wrong on one
  backend; the writer is the primary enforcement, the CHECK is the backstop).
- Allowed `(source_type, rel_type, target_type)` triples are enforced in the
  writer (§6.2), not by CHECK — a CHECK cannot practically enumerate triples
  and stay readable. A test asserts the writer rejects every off-list triple.

### 3.4 Indexes

- `ix_domain_relationships_source`: `(workspace_id, source_type, source_id,
  status)` — forward traversal ("what does this entity link to?").
- `ix_domain_relationships_target`: `(workspace_id, target_type, target_id,
  status)` — reverse traversal ("what links to this entity?"). This is the
  index the impact query lives on.
- `ix_domain_relationships_type_target`: `(workspace_id, rel_type, target_type,
  target_id, status)` — "which advisories affect this component" / "which
  scans contain this component".
- `ix_domain_relationships_evidence`: `(evidence_id, evidence_kind)` —
  invalidation by evidence row (requalification, scan supersession).
- `ix_domain_relationships_freshness`: `(workspace_id, rel_type,
  last_verified_at)` — stale-edge sweeps per type.
- `ix_domain_relationships_created_id`: `(created_at, id)` — keyset paging,
  matching the convention at `database.py:382-387`.

### 3.5 Workspace isolation

- Every edge carries `workspace_id`, default `"primary"`, NOT NULL. All
  read/write queries filter on it. The writer rejects an edge whose
  endpoints resolve in different workspaces (today there is one workspace,
  so this is a forward guard, not a live branch).
- No cross-workspace edges: the writer validates that source and target both
  resolve under the same `workspace_id` and rejects otherwise. There is no
  API to create an edge in another workspace.
- Owner rules: unchanged from the rest of the app — any authenticated user in
  the workspace may read edges; edges are created only by server-side
  producers, never directly by a user request, so no per-user ownership
  column is needed. If multi-tenancy ever arrives, `workspace_id` is already
  the partition key; the migration then is an index change, not a backfill.

### 3.6 Freshness (staleness policy per edge type)

Freshness is computed, not stored as a boolean: an edge is **fresh** when
`status = 'active'` AND (`stale_after_seconds IS NULL` OR
`now <= last_verified_at + stale_after_seconds`); **stale** when active but
past TTL; **superseded** / **invalidated** by status. The impact query
(§7) reports the computed value on every edge it returns.

| Edge types | `stale_after_seconds` | Rationale |
|---|---|---|
| `CONTAINS` (discovery) | 7 days (604800) or the source's `schedule_seconds` if set and smaller | A discovered containment holds until the next run re-verifies it; a scheduled source re-verifies on its own cadence |
| `CONTAINS` (scan → component) | NULL (lifecycle only) | A scan's component list is immutable history; it ends by supersession when a newer scan for the same target completes |
| `DEPENDS_ON`, `ENCRYPTED_BY`, `STORED_IN` (declared) | NULL (lifecycle only) | Declared links hold until the declaring snapshot/contract is superseded |
| `BACKS_UP`, `PROTECTS`, `RECOVERS_VIA` | NULL (lifecycle only) | Hold until the contract version bumps (old-version edges → `superseded`) or the contract is deleted |
| `ASSESSES`, `EVIDENCES` | NULL (lifecycle only) | An assessment's links are historical fact; staleness of the *assessment* is the `reassessment_needed` flag, not edge expiry |
| `AFFECTS` | 604800 (7 days) | Matches `ADVISORY_MAX_AGE_SECONDS` (`sbom.py:23`); advisory data older than 7 days is not trusted, same as scan verdicts today |
| `HAS_SCAN` | NULL (lifecycle only) | Ends when a newer scan for the same release completes |
| `SUPERSEDES` | NULL (permanent) | Historical record, never expires |
| `MONITORS`, `COLLECTED_FROM`, `DERIVED_FROM` | NULL (lifecycle only) | End when the monitor/source/run is deleted |

## 4. Entity types and the closed relationship-type enum

### 4.1 Entity types (closed enum for `source_type` / `target_type`)

`RESOURCE`, `PRINCIPAL`, `COMPONENT`, `ADVISORY`, `CONTRACT`, `ANALYSIS`,
`INVENTORY`, `SBOM_SCAN`, `DATA_SOURCE`, `COLLECTION_RUN`, `EVIDENCE_REVIEW`,
`EVIDENCE_MONITOR`. Twelve types. `RESOURCE` covers workloads, backups,
releases, vaults, keys, databases, tables, files — distinguished by the
resource *kind* embedded in the canonical id (§5), not by a separate entity
type. `INVENTORY` is the snapshot row; the snapshot's *contents* are
`RESOURCE` endpoints.

### 4.2 Relationship types (closed enum — 15 types, each with a real producer)

| # | `rel_type` | Source → Target | Producer (§6.1) | Meaning |
|---|---|---|---|---|
| 1 | `CONTAINS` | `RESOURCE` → `RESOURCE`; `SBOM_SCAN` → `COMPONENT` | discovery promotion; cloud import; scan completion | Parent contains child (directory→file, db→table); scan contains component |
| 2 | `DEPENDS_ON` | `RESOURCE` → `RESOURCE` | cloud import (declared only) | Declared dependency between resources, as stated in the imported inventory |
| 3 | `ENCRYPTED_BY` | `RESOURCE` → `RESOURCE` | cloud import (declared only) | Backup encrypted by a KMS key, as declared |
| 4 | `STORED_IN` | `RESOURCE` → `RESOURCE` | cloud import (declared only) | Recovery point stored in a backup vault, as declared |
| 5 | `BACKS_UP` | `RESOURCE` → `RESOURCE` | contract creation / update | Workload is backed up by a recovery point (`ContractBody.backup_ids`) |
| 6 | `PROTECTS` | `CONTRACT` → `RESOURCE` | contract creation / update | Contract protects a workload (`ContractBody.workload_id`) |
| 7 | `RECOVERS_VIA` | `CONTRACT` → `PRINCIPAL` | contract creation / update | Contract restores via a recovery principal (`recovery_principal_arn`, `independent_recovery_principal_arn`) |
| 8 | `ASSESSES` | `ANALYSIS` → `CONTRACT` | analysis / recoverability job completion | Analysis assesses a contract |
| 9 | `EVIDENCES` | `INVENTORY` → `ANALYSIS`; `INVENTORY` → `EVIDENCE_REVIEW` | analysis creation; evidence-review creation | Snapshot evidences an assessment / review |
| 10 | `AFFECTS` | `ADVISORY` → `COMPONENT` | scan completion; advisory refresh (`vuln_intel` run) | Advisory affects a component version |
| 11 | `HAS_SCAN` | `RESOURCE` → `SBOM_SCAN` | scan completion | Release artifact has an SBOM scan (target path exactly matches the collected release resource) |
| 12 | `SUPERSEDES` | `ANALYSIS` → `ANALYSIS`; `INVENTORY` → `INVENTORY` | analysis creation; inventory promotion | Newer assessment / snapshot supersedes the previous one for the same contract / source |
| 13 | `MONITORS` | `EVIDENCE_MONITOR` → `ANALYSIS`; `EVIDENCE_MONITOR` → `DATA_SOURCE` | monitor creation | Monitor watches an analysis (and its evidence source) |
| 14 | `COLLECTED_FROM` | `RESOURCE` → `DATA_SOURCE`; `COLLECTION_RUN` → `DATA_SOURCE` | collection persistence loop; run creation | Resource / run came from a data source |
| — | `DERIVED_FROM` | `INVENTORY` → `COLLECTION_RUN` | inventory promotion | Snapshot was promoted from a collection run |

Note: the table lists 15 rows because `DERIVED_FROM` is a distinct type from
`COLLECTED_FROM`; the enum has **15 types**. (Count: CONTAINS, DEPENDS_ON,
ENCRYPTED_BY, STORED_IN, BACKS_UP, PROTECTS, RECOVERS_VIA, ASSESSES, EVIDENCES,
AFFECTS, HAS_SCAN, SUPERSEDES, MONITORS, COLLECTED_FROM, DERIVED_FROM.)

Deliberately **excluded** (no producer, no evidence): transitive
`DEPENDS_ON` chains inferred from two hops; `RELEASE → WORKLOAD` (no
discovery evidence anywhere links a release artifact to a workload);
`CONTRACT → COMPONENT` (no evidence links a contract to a component version
except through a snapshot, which is a chain, not an edge); `ADVISORY →
CONTRACT` / `ADVISORY → ANALYSIS` (same reason — see §8.2, advisory
invalidation reports `unknown` for the contract leg); `COMPROMISED`
(contract → compromised principal) — the compromised principal is an
assessment input, not a persisted link with independent evidence; if a future
design wants it, it needs a named producer first.

## 5. Canonical identifier rules (per entity type)

One function per entity type, in a single new module (e.g.
`backend/app/relationships/canonical.py` — module placement is an
implementation decision; the design constraint is *one function per type,
called by every producer and every reader*). No producer may hand-build an
endpoint string.

### 5.1 The G3 fix (resources)

**Rule.** The canonical resource id is `local://{kind}/{external_id}`, and
it becomes the **stored edge endpoint** — not a comparison-time key.

- `canonical_resource_id(kind, external_id)` (`service.py:86-125`) is
  promoted from a comparison helper to the single writer of resource
  endpoints, with its existing idempotency guard kept: an id already
  starting with `local://` passes through unchanged (never double-prefix).
- `canonical_snapshot_resource_id(resource)` is folded into it: given a
  stored snapshot resource dict, canonicalize `(type, id)` the same way.
  After this change there is exactly one canonicalization function for
  resources; the two-function split (producer side vs consumer side) that
  caused G3 disappears.
- **Stored history is not rewritten.** Snapshot payload ids, contract bodies,
  and engine inputs keep native ids (`"i-payments"` stays `"i-payments"` in
  the payload). The edge table is the only place the canonical form is
  persisted. The engine keeps reading payloads as today; the edge layer and
  the engine agree because both derive from the same function, not because
  history was migrated.
- **CollectedResource PK is not an endpoint.** `stable_id()` (`service.py:31-33`)
  is source-scoped and opaque; two sources discovering the same path produce
  two PKs for one logical resource. Edges key on the canonical id
  (`local://local_file//abs/path`), never on `CollectedResource.id`. The
  source that observed the resource is provenance (`producer`,
  `COLLECTED_FROM` edge), not identity. Consequence, stated plainly: one
  canonical resource id can have `COLLECTED_FROM` edges to several sources;
  that is intended (one logical resource, many observers), and the uniqueness
  key permits it because the source endpoint differs per observer row only
  for `COLLECTED_FROM` (source = resource, target = data source — distinct
  targets, no conflict).
- **Canonicalization is total and rejecting.** `kind` must be a known
  `Resource.type` literal (`schemas.py:70-75`); `external_id` must be
  non-empty after stripping; a native id that already contains `://` but is
  not `local://`-prefixed is rejected (ambiguous scheme), not guessed at.
  Cloud native ids canonicalize as `local://{stored type}/{native id}` —
  e.g. stored `{"id": "i-payments", "type": "ec2_instance"}` →
  `local://ec2_instance/i-payments`. A local snapshot resource already
  stored as `local://ec2_instance/i-payments` canonicalizes to itself, so
  the two snapshots finally join.

### 5.2 Other entity types

| Entity type | Canonical id | Rule / source |
|---|---|---|
| `PRINCIPAL` | ARN verbatim | As stored in `payload["principals"]`; trimmed, never lowercased (ARN resource parts are case-sensitive). Rejects empty / non-`arn:` strings. |
| `COMPONENT` | purl if present, else synthetic purl `pkg:{ecosystem}/{name}@{version}` | Ecosystem lowercased and trimmed; name and version verbatim (case-sensitive in most ecosystems). This is the fix for per-scan UUID components: the edge target is the component *key*, not a scan-local row id. When a purl exists it wins (it already encodes ecosystem/name/version). |
| `ADVISORY` | `advisory_id` verbatim | Trimmed, never case-folded (OSV ids are case-sensitive). Must match `^(GHSA|CVE|OSV|PYSEC|RUSTSEC|GO)-` or be rejected — an unknown advisory-id shape is a writer error, not a new id scheme. (Pattern to be confirmed against OSV data at implementation; the design point is: advisory ids are validated, not accepted blind.) |
| `CONTRACT` | Row UUID | `RecoveryContract.id`. |
| `ANALYSIS` | Row UUID | `Analysis.id`. |
| `INVENTORY` | Row UUID | `Inventory.id`. |
| `SBOM_SCAN` | Row UUID | `SbomScan.id`. |
| `DATA_SOURCE` | Row UUID | `DataSource.id`. |
| `COLLECTION_RUN` | Row UUID | `CollectionRun.id`. |
| `EVIDENCE_REVIEW` | Row UUID | `EvidenceReview.id`. |
| `EVIDENCE_MONITOR` | Row UUID | `EvidenceMonitor.id`. |

## 6. Writer rules

### 6.1 Named producers only

Edges are created/updated only by these producers, each bound to the
transaction that already creates its evidence:

| Producer | Trigger | Edges written |
|---|---|---|
| `discovery_promotion` | `_promote_inventory` (`service.py:298-315`) | `CONTAINS` (local adapters), `DERIVED_FROM` (inventory → run), `SUPERSEDES` (inventory → previous inventory from same source) |
| `cloud_import` | `_cloud_import` promotion path (`adapters.py:921-977` → `_promote_inventory`) | Declared `CONTAINS` / `DEPENDS_ON` / `ENCRYPTED_BY` / `STORED_IN` from `payload["relationships"]`, only for kinds in the closed enum; `DERIVED_FROM`; `SUPERSEDES` |
| `collection_persistence` | persistence loop in `run_collection` (`service.py`, `CollectedResource` upsert) | `COLLECTED_FROM` (resource → source; run → source) |
| `contract_creation` | `POST /api/contracts`, `PUT /api/contracts/{id}` (`main.py`, `validate_contract_references`) | `PROTECTS`, `BACKS_UP`, `RECOVERS_VIA`; on update, old-version edges → `superseded` and new-version edges written with `source_version` = new contract version |
| `analysis_completion` | worker `analysis` / `recoverability` job completion | `ASSESSES`, `EVIDENCES` (snapshot → analysis), `SUPERSEDES` (analysis → previous analysis of same contract) |
| `evidence_review_creation` | evidence-review completion | `EVIDENCES` (comparison snapshot → review) |
| `scan_completion` | `_run_sbom_scan_inner` final persistence commit (`service.py:721+`) | `CONTAINS` (scan → component), `AFFECTS` (advisory → component), `HAS_SCAN` (release → scan) |
| `advisory_refresh` | `_refresh_advisories_for_known_components` / `vuln_intel` run (`service.py:608-625`) | `AFFECTS` (re-verification upsert: refresh `last_verified_at`, never a new row per refresh) |
| `monitor_creation` | `POST /api/analyses/{id}/evidence-monitors` | `MONITORS` (monitor → analysis, monitor → source) |
| `requalification` | `requalify_osv_scans` (`service.py:885-925`) | Invalidates `AFFECTS` / `CONTAINS` edges whose `evidence_id` is a requalified scan (see §8.3) — it writes no new edges |

No other code path writes to `domain_relationships`. In particular: no
endpoint, no admin repair script, no backfill-after-0012, and no frontend
call creates edges. If a future producer is needed, it is added to this
table and to the producer CHECK enum together — never silently.

### 6.2 Writer API (internal, not REST)

```python
write_relationships(db, *, workspace_id: str, producer: str,
                    producer_ref: str, evidence_id: str, evidence_kind: str,
                    edges: list[EdgeInput]) -> list[str]
# EdgeInput: {source_type, source_id, source_version?, rel_type,
#             target_type, target_id, stale_after_seconds?, detail?}
```

Validation, in order, all-or-nothing per call (one transaction with the
caller's operation; a validation failure rolls back the whole producer
transaction, same D2 all-or-nothing discipline as `run_collection`):

1. `producer` in the closed enum; `evidence_id`/`evidence_kind` present and
   the evidence row exists (existence check per kind — e.g. `collection_run`
   → `CollectionRun` row; `sbom_scan` → `SbomScan` row).
2. `rel_type` in the closed enum; `(source_type, rel_type, target_type)` in
   the allowed-triples table (§4.2).
3. Both endpoints canonical: each endpoint is passed through its §5
   canonicalizer (which rejects malformed ids); the writer never accepts a
   pre-built endpoint string from a caller.
4. Both endpoints resolve: the referenced row/resource exists in this
   workspace (resource endpoints resolve against `CollectedResource`
   canonical ids *or* a snapshot payload resource of a live inventory —
   the writer tries the collected-resource index first, then live
   inventories; if neither contains the canonical id, the edge is rejected
   with a named error, not written dangling).
5. Same workspace for both endpoints; no self-edge (§3.3).
6. Upsert: `INSERT ... ON CONFLICT (uq_domain_relationship) DO UPDATE` —
   set `status='active'`, `last_verified_at=now`, `verified_by=producer_ref`,
   `updated_at=now`. Re-verification never creates a duplicate row.
7. Supersession is explicit, never implicit: a producer that replaces an
   edge (contract update, newer scan, newer analysis) marks the old row
   `superseded` in the same transaction it inserts the replacement.
8. Audit: one `audit_events` row per writer call (`relationship.written`,
   with producer, evidence id, edge count) — same pattern as existing
   `audit()` calls (`database.py`, `audit()` helper).

### 6.3 What the writer never does

- No `LIKE` / `icontains` / substring / path-prefix matching to find an
  endpoint. Endpoint resolution is exact equality on canonical ids (§5).
- No deriving an edge from a JSON field that was itself derived by string
  matching (e.g. `TelemetryEvent.resource_id`, `Job.params` strings — those
  stay as they are; they are not edge sources).
- No coercing an unknown declared relationship kind into the closest enum
  member. Unknown kinds are skipped and counted (backfill report, §10), or
  rejected at import time (live path — a decision for implementation; the
  design default is: live cloud import rejects unknown kinds with 422,
  because silently dropping a declared dependency is worse than failing the
  import; see Open Question 2).

## 7. Query API

### 7.1 Impact query (the cross-domain query)

```
GET /api/impact?entity_type=ADVISORY&entity_id=GHSA-xxxx-yyyy-zzzz
GET /api/impact?entity_type=RESOURCE&entity_id=local://release_artifact//srv/releases/app-2.3.1.zip
GET /api/impact?entity_type=COMPONENT&entity_id=pkg:pypi/requests@2.31.0
```

Request: `entity_type` (closed §4.1 enum, required), `entity_id` (canonical
id, required — the API canonicalizes a native resource id with §5.1 before
lookup, so `i-payments` and `local://ec2_instance/i-payments` reach the same
edges), `include_stale` (bool, default `false` — stale edges excluded unless
asked), `depth` (must be `1`; any other value → 422 — single-hop only, by
design, not by default).

Response:

```json
{
  "entity": {"type": "ADVISORY", "id": "GHSA-xxxx-yyyy-zzzz"},
  "generated_at": "2026-11-30T22:00:00Z",
  "edges": [
    {"id": "…", "rel_type": "AFFECTS", "direction": "outgoing",
     "source": {"type": "ADVISORY", "id": "GHSA-…"},
     "target": {"type": "COMPONENT", "id": "pkg:pypi/requests@2.31.0"},
     "status": "active", "freshness": "fresh",
     "last_verified_at": "…", "stale_after_seconds": 604800,
     "producer": "scan_completion", "evidence_id": "…", "evidence_kind": "sbom_scan"}
  ],
  "affected": {
    "components": ["pkg:pypi/requests@2.31.0"],
    "scans": ["<scan uuid>"],
    "releases": ["local://release_artifact//srv/releases/app-2.3.1.zip"],
    "workloads": [],
    "contracts": [],
    "analyses": []
  },
  "unknown": [
    {"missing_link": "release -> workload",
     "reason": "No edge connects this release to a workload; a release's blast radius on workloads cannot be determined from stored evidence.",
     "would_need": "CONTAINS or DEPENDS_ON edge from a workload to this release"}
  ]
}
```

Traversal rules (normative):

1. **Single hop, both directions, active edges only** (plus stale edges when
   `include_stale=true`, each labelled with its computed freshness). The
   query reads `domain_relationships` by `ix_domain_relationships_source`
   and `ix_domain_relationships_target` for the given endpoint. Nothing else.
2. **Chains are reported as chains, never collapsed.** The advisory example
   above is three stored hops (advisory → component → scan → release), each
   returned as its own edge with its own evidence. The response groups
   endpoints by type into `affected`, but the `edges` array is the truth:
   if a hop is missing, the downstream bucket is empty and `unknown` names
   the missing hop.
3. **Never infer transitive edges.** If A→B and B→C exist, the query does
   NOT report A→C, does NOT put C in A's bucket via a synthetic edge, and
   does NOT traverse a second hop to fill a bucket. Multi-hop questions are
   answered by issuing one impact query per hop (the frontend may do this
   and display each hop separately).
4. **`unknown` where evidence is missing.** Every empty `affected` bucket
   that the question implies gets an `unknown` entry naming the missing link
   type and what evidence would close it. An empty bucket with no `unknown`
   entry is a bug.
5. **Stale is not clean.** A stale `AFFECTS` edge is reported with
   `"freshness": "stale"` and the affected component is still listed, but
   the response carries `"advisory_freshness": "stale"` at top level when any
   advisory edge in the result is stale — a stale advisory never renders as
   a clean bill of health.
6. **No string matching in the query path.** `entity_id` is canonicalized
   (§5) and matched by exact equality. The existing free-text inventory /
   contract search (`main.py:76-81` `search_condition`, `icontains`) stays
   for *search*; it is not a relationship source and the impact query does
   not call it.

### 7.2 Relationship list / detail (read-only)

```
GET /api/relationships?source_type=&source_id=&target_type=&target_id=
    &rel_type=&status=&limit=&cursor=
GET /api/relationships/{edge_id}
```

Keyset-paginated with the existing `collection_page` pattern
(`main.py:40-63`), same cursor rules. This is the generic browser for the
table; the impact query is the opinionated traversal on top of it. No POST /
PUT / DELETE for edges.

## 8. Invalidation rules

### 8.1 What consumes edges

| Trigger | Edges touched | Downstream effect |
|---|---|---|
| Resource `new` / `changed` / `removed` in a collection run (today: `_reassessment_contracts`, `service.py:317-336`) | All active edges with that canonical id as source or target (`CONTAINS`, `DEPENDS_ON`, `BACKS_UP`, `PROTECTS` legs). `removed` → those edges `superseded` (reason `resource_removed`); `changed` → `last_verified_at` refreshed only if the producer re-verifies the link, else left to go stale by TTL | Contracts reached via `BACKS_UP` / `PROTECTS` edges are flagged; analyses reached via `ASSESSES` edges from those contracts are marked stale by `_mark_flagged_analyses_stale` (unchanged mechanics — the *set of contracts* now comes from an edge query, not a payload scan) |
| New / changed `AFFECTS` (new finding, or advisory payload `modified` changed on refresh) | `AFFECTS` edge upserted / re-verified; scan row `advisory_stale` as today | Scans reached via reverse `CONTAINS` (scan → component) are marked `advisory_stale=true` until re-scanned. See §8.2 for the contract leg |
| Contract update (version bump) | Old-version `PROTECTS` / `BACKS_UP` / `RECOVERS_VIA` edges → `superseded`; new-version edges written | Analyses of the old version flagged stale (contract version mismatch — the existing evidence-review mechanism, unchanged) |
| Newer analysis completes | Previous analysis of same contract → `SUPERSEDES` edge; old `ASSESSES` edge stays (historical), new one added | Nothing is un-flagged automatically; a fresh analysis clears `reassessment_needed` only by creating a new row, as today |
| Newer scan for same target completes | Prior scan's `CONTAINS` / `AFFECTS` edges for the same target canonical id → `superseded` | Prior scan verdict stops being the current verdict for that target |
| `requalify_osv_scans` runs | `AFFECTS` / `CONTAINS` edges with `evidence_id` in the requalified scan set → `invalidated` (reason `g2_requalification`), `invalidated_by` = requalification invocation | This is the wiring that §2.3.5 says is missing: requalification now invalidates the *links* that carried the defective verdict, not just the scan row. Impact queries for those advisories/components then report the edges as `invalidated`, never as silently absent |
| Data source removed | `COLLECTED_FROM` edges for that source → `superseded`; `CONTAINS` edges whose only provenance is that source are left active but go stale by TTL (they are historical discovery facts, not deleted) | Inventories promoted from the source are preserved, as today (`service.py:180-260`); edges do not resurrect deleted resources |

### 8.2 Advisory → assessment: the honest `unknown`

There is **no stored edge from an advisory (or component, or release) to a
contract or an analysis** in this design, because no producer has evidence
for one. Therefore an advisory change **does not flag analyses** in 0012.
Instead:

- The impact query for the advisory returns the evidenced chain
  (advisory → component → scan → release) and an `unknown` entry for the
  release → workload / contract leg, naming the missing edge type.
- The `vuln_intel` refresh path records the advisory change as an audit event
  and refreshes `AFFECTS` edges; it does not touch analyses.
- If a future design adds a producer that can evidence release → workload
  (e.g. a deployment manifest), the advisory leg closes without changing this
  table. Until then, flagging analyses on advisory change would be
  fabrication, and this design refuses it. (This is the single most important
  behavioral consequence of the design; it is intentional.)

### 8.3 Reassessment dedupe / loop prevention

- **Dedupe key** for a staleness marking: `(workspace_id, analysis_id,
  trigger_canonical_id, trigger_evidence_id)` — i.e. *which analysis, which
  changed thing, which evidence*. A run that sees the same changed resource
  twice marks once; two different changed resources mark once per resource
  but the analysis row is written once (the existing
  `stale_as_of_run_id == run_id` guard in `_mark_flagged_analyses_stale`,
  `service.py:355`, is kept as the row-level guard).
- **Loop prevention:** invalidation never creates edges and never triggers a
  new collection run or scan. Flagging an analysis does not re-run
  invalidation; a second run that finds the same changed resource set
  produces no new audit events (idempotent: the edge is already
  `superseded`/flagged, the guard short-circuits). `requalify_osv_scans`
  stays idempotent (it selects only `tool='osv' AND status='completed' AND
  advisory_stale=false`, `service.py:885-925`); after 0012 it additionally
  selects only edges still `active` for those scans.
- **No ping-pong:** a re-verification upsert can move an edge
  `superseded → active` only when the *same producer* re-discovers the link
  with fresh evidence in a new run (e.g. a resource reappears after removal).
  It can never move `invalidated → active` — invalidation is one-way; only a
  new scan / new advisory fetch with new evidence creates a fresh edge.

## 9. What must NOT be built

1. **No inferred transitive dependency relationships.** No edge is ever
   written because A→B and B→C exist. No `DEPENDS_ON` edge is ever derived
   from a chain.
2. **No edges without a provenance evidence id.** `evidence_id` is NOT NULL;
   the writer rejects an edge whose evidence row does not exist. Backfill
   (§10) skips rows it cannot attribute — it never invents an evidence id.
3. **No cross-workspace edges.** Writer-enforced (§3.5).
4. **No string-contains matching as a relationship source.** No `LIKE`,
   `icontains`, substring, path-prefix, or name-similarity matching anywhere
   in edge creation, resolution, or traversal. Exact equality on canonical
   ids only. (Free-text *search* stays where it is; it is not a
   relationship.)
5. **No rewriting stored history to fit the model.** Snapshot payloads,
   contract bodies, and scan rows are not migrated to canonical ids.
6. **No public edge-writing endpoint.** No POST/PUT/DELETE on
   `/api/relationships`.
7. **No silent coercion of unknown declared kinds** into the closed enum.
8. **No deleting edge rows.** Supersession/invalidation are status changes.

## 10. Migration / rollout plan (0012)

### 10.1 Migration shape

- File: `backend/migrations/versions/0012_domain_relationships.py`,
  `revision = '0012'`, `down_revision = '0011'`. Follows the 0010 precedent
  (self-contained: no imports from application code — the notice/constants
  are copied into the migration; `0010_g2_osv_requalification.py:30-33`).
- `upgrade()`: `CREATE TABLE domain_relationships` (§3.2 columns, CHECKs,
  `uq_domain_relationship`), six indexes (§3.4), then backfill (§10.2) in
  the same revision using Core selects (read existing rows, insert edges),
  then one audit row `relationship.backfilled` with per-type inserted /
  skipped counts. The backfill is idempotent (re-running `upgrade()` on a
  database that already has the rows inserts nothing, by the unique key).
- `downgrade()`: drop the table (and its indexes) only. Edges are derived
  data; dropping the table loses no source evidence — every edge can be
  re-derived by re-running the backfill, except edges whose source rows were
  themselves deleted since (those are gone by design, same as any derived
  index). No status-reset reversal is needed (unlike 0010, nothing else is
  mutated).
- Rollout order: (1) land migration + model + writer + producers behind the
  existing code paths (producers write edges in the same transactions they
  already run — no new jobs, no new routes except §7); (2) run backfill on
  dev, verify counts against §10.2 expectations; (3) run the regression list
  (§11); (4) qualification re-run of the affected suites (data-collection,
  G2, G3) before any port decision. The migration must not be ported to the
  Mac until an accepted revision carries it — same freeze discipline as r4.

### 10.2 Backfill rules — exactly what can and cannot be derived

Provenance for backfilled edges: `producer` is the original producer name,
`producer_ref` / `evidence_id` are the source row's id (see table),
`last_verified_at` = the source row's `created_at`, `created_by` = the source
row's `created_by` where present. `status` = `active` unless the source row
itself says otherwise (e.g. a requalified scan's edges are backfilled as
`invalidated` with reason `g2_requalification`).

**Derivable (insert):**

| Source rows | Edges | Provenance |
|---|---|---|
| `Inventory.payload["relationships"]` where `kind` is in the closed enum AND both endpoints exist in the same payload's `resources` | `CONTAINS` / `DEPENDS_ON` / `ENCRYPTED_BY` / `STORED_IN` (kind-mapped, endpoints canonicalized by §5.1) | producer `cloud_import` if `inventory.source='import'`, else `discovery_promotion`; `evidence_id` = inventory id, `evidence_kind='inventory'` |
| `Inventory` + its promoting `CollectionRun` (`run.inventory_id`) | `DERIVED_FROM` inventory → run | producer `discovery_promotion`; evidence = run id |
| `CollectionRun` → `DataSource` (`run.source_id`) | `COLLECTED_FROM` run → source | producer `collection_persistence`; evidence = run id |
| `CollectedResource` with ≥1 `ResourceObservation` | `COLLECTED_FROM` resource (canonical id) → source | producer `collection_persistence`; evidence = latest observation's `run_id`, `evidence_kind='collection_run'` |
| `RecoveryContract.body` | `PROTECTS` contract → workload; `BACKS_UP` workload → each `backup_ids` entry; `RECOVERS_VIA` contract → `recovery_principal_arn` and `independent_recovery_principal_arn` (if present) | producer `contract_creation`; evidence = contract id, `source_version` = contract `version` |
| `Analysis` | `ASSESSES` analysis → contract; `EVIDENCES` snapshot inventory → analysis | producer `analysis_completion`; evidence = analysis id |
| `EvidenceReview` | `EVIDENCES` comparison inventory → review | producer `evidence_review_creation`; evidence = review id |
| `EvidenceMonitor` | `MONITORS` monitor → analysis; monitor → source | producer `monitor_creation`; evidence = monitor id |
| `SbomComponent` rows of a scan | `CONTAINS` scan → component (canonical component key, §5.2) | producer `scan_completion`; evidence = scan id |
| `VulnerabilityFinding` rows where a `SbomComponent` row of the **same scan** matches on exact `(name, version)` equality | `AFFECTS` advisory → component (ecosystem taken from the matched component row) | producer `scan_completion`; evidence = scan id |
| `SbomScan.target` where `target` exactly equals a `CollectedResource.external_id` with `kind='release_artifact'` | `HAS_SCAN` release → scan | producer `scan_completion`; evidence = scan id |
| `Analysis` rows for the same contract, ordered by `created_at` | `SUPERSEDES` newer → immediately-previous analysis | producer `analysis_completion`; evidence = newer analysis id |
| `Inventory` rows promoted from the same source (`CollectionRun.source_id`), ordered by `created_at` | `SUPERSEDES` newer → immediately-previous inventory | producer `discovery_promotion`; evidence = newer inventory id |
| `SbomScan` rows requalified by 0010 (status `unknown` + `correction_notice` set) | Their `CONTAINS` / `AFFECTS` edges backfilled as `invalidated`, reason `g2_requalification` | producer `requalification`; evidence = scan id |

**Not derivable — stays absent (counted as skipped in the backfill audit):**

| Candidate | Why it stays absent |
|---|---|
| `ENCRYPTED_BY` from a contract body | `required_key_ids` lists keys and `backup_ids` lists backups, but nothing pairs which key encrypts which backup. A cross product would fabricate pairings. Only the declared cloud-import form is backfilled. |
| Any declared relationship whose `kind` is not in the closed enum | Unknown kinds are skipped + counted, never coerced (§6.3). |
| Any declared relationship whose target is not in the same payload's resources | Already dropped at promotion time (`service.py:289-291`); the evidence is gone. |
| `CONTAINS` parent links for `CollectedResource` rows | The resource row carries no parent pointer; `details` may contain a path, but inferring a parent from a path prefix is string matching (§9.4). Absent. |
| `AFFECTS` for a finding with no same-scan component match on exact `(name, version)` | Ecosystem is unknown (findings carry none), so no canonical component key can be formed. Absent. |
| `HAS_SCAN` where `target` matches no collected release exactly | `target` is a path string; substring/prefix matching is forbidden. Absent. |
| `DEPENDS_ON` / `STORED_IN` beyond declared payload relationships | No producer ever recorded them elsewhere. Absent. |
| Release → workload, contract → component, advisory → contract/analysis | No evidence anywhere. Absent — surfaced as `unknown` by the impact query (§8.2). |
| `COLLECTED_FROM` for a resource with no `ResourceObservation` | No evidence row exists to attribute the edge to. Absent. |
| Advisory-only knowledge (advisory cache rows with no finding) | An `AdvisoryCache` row says an advisory *exists* for a component version; without a scan finding it is not evidence the component *is affected in this workspace*. Absent. |

### 10.3 Rollout risks

- Backfill on a large workspace is O(rows) with exact-equality joins; run it
  inside the migration transaction (same as 0010's in-migration data fix).
  If the workspace is large enough that the migration transaction is a
  concern, split the backfill into a follow-up revision — decision
  at implementation time based on measured row counts, not assumed.
- The writer adds one existence check per endpoint; producers that write
  many edges (promotion of a 100k-resource inventory) must resolve endpoints
  with batched `IN` queries, not one query per edge — same linear-time
  discipline as the D2 fix in `_cloud_import` (`adapters.py:960-966`).

## 11. Regression-test list

All tests live in `backend/tests/` alongside the existing data-collection /
G2 / G3 suites. No test writes to `qual-r4/`.

1. **Uniqueness.** Writing the same edge twice (same workspace/source/version/
   type/target) yields one row; second write refreshes `last_verified_at`
   and keeps `status='active'`. Writing the same endpoints with a different
   `source_version` yields a second row.
2. **Workspace isolation.** An edge with `workspace_id='other'` is rejected
   by the writer; a query scoped to `primary` never returns it; endpoints
   resolving in different workspaces are rejected.
3. **Provenance required.** Writer rejects `evidence_id=None`, empty
   `evidence_id`, and an `evidence_id` whose row does not exist (per
   `evidence_kind`). No code path can insert an edge without provenance.
4. **Canonical-id mapping — G3 case.** A cloud snapshot resource
   `{"id": "i-payments", "type": "ec2_instance"}` and a local snapshot
   resource `{"id": "local://ec2_instance/i-payments", "type":
   "ec2_instance"}` produce edges with the identical endpoint
   `local://ec2_instance/i-payments`; an impact query for either spelling
   returns the same edges. Double-prefixing (`local://ec2_instance/local://…`)
   never occurs.
5. **Canonical-id rejection.** Writer rejects an empty `external_id`, an
   unknown resource kind, and a native id containing `://` without the
   `local://` prefix.
6. **Component identity.** Two scans of the same component (same purl, or
   same ecosystem/name/version) produce `CONTAINS` edges with the identical
   component endpoint; per-scan UUIDs never appear as endpoints.
7. **Closed enum.** Writer rejects an unknown `rel_type`, an unknown
   `source_type`/`target_type`, and every off-list
   `(source_type, rel_type, target_type)` triple (parametrized over the
   §4.2 table plus negative cases).
8. **Self-edge.** Writer rejects source == target (same type and id).
9. **Contract edges.** Creating a contract writes `PROTECTS` + `BACKS_UP` +
   `RECOVERS_VIA` edges; updating it (version bump) supersedes the old-version
   edges and writes new ones with the new `source_version`; the old edges
   remain queryable as `superseded`.
10. **Stale / invalidation propagation — resource change.** A collection run
    that changes a canonical resource flags exactly the contracts linked by
    `BACKS_UP`/`PROTECTS` edges to it (same flagged set as the old
    `_reassessment_contracts` intersection on the G3 fixtures), marks their
    analyses stale, and does not flag unrelated contracts. A second identical
    run produces no new markings (dedupe).
11. **Stale / invalidation propagation — advisory.** A new `AFFECTS` edge
    marks the source scan's advisory data stale-eligible and appears in the
    impact query as `fresh`; after 7 days without re-verification the same
    edge reports `stale`; `requalify_osv_scans` on a defective scan flips
    its `AFFECTS`/`CONTAINS` edges to `invalidated` (and the impact query
    shows them as `invalidated`, not absent).
12. **Impact query — single hop.** Advisory → component → scan → release
    returns each hop as its own edge; the response never contains a synthetic
    advisory → release edge; the release → workload leg appears in `unknown`,
    not in `affected`.
13. **Impact query — unknown.** An entity with no edges returns empty
    `affected` and a non-empty `unknown` list; a component with no scan
    reports the missing `HAS_SCAN`/`CONTAINS` hop by name.
14. **Backfill.** On a fixture database: exact inserted counts per §10.2
    table; `ENCRYPTED_BY`-from-contract absent; unknown declared kinds
    skipped + counted; unmatched findings produce no `AFFECTS`; `HAS_SCAN`
    only on exact target match; re-running the backfill inserts zero rows.
15. **Migration.** `0012` upgrades from `0011` head and downgrades cleanly
    (table dropped, no other table touched); `alembic heads` shows exactly
    one head after the change.
16. **No-string-matching guard.** A test with a release path that is a
    *prefix* of another release's path (e.g. `/srv/releases/app` vs
    `/srv/releases/app-2.3.1.zip`) proves `HAS_SCAN` matches the exact path
    only and never the prefix sibling; same for component name prefixes
    (`requests` vs `requests-oauthlib`) in finding→component matching.

## 12. Open questions (max 3)

1. **Should the engine read edges, or keep reading snapshot payloads?**
   The 2.0 engine (`engine/inventory.py:84-116`) reads `payload["relationships"]`
   per assessment run. Switching it to the edge table would make assessments
   and the impact query agree by construction, but it changes assessment
   inputs and therefore needs re-qualification of the engine suite.
   **Recommended default:** no — 0012 is persistence + query + invalidation
   only; the engine keeps reading payloads. Revisit after 0012 is qualified.
2. **Live cloud import with an unknown relationship kind: reject (422) or
   skip-and-count?** Rejecting fails an import the user may need; skipping
   silently drops a declared dependency.
   **Recommended default:** reject with 422 naming the unknown kind (fail
   closed, consistent with the D2 all-or-nothing discipline in
   `run_collection`). The backfill path keeps skip-and-count, because
   historical data cannot be re-imported.
3. **Component canonical id when the purl is absent and ecosystems disagree
   on name casing (e.g. PyPI normalizes `-`/`_`/`.`)?** A synthetic purl
   `pkg:{ecosystem}/{name}@{version}` with verbatim name can split one
   component into two endpoints across scans.
   **Recommended default:** verbatim name in 0012 (exact equality, no   normalization — normalization is itself a matching rule and must be
   specified per ecosystem); record per-ecosystem normalization as a
   follow-up design only if a real split is observed in practice.

## Appendix — file:line index of findings

- `database.py:27` role CHECK (pattern for new CHECKs); `:44-48` single
  workspace; `:50-63` `Inventory.payload` JSON; `:64-76` `RecoveryContract.body`
  JSON; `:77-93` `Analysis.summary` JSON flag; `:115-134` `Job.params` JSON;
  `:259-274` `CollectedResource` source-scoped hash PK + uniqueness;
  `:299-322` `SbomScan.target` raw path string; `:324-335` `SbomComponent`
  per-scan UUIDs, nullable purl; `:336-347` `VulnerabilityFinding` string
  component refs, no ecosystem; `:349-361` `AdvisoryCache` unique
  `(advisory_id, ecosystem, package, version)`; `:382-387` keyset index
  convention.
- `schemas.py:70-75` `Resource.type` literals; `:82-93` `Principal`;
  `:95-97` `Relationship.kind` free string; `:109-116` `InventoryPayload`;
  `:170+` `ContractBody` string references.
- `service.py:31-33` `stable_id`; `:86-125` canonicalizers (G3, comparison-only);
  `:267-296` `_build_inventory_payload` (drops unseen targets);
  `:298-315` `_promote_inventory`; `:317-336` `_reassessment_contracts`;
  `:339-374` `_mark_flagged_analyses_stale`; `:608-625`
  `_refresh_advisories_for_known_components` (in-memory triple dedupe);
  `:721+` `_run_sbom_scan_inner` final commit; `:885-925`
  `requalify_osv_scans` (unwired, test-only caller).
- `adapters.py:355-414` `discover()` caps/truncation; `:448, 544, 596` only
  `contains` from local adapters; `:921-977` `_cloud_import` passthrough;
  `:980-987` `_vuln_intel` zero resources.
- `sbom.py:23` `ADVISORY_MAX_AGE_SECONDS = 7*24*3600`; `:370-398` component
  matching on `(ecosystem, name)`.
- `engine/inventory.py:84-116` `related()` / `backup_keys()` / `vault()`
  string-equality over payload JSON.
- `main.py:40-63` `collection_page`; `:76-81` `search_condition`;
  `:160-175` `validate_contract_references`; `:469-473` delete guards;
  `:636-640` sync dedupe via `Job.params`; 80 route decorators (recount
  2026-11-30).
- `worker.py:42, 46, 226, 244, 269, 273, 287, 309` — 8 job kinds.
- `frontend/src/DataSources.tsx:428` — sole consumer of
  `reassessment_needed`; `frontend/src/types.ts:146`.
- `backend/migrations/versions/0010_g2_osv_requalification.py:27-28` —
  head `0010`, `down_revision '0009'`; `:30-33` self-contained migration
  precedent.

## 13. Implementation notes (Step 2a, 2026-11-30)

Implemented as migration `0012` (`backend/migrations/versions/0012_domain_relationships.py`),
module `backend/app/relationships.py`, producers wired in
`backend/app/data_collection/service.py`, `backend/app/main.py` and
`backend/app/worker.py`. Deviations from the design above (all deliberate,
all covered by tests in `backend/tests/test_step2a_*.py`):

1. **Migration number 0011 -> 0012.** 0011 was taken by the Step 1 R1 seal
   (`0011_sbom_target_sealed.py`). The backfill runs in the same revision
   (no split was needed: row counts are small).
2. **Advisory -> analysis flagging exists, but only on an evidenced chain.**
   §8.2 says an advisory change does not flag analyses. The Step 2a brief
   requires flagging where a real chain exists, so the implementation flags
   an analysis only through scan -> HAS_SCAN -> release -> snapshot ->
   contract -> analysis (exact canonical-id equality at every hop). A
   finding with no HAS_SCAN edge, or whose release is in no assessment
   snapshot, flags nothing. The impact query still reports the
   release -> workload and advisory -> contract/analysis legs as `unknown`.
3. **Live cloud import unknown kinds: skip-and-count, not 422.** Open
   Question 2's recommended default was reject-with-422, but promotion
   runs inside collection runs where a rejection would fail the whole run
   for one bad declared kind; the implementation skips unknown kinds,
   counts them in an audit event (`relationship.skipped_kinds`), and keeps
   the backfill's skip-and-count behaviour. No kind is ever coerced.
4. **`_reassessment_contracts` uses the payload intersection, NOT an
   edge query.** An earlier draft derived the contract set from PROTECTS
   / BACKS_UP edges, but that is lossy: a contract also depends on
   resources with no contract edge (`required_key_ids` such as the KMS
   key, the compromised principal, the restore destination), so a key
   change never flagged its contract and the G3 gate tests
   (`test_cloud_reassessment_flagged_when_resource_changes`,
   `test_full_workflow_marks_assessment_stale_and_preserves_history`)
   failed. The snapshot payload is the contract's assessed evidence
   and the intersection over it is exact and complete; the revert
   restores the pre-Step-2a rule. Edges remain the source for the
   impact query, eligibility, and invalidation.
5. **Writer endpoint resolution is producer-scoped, not a global scan.**
   RESOURCE endpoints resolve against the producer's known set (the
   payload it already holds) or a collected-resource lookup by exact
   (kind, external_id) equality. ADVISORY endpoints resolve against the
   advisory cache *or* a VulnerabilityFinding row (external scanners do
   not populate the cache). PRINCIPAL endpoints are accepted on validated
   ARN form (contract validation already checked the ARN against the
   snapshot payload); there is no principal table to resolve against.
6. **`evidence_monitor` added to the evidence-kind enum.** The design's
   §3.2 list has no kind for a monitor row, but its own backfill table
   attributes MONITORS edges to the monitor id. The enum (model CHECK,
   writer, migration) therefore includes `evidence_monitor`.
7. **MONITORS monitor -> source leg stays absent.** `EvidenceMonitor.source_id`
   references an `EvidenceSource` row, which has no entity type in the
   closed §4.1 enum (the design's DATA_SOURCE target does not match the
   schema). Only the monitor -> analysis leg is written.
8. **Source removal supersedes all edges touching deleted resources.**
   §8.1 says CONTAINS edges whose only provenance is a removed source are
   "left active but go stale by TTL". The Step 2a follow-up requires no
   orphan relationships, so removal supersedes every active edge with a
   deleted resource as an endpoint (reason `data_source_removed`) plus all
   COLLECTED_FROM edges for the source and all edges evidenced by its
   deleted runs/scans. Rows survive as superseded history.
9. **New tables in 0012 beyond `domain_relationships`.** `incidents`,
   `containment_policies`, `hardening_recommendations`, `release_rebuilds`
   (Step 2a item 8 / P3) share the revision; the downgrade drops all five.
10. **Reassessment auto-queueing is refresh-only.** Advisory refresh
    (vuln_intel run) queues a deduped reassessment for each flagged
    analysis; scan completion flags stale but does not queue (the operator
    re-runs the assessment, or uses the Assessments page Reassess action).
11. **Engine still reads snapshot payloads** (Open Question 1 default:
    no change). Edges feed the impact query, the Twin endpoint
    (`GET /api/inventories/{id}/twin`), contract eligibility
    (`GET /api/contracts/{id}/eligibility`), reassessment, and
    invalidation — not the solver.
12. **Backfill monitor -> source leg removed.** The first 0012 draft
    backfilled MONITORS monitor -> DATA_SOURCE from
    `EvidenceMonitor.source_id`, but that id references an
    `EvidenceSource`, not a `DataSource` — the edge would have fabricated
    a link. Only the monitor -> analysis leg is backfilled, matching the
    live writer (item 7).
13. **Read paths are workspace-scoped.** `GET /api/relationships` and
    `GET /api/relationships/{id}` filter on `workspace_id = 'primary'`
    (the writer already rejected other workspaces, but the list endpoint
    leaked cross-workspace rows); `GET /api/impact` already filtered.
    `edge_view` also exposes `invalidation_reason` so a superseded
    edge's reason is visible to clients.
14. **The canonicalizer does NOT validate the kind.** The first draft
    rejected kinds outside the closed `RESOURCE_KINDS` set, which broke
    the pre-existing G3 regression test
    (`test_data_collection_g3_reassessment.py:241`, pinning
    `aws_s3_bucket`). The old helper never restricted kinds, and stored
    snapshot ids can carry kinds outside `schemas.Resource.type`.
    Kind validation is the writer's endpoint-resolution job: a RESOURCE
    endpoint only becomes an edge when it resolves exactly against the
    producer-known set or a collected resource. `RESOURCE_KINDS` still
    governs the backfill's derivable edges (payload resources are
    schema-validated to that set anyway).
15. **The backfill writes no audit row.** The evidence-migration tests
    pin EXACT preservation of every prior row across an upgrade, and
    0010/0011 add zero rows to pre-existing tables. The backfill's
    result is the edge table itself (counts by type/status), and its
    skip counts are recomputable by a deterministic re-run.
16. **`_fail_scan` writes the incident best-effort, after the failed
    marking commits.** The incident insert lives in its own session so
    a foreign-key failure there (a caller-supplied user id with no
    users row, as the D3 failure-injection tests use) can never turn
    the scan-failed marking into a zombie row.
