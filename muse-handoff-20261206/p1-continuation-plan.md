# P1 continuation plan — unified security knowledge graph (directive §5A)

**Status: PLAN ONLY. No source file was edited, nothing was run against the
Mac, no implementation started.** This file is the design the implementer
works from; each increment below is filed and verified separately.

**Base:** branch `codex/cloudsentinel-v4`, commit `78f723a` ("Add bounded
inventory evidence graph for CloudSentinel-X 4.0"). VM working copy
`~/workspace/v4-work/dev-v4/` — read there; it is byte-identical to the
Mac's ERI-v4 for the key files (`main.py` md5 `abb03a5b…`). P1's initial
increment is VERIFIED (Addendum 312): `backend/app/security_graph.py`
(122 lines) + route `GET /api/v4/inventories/{record_id}/security-graph`
(`main.py` +18 lines) + `backend/tests/test_v4_security_graph.py`
(2 tests passing).

**Amended 2026-12-06 ~14:23 IST:** Increment 0 added, folding in Red
Panda's P1 security review (`~/workspace/v4-work/p1-security-review.md`,
verdict ACCEPT WITH FINDINGS, F1–F6). The rest of the plan's scope is
unchanged — no increment renumbered, no other section's substance
altered. The review's probe file is preserved at
`~/workspace/v4-work/p1-probe/test_p1_probe.py` (md5 `36352b66…`,
identical to the ephemeral `/tmp/p1-probe/` copy) because Increment 0
ports those probes into the tree.

**Scope source, stated plainly:** no document labelled "directive §5A"
exists in the VM copy (grep for `5A` across `docs/`, `register.md` and
`RELATIONSHIP_MODEL_DESIGN.md` finds nothing). The scope here is taken
from the brief — "the unified security knowledge graph" — and every claim
below is grounded in the code actually read, not in a directive text.
If the directive says something different, this plan is wrong where it
differs, and GPT 2 should say so before any increment starts.

**Files read for this plan:** `backend/app/relationships.py` (910 lines),
`backend/app/database.py` (791 lines, `DomainRelationship` model),
`backend/app/security_graph.py` (122 lines),
`backend/tests/test_v4_security_graph.py` (85 lines),
`docs/cloudsentinel-v4-implementation.md` (46 lines),
`docs/implementation-status.md` (380 lines),
`docs/verification.md` (349 lines); plus the producer call sites in
`backend/app/worker.py`, `backend/app/data_collection/service.py`,
`backend/app/lab/rebuild.py`, `backend/app/main.py` (route at
`main.py:1998`, Twin at `main.py:2016`, impact at `main.py:1983`),
`backend/app/schemas.py` (`Resource` / `Principal` / `Relationship` /
`InventoryPayload`), and `RELATIONSHIP_MODEL_DESIGN.md` §§4.2, 9, 10.

**Standing rules for the whole continuation:** fixes and new code land in
the v4 worktree only, never on the Mac until verified; no new migration
unless a schema change is genuinely needed (exactly one increment below
needs one, and it is sequenced so GPT 2 can veto it); no frontend work
in P1; no invented entity types, no inferred edges, no new edge-writing
endpoint (design doc §9 holds throughout); the writer's closed enums
(`ENTITY_TYPES`, `REL_TYPES`, `ALLOWED_TRIPLES`, `PRODUCERS`,
`EVIDENCE_KINDS`) change only where an increment says so explicitly.

---

## 1. What relationship evidence already exists in the saved data

### 1.1 The store

One table, `domain_relationships` (migration 0012), holds every edge.
Rows are never deleted; supersession / invalidation are status changes.
The writer (`relationships.write_relationships`) enforces, in code and in
DB CHECK constraints: 12 entity types, 15 rel types, 20 allowed
(source, rel, target) triples, 10 named producers, 8 evidence kinds.
Edges are written only by named producers inside server transactions,
never by a public endpoint, never without an existing evidence row
(`evidence_id` must resolve to a row of the named kind's model).

### 1.2 Producer × edge map (ground truth from the call sites)

| Producer | Evidence kind | Edges written | Call site |
|---|---|---|---|
| `discovery_promotion` / `cloud_import` | `inventory` | Payload-declared RESOURCE→RESOURCE, kinds mapped `contains`→CONTAINS, `depends_on`→DEPENDS_ON, `encrypted_by`→ENCRYPTED_BY, `stored_in`→STORED_IN (any other declared kind is skipped and counted, never coerced); INVENTORY —DERIVED_FROM→ COLLECTION_RUN; INVENTORY —SUPERSEDES→ previous INVENTORY from the same source | `data_collection/service.py` `_promote_inventory` (~:440–470) |
| `collection_persistence` | `collection_run` | RESOURCE —COLLECTED_FROM→ DATA_SOURCE (every observed resource); COLLECTION_RUN —COLLECTED_FROM→ DATA_SOURCE | `service.py:765` |
| `contract_creation` | `contract` | CONTRACT —PROTECTS→ RESOURCE (workload); RESOURCE —BACKS_UP→ RESOURCE (each `backup_ids` entry); CONTRACT —RECOVERS_VIA→ PRINCIPAL (each non-empty recovery principal ARN). `source_version` = contract version | `main.py:280` |
| `analysis_completion` | `analysis` | ANALYSIS —ASSESSES→ CONTRACT; INVENTORY —EVIDENCES→ ANALYSIS; ANALYSIS —SUPERSEDES→ previous ANALYSIS of the same contract | `worker.py:138` (`write_analysis_edges`) |
| `scan_completion` | `sbom_scan` | SBOM_SCAN —CONTAINS→ COMPONENT (every component); ADVISORY —AFFECTS→ COMPONENT (every finding, with `detail.fixed_version`); RESOURCE(release_artifact) —HAS_SCAN→ SBOM_SCAN (when the scan target exactly matches a collected release resource) | `service.py:1814`, `lab/rebuild.py:258`, `main.py:1315` (re-derive) |
| `advisory_refresh` | `sbom_scan` | ADVISORY —AFFECTS→ COMPONENT (propagated findings only; deliberately does NOT restore invalidated edges — a refresh is cache-derived, weaker evidence than a fresh scan) | `service.py:1074` |
| `evidence_review_creation` | `evidence_review` | INVENTORY —EVIDENCES→ EVIDENCE_REVIEW (comparison snapshot → review) | `main.py:2798` |
| `monitor_creation` | `evidence_monitor` | EVIDENCE_MONITOR —MONITORS→ ANALYSIS. The MONITORS→DATA_SOURCE leg is NOT written (see §1.5) | `main.py:1553` |
| `requalification` | — | **No call site passes this producer.** It exists in the `PRODUCERS` enum only. The requalification workflow (`worker.py:423`) writes no edges. | — (enum only) |

`evidence_kind="advisory_cache"` likewise exists in the `EVIDENCE_KINDS`
enum but no call site uses it. The enum permits two things the code never
writes; the plan treats both as unwritten, not as available evidence.

### 1.3 What else is saved that edges can be built from (not yet projected)

- **Inventory payload** (`inventories.payload`): `resources[]` (21 closed
  `type` values in `schemas.Resource`), `principals[]` (ARN, identity /
  trust / boundary / session policies, coverage), `relationships[]`
  (free-string `kind` — only the 4 kinds above map to edges),
  `gaps[]` (blocked collection, e.g. EC2/Backup/KMS live requests).
- **Collection rows:** `CollectedResource` (kind, external_id, name,
  content hash, first/last seen), `ResourceObservation` (per-run change
  kind + payload), `CollectionRun` (status, discovered/new/changed/
  removed counts, inventory link), `TelemetryEvent`.
- **Scan rows:** `SbomScan` (target, tool, component/finding counts,
  `correction_notice` for G2-requalified scans), `SbomComponent`
  (ecosystem/name/version/purl), `VulnerabilityFinding` (advisory,
  component, severity, fixed version), `VulnerabilityFindingReview`
  (one review per finding), `AdvisoryCache` (advisory payloads).
- **Assessment rows:** `RecoveryContract` (snapshot link, body with
  `workload_id`, `backup_ids`, recovery principal ARNs, version),
  `Analysis` (contract link, snapshot link, status, result JSON with
  recovery plans / killing sets / verdicts, summary, coverage),
  `ContainmentPolicy`, `HardeningRecommendation`, `RecoverySelection`,
  `LabRun`, `ReleaseRebuild`.
- **Evidence rows:** `EvidenceSource`, `EvidenceSubmission` (immutable,
  idempotent, sequence + payload hash), `EvidenceMonitor` (+ runs),
  `EvidenceReview` (report JSON), `Incident`, `Audit`.

### 1.4 What the current projection covers — and what it leaves out

The initial increment (`security_graph.py:inventory_security_graph`)
queries exactly `evidence_kind == "inventory" AND evidence_id ==
inventory.id`, projects nodes of type RESOURCE and PRINCIPAL only, and
counts everything else:

| Rel type | Projected today? | Why / why not |
|---|---|---|
| CONTAINS / DEPENDS_ON / ENCRYPTED_BY / STORED_IN (RESOURCE→RESOURCE) | **Yes** — the only projected edges | Written by promotion with `evidence_kind="inventory"`; both endpoints are RESOURCE nodes in the payload |
| DERIVED_FROM (INVENTORY→COLLECTION_RUN), SUPERSEDES (INVENTORY→INVENTORY) | **No — counted as `out_of_scope_relationships`** | Endpoints are INVENTORY / COLLECTION_RUN, outside the two node types |
| COLLECTED_FROM, PROTECTS, BACKS_UP, RECOVERS_VIA, ASSESSES, EVIDENCES, AFFECTS, HAS_SCAN, SUPERSEDES (ANALYSIS→ANALYSIS), MONITORS, CONTAINS (SBOM_SCAN→COMPONENT) | **No — not even queried** | Written under other evidence kinds (`collection_run`, `contract`, `analysis`, `sbom_scan`, `evidence_monitor`, `evidence_review`); the query never sees them |
| Declared payload relationships whose kind is outside the 4-kind map | **No — never stored as edges** | Skipped at promotion and counted (`relationship.skipped_kinds` audit); the payload still carries them, the graph does not |

Coverage counters today: `declared_relationships` (payload list length),
`projected_relationships`, `out_of_scope_relationships`,
`unresolved_relationships` (endpoint not among the payload's nodes),
`unprojectable_nodes` (non-`local://` id schemes such as `provider://`,
over-long ids, uncanonicalizable resources), `duplicate_node_records`.
The two tests pin exactly this: genuine collection projects edges with
provenance + freshness; an import with a `provider://` id projects 1 node,
0 edges, `unprojectable_nodes == 1`.

**Left out, in one line:** every node type except RESOURCE and PRINCIPAL;
every evidence kind except `inventory`; every rel type except the four
payload-declared RESOURCE→RESOURCE kinds; and the two other read surfaces
already in the app — the Twin (`GET /api/inventories/{id}/twin`,
`main.py:2016`, same stored edges evidenced by the inventory, nodes from
the payload, `direction="stored"`, no size limits) and the impact query
(`GET /api/impact`, `main.py:1983`, single-hop only, all entity types,
missing hops reported as `unknown` with `would_need` text).

### 1.5 Gaps and quirks the continuation must respect (not fix silently)

1. **Provenance refresh moves attribution (B8).** A re-verified edge has
   its `evidence_id` / `evidence_kind` / `producer` / `producer_ref`
   rewritten to the run that re-verified it. A historical inventory can
   therefore lose its current edge attribution — the v4 doc states this
   explicitly, and the graph "reports evidence currently attributed to
   the inventory and remains separate from immutable witness inputs".
   The unified graph must not pretend attribution is stable; see
   increment 6.
2. **MONITORS→DATA_SOURCE is allowed but unwritten.** The triple is in
   `ALLOWED_TRIPLES`, but `monitor_creation` writes only MONITORS→
   ANALYSIS — the comment at `main.py:1547` says the monitor→source leg
   stays absent because an `EvidenceSource` row has no entity type in
   the closed enum. Filling this leg needs an enum decision, not a
   one-line fix; see increment 5.
3. **The release→workload leg never exists.** No producer links a
   release artifact to a workload (design doc §4.2, deliberately
   excluded). Advisory → contract / analysis legs likewise never exist
   (design §8.2: advisory changes report `unknown` for the contract
   leg). The unified graph must keep reporting these as unknown, never
   invent them.
4. **Contract edges are versioned.** `source_version` = contract
   version on PROTECTS / BACKS_UP / RECOVERS_VIA; a contract update
   supersedes the old version's edges. The graph must carry
   `source_version` on contract edges and never merge versions.
5. **Principals have no table.** A PRINCIPAL resolves against a live
   inventory's principals or a producer's known set; otherwise the
   writer accepts a validated ARN form. A unified node for a principal
   therefore has no row of its own — its label and coverage come from
   the inventory payload that mentions it, and a principal absent from
   every payload in scope is an unresolved endpoint, not a node.
6. **Declared kinds are a free string.** `schemas.Relationship.kind`
   is `str`, not an enum. Only 4 map to edges; the rest are skipped at
   promotion. The graph must not coerce them (§9.7) — if a new declared
   kind ever needs projecting, that is a writer change with its own
   increment, not a projection change.
7. **Scan edges are keyed by scan id.** CONTAINS / HAS_SCAN keys embed
   the scan id, so a rescan never re-verifies the same key; only
   AFFECTS edges can be restored (§5a). The graph must not merge two
   scans' edges for the same component into one.

### 1.6 Security-review findings (Red Panda, ACCEPT WITH FINDINGS)

Red Panda reviewed the P1 initial increment read-only
(`~/workspace/v4-work/p1-security-review.md`, 2026-12-06): the author's
2 tests re-run green (5.97 s) plus 6 reviewer probes (14.86 s, preserved
at `~/workspace/v4-work/p1-probe/test_p1_probe.py`). Verdict: **ACCEPT
WITH FINDINGS** — no authorization bypass, no cross-workspace leak, no
newly exposed secret class, no unbounded work, no error path leaking
internals. The graph returns strictly less than the sibling inventory
detail endpoint for the same callers. The findings (all fixed in
Increment 0, below):

| # | Sev | Finding | File:line |
|---|---|---|---|
| F1 | Medium | The 2 MB response cap is checked **after** full serialization (`JSONResponse(graph)` built, then `len(response.body)` checked) — worst case ≈ 24 MB transient per request (2,000 nodes ≈ 6.3 MB + 4,000 edges ≈ 18 MB) before the 422 trips; multiplies under concurrency. Wire still protected. | `main.py:2011–2013` |
| F2 | Medium | Node/edge ids and principal ARNs are returned **unredacted** — a fabricated `ghp_` token as a resource id came back verbatim as `local://ec2_instance/ghp_…`, while the same token in a name was redacted. Tempered: the same id is already visible via the detail endpoint. `Principal.arn` has no format/length validation (`schemas.py:84–87`). Partial mitigation: `canonical_resource_id` rejects non-`local://` schemes. | `security_graph.py:52–71, :77–100, :117` |
| F3 | Low | One malformed stored record 500s the whole graph — the resources loop guards only `canonical_resource_id`; `resource["name"]` / `resource["type"]` are unguarded and the principals loop has no guard at all. Verified: a principal or resource missing `"name"` → 500 `Internal Server Error` (no leak). Not reachable via current writers (all validate through `InventoryPayload`); only legacy/out-of-band rows. | `security_graph.py:52–76` |
| F4 | Low | Coverage cannot reconcile declared vs projected relationships — `declared_relationships` counts *payload* relationships, the other buckets count *stored* rows. Verified: an imported inventory with 1 declared relationship returns declared 1, projected/out-of-scope/unresolved all 0. Structural: the import route never promotes relationships to stored rows, so **every** imported inventory shows the gap; promotion also silently skips unknown kinds (audit row only) and unresolvable endpoints (no count at all). | `security_graph.py:102–120`, `service.py:449–458, :475–477` |
| F5 | Low | Principals bypass the early node gate — `resource_count` counts resources only, so 0 resources + 10,000 principals forces a full payload parse before the length check trips. Bounded (25 MB body cap / schema caps). | `security_graph.py:26–32` |
| F6 | Low | Duplicate collapse is last-wins and unidentified; the duplicate counter is a residual (`len(resources) + len(principals) − unprojectable − len(nodes)`), true by construction, not an independent count. Verified: `"x"` + `"local://ec2_instance/x"` → 1 node, `duplicate_node_records == 1`, last label `"Second"` wins. | `security_graph.py:120` |

Observations carried (not findings): O1 single-workspace design (no
`workspace_id` on `Inventory`; revisit if multi-workspace ever lands);
O2 no per-user rate limit on this GET, as with every GET; O3 test gaps —
no tree test pins reviewer/collaborator access, duplicate counts, or the
invalidated-edge case (the 6 probes cover them, from `/tmp`, not the
tree); O4 `producer_ref` length is enforced by PostgreSQL, not SQLite,
and not checked in `write_relationships`. Hypotheses disproven and
recorded so they are not re-raised: `resource_count = NULL` and
`payload = NULL` cannot occur (migration 0001 declares both
`nullable=False`; the SQLAlchemy model omits it, which is misleading
but not a live defect).
8. **Staleness is per-rel-type, not global.** Only CONTAINS and AFFECTS
   carry a TTL (604800 s); every other type is lifecycle-only
   (`stale_after_seconds` NULL). Freshness is computed, never stored,
   except that `superseded` / `invalidated` status overrides it.

---

## 2. The unified graph schema

### 2.1 Node types — the 12 existing `ENTITY_TYPES`, no new ones

No invented entity types. Each node type's identity is its existing
canonicalizer; its label comes from the saved row that backs it.

| Node type | Identity (canonicalizer) | Label / attributes from saved data | Backing row |
|---|---|---|---|
| RESOURCE | `canonical_resource_id` (`local://{kind}/{external}`) | `name`, `kind` = `Resource.type` (21 closed values) | Inventory payload resource; `CollectedResource` for collection-scoped views |
| PRINCIPAL | ARN verbatim (`canonical_principal_id`) | `name`; coverage flags from `Principal.coverage` where the payload carries them | Inventory payload principal (no table) |
| COMPONENT | purl, else synthetic `pkg:{eco}/{name}@{version}` | `name`, `version`, `ecosystem` | `SbomComponent` |
| ADVISORY | `GHSA\|CVE\|OSV\|PYSEC\|RUSTSEC\|GO-…` verbatim | `severity` (from the finding row; `unknown` when the OSV record carries none — R4-L6), `fixed_version` where stored | `VulnerabilityFinding` / `AdvisoryCache` |
| CONTRACT | UUID verbatim | `name`, `version` | `RecoveryContract` |
| ANALYSIS | UUID verbatim | `status`, verdict label from `summary` (violation_found / holds / unknown) — verdict text only, never a recomputation | `Analysis` |
| INVENTORY | UUID verbatim | `name`, `source` (collection / import), `collected_at` | `Inventory` |
| SBOM_SCAN | UUID verbatim | `target` (redacted display copy), `tool`, `status`, `correction_notice` presence | `SbomScan` |
| DATA_SOURCE | UUID verbatim | `name`, `kind`, `status` | `DataSource` |
| COLLECTION_RUN | UUID verbatim | `status`, discovered/new/changed/removed counts | `CollectionRun` |
| EVIDENCE_REVIEW | UUID verbatim | `status` | `EvidenceReview` |
| EVIDENCE_MONITOR | UUID verbatim | `enabled`, `revision` | `EvidenceMonitor` |

`EvidenceSource` is deliberately **not** a node type yet. It has no
`ENTITY_TYPES` entry and no canonicalizer; adding it is a schema change
(CHECK constraints in `database.py` + the `ENTITY_TYPES` frozenset) and
belongs to increment 5, where the MONITORS→DATA_SOURCE leg is decided.
Until then, a monitor's source is reported as an `unknown` leg, exactly
as the impact query does today.

### 2.2 Edge types — the 15 `REL_TYPES`, with semantics and direction

Direction is the **stored direction** (source → target as written).
A query-relative direction (`incoming` / `outgoing`, as `edge_view`
reports for the impact query) is a presentation of the same stored edge,
never a second edge. No edge type is symmetric; no edge is ever reversed
in storage.

| Rel type | Stored direction | Precise semantics (what the edge asserts) | Allowed triples |
|---|---|---|---|
| CONTAINS | parent → child | The source contains the child as a part (directory→file, database→table) **or** a scan contains a component in its SBOM | RESOURCE→RESOURCE; SBOM_SCAN→COMPONENT |
| DEPENDS_ON | dependent → dependency | The source resource depends on the target resource, **as declared** in an imported inventory — a declaration, not an observation | RESOURCE→RESOURCE |
| ENCRYPTED_BY | resource → key | The source resource is encrypted by the target KMS key, **as declared** | RESOURCE→RESOURCE |
| STORED_IN | recovery point → vault | The source recovery point is stored in the target backup vault, **as declared** | RESOURCE→RESOURCE |
| BACKS_UP | workload → recovery point | The source workload is backed up by the target recovery point, per the contract body (`backup_ids`) | RESOURCE→RESOURCE |
| PROTECTS | contract → workload | The contract's recovery obligations cover the target workload (`workload_id`) | CONTRACT→RESOURCE |
| RECOVERS_VIA | contract → principal | The contract restores via the target principal (recovery / independent recovery principal ARN) | CONTRACT→PRINCIPAL |
| ASSESSES | analysis → contract | The analysis assessed the target contract (at `contract_version`) | ANALYSIS→CONTRACT |
| EVIDENCES | snapshot → assessment/review | The source inventory is the evidence the target analysis or review was computed from | INVENTORY→ANALYSIS; INVENTORY→EVIDENCE_REVIEW |
| AFFECTS | advisory → component | The advisory affects the target component version (severity / fixed version from the finding row) | ADVISORY→COMPONENT |
| HAS_SCAN | release → scan | The source release artifact has the target SBOM scan (scan target exactly matched the collected release) | RESOURCE→SBOM_SCAN |
| SUPERSEDES | newer → older | The source supersedes the target: a newer analysis of the same contract, or a newer inventory from the same source | ANALYSIS→ANALYSIS; INVENTORY→INVENTORY |
| MONITORS | monitor → watched | The monitor watches the target analysis (and, when the leg exists, its evidence source) | EVIDENCE_MONITOR→ANALYSIS; EVIDENCE_MONITOR→DATA_SOURCE |
| COLLECTED_FROM | collected → source | The source resource / run was collected from the target data source | RESOURCE→DATA_SOURCE; COLLECTION_RUN→DATA_SOURCE |
| DERIVED_FROM | inventory → run | The source inventory was promoted from the target collection run | INVENTORY→COLLECTION_RUN |

Three legs are **structurally absent and stay absent** in P1:
RELEASE→WORKLOAD (no discovery evidence), ADVISORY→CONTRACT and
ADVISORY→ANALYSIS (chains, not edges — design §8.2), and any transitive
DEPENDS_ON (design §9.1: no edge is ever written because A→B and B→C
exist). A query that needs one of these reports `unknown` with
`would_need` text, as `impact_for` does today.

### 2.3 Provenance classes — what the store can actually prove

Five classes. The mapping is computed from columns the store already
has (`producer`, `evidence_kind`, `evidence_id`, and the inventory's
`source`); nothing is inferred from edge shape alone.

| Class | Definition | How it is established from saved data |
|---|---|---|
| `observed` | A fact a collector saw in a live run | `producer` in (`collection_persistence`, `discovery_promotion`) **and** the inventory's `source == "collection"` (evidence_kind `collection_run` / `inventory`, evidence row = a real run). COLLECTED_FROM and the collection-promoted RESOURCE→RESOURCE edges. *(Corrected in Increment 2, Addendum 316 — see the limitation paragraph below: the writer uses producer `cloud_import` for every promotion, so in the implemented classifier the observation is established by the promoting run's data source kind (a live collector kind), not by the producer alone.)* |
| `imported_declaration` | A fact a user supplied by import | `producer == "cloud_import"` **or** `producer == "discovery_promotion"` with the inventory's `source == "import"`. The payload-declared relationships (DEPENDS_ON / ENCRYPTED_BY / STORED_IN, and CONTAINS from an import) are declarations, not observations — the class says so. *(Corrected in Increment 2, Addendum 316: the `cloud_import` branch classifies by the promoting run's data source kind — kind `"cloud_import"` (or no promoting run) → `imported_declaration`; a live collector kind → `observed`. The literal producer-only reading would misclassify every observed collection fact as a declaration.)* |
| `derived_fact` | A fact the application computed from stored evidence | `producer` in (`scan_completion`, `advisory_refresh`, `contract_creation`, `analysis_completion`, `evidence_review_creation`, `monitor_creation`). AFFECTS / CONTAINS (scan) / HAS_SCAN are derived from scan + OSV data; PROTECTS / BACKS_UP / RECOVERS_VIA from a contract body; ASSESSES / EVIDENCES / SUPERSEDES from job completion. |
| `assumption` | A fact held provisionally, with no evidence row behind it | **Currently unpopulated — no edge in the store carries it, and no producer writes it.** The class exists in the schema so a future increment (P3/P4) can introduce assumption-marked edges with a named producer; it must never be backfilled by guessing, and no increment in this plan writes one. *(Ruling, Addendum 316, 2026-12-06 ~22:02 IST: `classify_provenance` has no literal return path for this class — there is no row-level signal for it, so the class exists only as domain membership and test (e) asserts it never appears. Adding a return path would mean inventing a condition, which is guessing and the plan forbids it. A future increment can add a return path when write-time stamping gives it a real signal.)* |
| `unknown` | Not a stored class — a query-time answer | The absence of an edge is never stored as an edge. `unknown` is what a query returns for a missing leg (`impact_for`'s `unknown[]` with `would_need`), or what a node reports when its backing evidence is absent (e.g. a monitor's source before increment 5). |

**One honest limitation, recorded here so no increment trips on it:**
`discovery_promotion` / `cloud_import` write both observed collection
facts and payload-declared relationships in a single call with
`evidence_kind="inventory"`, so the edge row alone cannot distinguish
an observed CONTAINS from a declared one — and neither can the
inventory's `source`: `_build_inventory_payload` hardcodes payload
source `"import"` (`service.py:402`), so `_promote_inventory` writes
producer `cloud_import` for EVERY promotion (`service.py:470-471`) and
`Inventory.source` is `"collection"` for every promoted inventory
(`service.py:426`); `discovery_promotion` is never written by any
current path. *(Corrected 2026-12-06 ~22:02 IST, per MacBook Addendum
316: the earlier text here claimed "the distinction lives in the
inventory's `source`" — that is wrong about the code. The signal that
does distinguish them is the promoting run's data source kind
(`CollectionRun.inventory_id` → `DataSource.kind`): a live collector
kind means the fact was observed; kind `"cloud_import"` means the
payload came from a file. Increment 2 resolves this at read time via
`classify_provenance(row, inventory, run_source_kind=...)`; write-time
stamping (`detail.provenance_class`) is explicitly deferred — it would
touch the shared writer and every producer, and the read-time
classification covers every existing row without it.)*
**Follow-up (not done — the verified module is not edited after
verification):** the F1 envelope comment in `security_graph.py` calls
1,793 bytes "the maximum"; GPT 2's worst-case computation gives
≈ 1,851 bytes. The 2,048-byte allowance covers both, so the budget
stays conservative — tighten the comment next time the file is
touched.

### 2.4 Freshness and status — orthogonal to provenance

`status` ∈ {active, superseded, invalidated} (stored, lifecycle) and
computed `freshness` ∈ {fresh, stale, superseded, invalidated}
(`edge_freshness`: status overrides; otherwise TTL expiry on CONTAINS /
AFFECTS only). The unified graph reports **both**, on every edge, and
never conflates them: a stale edge is still reported, labelled stale
(design §7 rule 5 / B6 — never silently dropped as "no link"); an
invalidated edge is terminal history, restorable only as a new row
under a bumped `source_version` via `restore_invalidated_edges`.

### 2.5 Schema versioning

- The response carries `schema_version` (integer, currently 1). A bump
  is required for **any** change to the payload shape: a new node or
  edge type, a new field, a changed field meaning, a changed limit, a
  changed coverage counter.
- Additive only: new fields are optional, new node/edge types appear
  only when a producer writes them, existing fields never change
  meaning between versions. A consumer pins the version it understands
  and treats an unknown higher version as "do not render", never as
  "render version 1".
- The version is per-projection (the API response), not per-row: stored
  rows carry no version, and no migration is needed for a version bump
  that only adds response fields.
- `schema_version: 2` lands at Increment 0 (new coverage counter +
  new node field, §3). `schema_version: 3` lands at Increment 1 (new
  node types). `schema_version: 4` lands at Increment 2 (the
  `provenance.classification` values replace the constant
  `"derived_relationship"` — a changed field meaning). Increment 3's
  new endpoint starts at version 4. Increments 5–6 each re-examine
  whether they need a bump; a bump is a line in the increment's
  report, not a silent change.

### 2.6 Limits (unchanged in P1 — except *when* the byte cap is enforced)

2000 source node records, 4000 persisted edges, 2 MiB encoded response
— the initial increment's budgets, enforced the same way: oversize
projections return 422 **without publishing a partial graph**. The
workspace-scoped endpoint (increment 3) gets the same budgets per
response, not per inventory; if the workspace exceeds them, the endpoint
422s and the caller narrows scope (by inventory or entity), it never
truncates silently. The per-inventory route keeps its current budgets.
**One correction from the security review (F1):** the 2 MiB cap is
currently enforced *after* full serialization (`main.py:2011–2013`),
so a worst-case request builds ≈ 24 MB transient before the 422 trips.
Increment 0 moves enforcement into the build (estimated byte budget,
raised before serialization); the route's post-serialization check
stays as a backstop. The budgets themselves do not change.

---

## 3. Sequenced increments (smallest useful first)

**Ownership rule (hard):** no two increments touch `main.py`, shared
schemas (`schemas.py`, `relationships.py`'s closed enums,
`database.py`'s CHECK constraints) or migration files at the same time.
Increments are sequenced, not parallelized, on those files. Each
increment is filed with GPT 2 and verified before the next one starts;
a failed verification stops the sequence, it does not get worked around
in the next increment.

### Increment 0 — Security-review findings (F1–F6)

- **Goal:** close all six findings from Red Panda's review
  (ACCEPT WITH FINDINGS, §1.6) on the existing route, before any new
  scope is added — F1 and F2 first, because the review says both
  should be fixed before the graph becomes the data source for the
  nine new 4.0 pages. No new node types, no new endpoints, no new
  provenance classes: this increment hardens what exists.
- **Exact change, per finding:**
  - **F1 (byte cap enforced during the build):** accumulate an
    estimated byte budget while building nodes and edges in
    `security_graph.py` and raise `GraphLimitError` (→ 422) as soon
    as the estimate exceeds `MAX_RESPONSE_BYTES` — before
    serialization, before the response object exists. The estimator
    must be **conservative** (over-estimate, never under-estimate):
    per node, `len(id) + len(label or "") + len(kind)` plus a fixed
    JSON-overhead allowance; per edge, both endpoint ids + provenance
    block + the same allowance. The route's post-serialization check
    (`main.py:2011–2013`) stays untouched as a backstop. The budgets
    themselves do not change, and the 422-on-limit behaviour is
    unchanged — only *when* the trip happens moves earlier.
  - **F2 (redact ids/ARNs in the projection):** apply `redact_text`
    to every id the projection returns — node `id`, edge `source` /
    `target` ids, principal ARNs — the same function already applied
    to labels. A redacted id is returned redacted (the node is still
    projected; its edges still resolve, because redaction is applied
    consistently to the same string in nodes and edges). `collected_at`
    is a timestamp, not a secret carrier — it stays verbatim (the
    review lists it, the fix is the ids; if GPT 2 disagrees, say so
    at filing). **Writer-side ARN validation is explicitly deferred:**
    validating `Principal.arn` shape at import touches `schemas.py`
    (a shared schema) and belongs to the first increment that opens
    schemas — until then the projection redaction is the control, and
    the plan records that the detail endpoint still returns ids
    verbatim to the same callers, so this closes the graph's
    inconsistency, not a new exposure class.
  - **F3 (skip-and-count malformed rows):** wrap per-record
    projection in `try/except (KeyError, TypeError, AttributeError)`
    in **both** loops — resources and principals (the principals loop
    currently has no guard at all) — and count the skipped record in
    `unprojectable_nodes`, matching the existing resource pattern and
    the Twin route's `isinstance(r, dict)` guard. A malformed record
    never fails the whole projection again; a 500 from a stored row
    is a defect, not a behaviour.
  - **F4 (reconcile declared vs projected):** add an
    `unpromoted_relationships` coverage counter, computed at read
    time with no writer change: promoted-declared rows are exactly
    the stored rows with `rel_type` in {CONTAINS, DEPENDS_ON,
    ENCRYPTED_BY, STORED_IN} and `evidence_kind="inventory"` and
    `evidence_id=inventory.id` (promotion writes only those four
    kinds from declarations); `unpromoted = max(0,
    declared_relationships − count(those rows))`. For an imported
    inventory this is the whole declared count (imports never
    promote); for a collection inventory it is the declared
    relationships the promotion skipped. The skipped-kinds audit
    trail (`relationship.skipped_kinds`) stays as-is — counting
    skipped kinds/endpoints at promotion time would touch the shared
    writer (`service.py`) and is deferred as an optional refinement,
    not smuggled into this increment. The response documents that the
    counter families are per-universe: declared/payload vs
    stored/rows.
  - **F5 (principals through the same gate):** the post-load length
    check (`len(resources) + len(principals)`, lines 31–32) already
    is the gate — this increment pins it with a test (0 resources +
    schema-max principals → 422) and documents the accepted position:
    the pre-load gate cannot cover principals without a stored
    `principal_count` column, which is a **migration**; that column
    is deferred to Increment 5's migration window for GPT 2 to
    decide, and until then the bounded parse (25 MB body cap +
    schema caps) is the accepted control, noted in the response
    contract. No code change beyond the test + the note, unless GPT 2
    directs the column now.
  - **F6 (deterministic, identified duplicate collapse):** count
    duplicates **independently** — increment `duplicate_node_records`
    when a canonical id is already in `nodes`, instead of computing
    the residual (`len(resources) + len(principals) − unprojectable −
    len(nodes)`) — and record the surviving record's raw id on the
    node (a `source_record_id` field carrying the raw payload id
    whose label survived). Collapse stays last-wins (payload order is
    stable, so last-wins is deterministic) but is now pinned,
    identified, and independently counted.
  - **Schema version:** this increment bumps `schema_version` 1 → 2
    (new counter + new node field, §2.5).
- **Files:** `backend/app/security_graph.py` (all six fixes) and
  `backend/tests/test_v4_security_graph.py` (new tests + the ported
  probes). **No `main.py` change** (the route check stays as a
  backstop). **No writer change. No migration. No schemas change.**
- **Tests to add:** port all 6 of Red Panda's probes from
  `~/workspace/v4-work/p1-probe/test_p1_probe.py` into the tree's test
  file (roles: reviewer/collaborator read 200; token-in-name redacted
  vs token-as-id — now redacted both ways; declared-never-stored
  coverage; duplicate canonical ids; invalidated edge projected;
  malformed payload — now 200 with the row counted, not 500), plus:
  (a) F1 — a max-size import (2,048-char ids) trips the 422 via the
  *budget*, asserted by monkeypatching the budget low so the trip is
  observable without building 24 MB; (b) F4 — an imported inventory
  reconciles (`declared == projected + unpromoted`); (c) F5 — 0
  resources + 10,000 principals → 422; (d) F6 — the duplicate test
  asserts `duplicate_node_records == 1` **and** the node's
  `source_record_id` names the surviving raw id. The existing 2 tests
  still pass (the token-as-id probe's expectation changes from
  "returned verbatim" to "redacted" — that expectation change is the
  fix, and the report must say so).
- **What stays out:** writer-side ARN validation (deferred, see F2);
  the stored `principal_count` column (deferred to Increment 5's
  migration window, see F5); promotion-time skipped-kind counting
  (deferred, see F4); any new node/edge type, endpoint, or provenance
  class (Increments 1–2); any frontend work.
- **Verification (in addition to §4):** Red Panda re-runs or GPT 2
  reads the diff + tests and confirms each finding's probe now passes
  with the fixed behaviour — in particular the malformed-payload probe
  (200, not 500) and the token-as-id probe (redacted, not verbatim).
  The increment's report lists F1–F6 one by one with before/after
  behaviour; a finding whose probe still shows the old behaviour
  fails the increment.

### Increment 1 — Cross-domain nodes on the existing route

- **Goal:** the existing `GET /api/v4/inventories/{record_id}/security-graph`
  projects 9 of 12 node types and every edge the inventory's evidence
  actually attributes — the smallest change that makes the route a
  *security* graph instead of a resource-only projection.
  *(Amended 2026-12-06 ~21:10 IST, per MacBook Addendum 315: the goal
  line read "all 12" — DATA_SOURCE, EVIDENCE_REVIEW and
  EVIDENCE_MONITOR need collection_run / evidence_review /
  evidence_monitor evidence, outside this increment's three enumerated
  additions; DATA_SOURCE's MONITORS leg additionally needs Increment
  5's enum decision. Increment 1 closes with 9/12. The remaining 3
  are sequenced later — their natural home is Increment 3's workspace
  scope or a dedicated follow-up, to be decided when Increment 3 is
  briefed.)*
- **Exact change:** extend the edge query from "evidence_kind =
  inventory AND evidence_id = inventory.id" to "edges attributed to
  this inventory": the promotion edges (today) **plus** edges whose
  evidence row references the inventory — EVIDENCES INVENTORY→ANALYSIS
  rows (evidence_kind `analysis`, evidence = an analysis whose
  `snapshot_id` is this inventory), contract edges for contracts whose
  `snapshot_id` is this inventory (evidence_kind `contract`), and scan
  edges for scans whose target release is a resource of this inventory
  (evidence_kind `sbom_scan`, HAS_SCAN from a payload resource). The
  query is a fixed set of evidence-id lookups derived from the
  inventory's own foreign keys — never a LIKE, never a scan of the
  whole table. Node builders are added per type (§2.1 label sources);
  the Twin endpoint's edge set is the reconciliation target (same
  stored edges, richer nodes — do not duplicate the Twin, extend the
  graph to cover its edge set).
- **Files:** `backend/app/security_graph.py` (extend projection +
  node builders + coverage counters for the new types) and
  `backend/tests/test_v4_security_graph.py` (new tests). **No `main.py`
  change** (route, auth, 404/422 handling untouched). No migration.
  No writer change.
- **Tests to add:** (a) a seeded chain — import → contract →
  analysis → scan — projected in one call, asserting each node type
  present and every edge's endpoints in the node set; (b) an inventory
  with a scan whose target is NOT a payload resource (HAS_SCAN absent,
  scan nodes absent, counted nowhere — never fetched under the
  fixed-FK-lookup rule, so unresolved stays 0; unresolved counts
  fetched rows only — not projected); (c) a superseded analysis chain
  (SUPERSEDES edge present with status superseded, old analysis node
  present); (d) the existing 2 tests
  still pass unchanged. Targeted regression: the existing targeted set
  (26-test regression from the v4 doc) + full `test_v4_security_graph.py`.
  **Schema version:** this increment bumps `schema_version` 2 → 3
  (new node types, §2.5).
- **What stays out:** provenance classes (increment 2), workspace scope
  (increment 3), per-entity queries (increment 4), EvidenceSource nodes
  (increment 5), revision pinning (increment 6), any frontend work,
  any change to limits.
- **Known limitation (Addendum 315):** a secret-bearing scan target is
  stored redacted (R1), so it will not match the raw payload id and
  that scan is missed by the sbom_scan lookup. Fail-closed and rare;
  fixing it needs a writer/reader redaction-consistency change outside
  this increment's scope.

### Increment 2 — Provenance classes on every edge

- **Goal:** every projected edge carries a `provenance.classification`
  from §2.3 (`observed` / `imported_declaration` / `derived_fact` /
  `assumption` / `unknown`), computed from columns the store already
  has — no writer change, no backfill, no guessing.
- **Exact change:** a pure function in `security_graph.py`
  (`classify_provenance(row, inventory) -> str`) implementing the
  §2.3 mapping table; the edge object gains
  `provenance.classification` (replacing the current constant
  `"derived_relationship"` — which is wrong for observed and declared
  edges and is the one thing the initial increment over-claims) while
  keeping `producer`, `producer_ref`, `evidence_kind`, `evidence_id`,
  `last_verified_at`. The `discovery_promotion` ambiguity (§2.3) is
  resolved by (`producer`, inventory `source`); where the row cannot
  distinguish observed from declared, the class is
  `imported_declaration` only when the inventory source is `"import"`,
  else `observed`, and the response documents the rule in a
  `provenance_notes` field. `assumption` is implemented as a class the
  function can return but never does today (a test asserts it is never
  returned on current data).
  **Schema version:** this increment bumps `schema_version` 3 → 4
  (the classification values replace the constant, §2.5).
- **Files:** `backend/app/security_graph.py` only, plus
  `backend/tests/test_v4_security_graph.py` (new tests).
  **No `main.py` change. No writer change. No migration.**
- **Tests to add:** (a) a collection inventory projects CONTAINS as
  `observed`; (b) an import inventory projects the same rel type as
  `imported_declaration`; (c) a scan's AFFECTS projects as
  `derived_fact`; (d) a contract's PROTECTS projects as `derived_fact`;
  (e) no edge on current data classifies as `assumption` (assert the
  class is unpopulated); (f) a superseded edge keeps its classification
  (classification is about evidence origin, not lifecycle).
- **What stays out:** write-time stamping (`detail.provenance_class`)
  — deferred deliberately (touches the shared writer and every
  producer; revisit only if a consumer needs per-row classes that
  read-time classification cannot produce); any change to the writer;
  any frontend work.

### Increment 3 — Workspace-scoped graph

- **Goal:** `GET /api/v4/security-graph` — the whole workspace's graph
  in one call, for the caller that needs cross-inventory structure
  (contracts assessing inventories, scans of releases across
  inventories, monitors watching analyses). Same budgets, same
  no-partial-graph rule.
- **Exact change:** a new projection function in `security_graph.py`
  (`workspace_security_graph(db, *, now)`) that queries all active
  edges (plus superseded/invalidated on request via a `status` query
  param, default active only) across all evidence kinds, builds nodes
  for all 12 types, and applies the same limits per response; a new
  route in `main.py` (the only `main.py` change in this increment),
  same auth (`require_user`), same 422-on-limit behaviour, plus an
  `evidence_kind` filter param so a caller can narrow to one kind
  without the server truncating. Coverage counters are workspace-wide
  (per evidence kind, per node type).
- **Files:** `backend/app/security_graph.py` (new function),
  `backend/app/main.py` (one new route — **the only increment that
  touches `main.py` until increment 4, and it must be merged and
  verified before increment 4 starts**), `backend/tests/` — a new test
  file `test_v4_security_graph_workspace.py` (the inventory tests are
  not edited).
- **Tests to add:** (a) two inventories + one contract + one analysis +
  one scan project together with cross-inventory edges intact;
  (b) the `evidence_kind=sbom_scan` filter returns scan edges only;
  (c) limit breach (monkeypatched `MAX_EDGES = 0`) returns 422 with
  no partial body; (d) an empty workspace returns an empty graph,
  200, with zero counters — never 404.
- **What stays out:** per-entity queries (increment 4), EvidenceSource
  nodes (increment 5), revision pinning (increment 6), pagination
  (the limit + filter params are the narrowing mechanism; cursor
  pagination is a later decision, not smuggled in here), frontend work.

### Increment 4 — Per-entity graph (single-hop, graph-shaped)

- **Goal:** `GET /api/v4/graph/{entity_type}/{entity_id}` — the impact
  query's semantics (`impact_for`) returned as a graph payload:
  the entity's node, its single-hop neighbours, its edges, and its
  `unknown` legs as explicit unknown entries (not omissions).
- **Exact change:** a new function in `security_graph.py` that wraps
  `impact_for` (no change to `impact_for` itself — it is shared with
  `GET /api/impact` and stays untouched) and reshapes its output:
  `nodes` (entity + neighbours), `edges` (with stored direction and
  the query-relative `direction` field), `unknown[]` (the missing legs
  with `would_need`), `affected` buckets kept as-is. Depth stays 1 —
  any other depth is a 422, same as the impact route. One new route in
  `main.py`, sequenced **after** increment 3's route is merged and
  verified.
- **Files:** `backend/app/security_graph.py` (new function),
  `backend/app/main.py` (one new route), `backend/tests/` — new test
  file `test_v4_security_graph_entity.py`.
- **Tests to add:** (a) an advisory with an AFFECTS edge returns the
  component neighbour and the `advisory -> contract/analysis` unknown
  leg; (b) a release with no workload edge returns the
  `release -> workload` unknown leg; (c) depth != 1 returns 422;
  (d) an unknown entity type returns 422; (e) a stale AFFECTS edge is
  reported labelled stale with `advisory_freshness: "stale"` (B6).
- **What stays out:** multi-hop traversal (depth > 1 is a 422, by
  design — P3 decides whether multi-hop ever exists); any change to
  `impact_for` or the `/api/impact` route; frontend work.

### Increment 5 — EvidenceSource as a node type + the MONITORS→DATA_SOURCE leg

- **Goal:** close the one allowed-but-unwritten leg: a monitor's graph
  shows the data source it watches. This is the **only** increment in
  P1 that needs a migration, and it is sequenced here so GPT 2 can
  veto the schema change without blocking increments 1–4.
- **Exact change:** (a) add `EVIDENCE_SOURCE` to `ENTITY_TYPES` in
  `relationships.py`, to the `source_type` / `target_type` CHECK
  constraints in `database.py`, and a canonicalizer (UUID verbatim —
  an `EvidenceSource` id is already a UUID); (b) migration `0023`
  (Alembic, both dialects — SQLite batch mode for the CHECK rewrite,
  same pattern as 0015's named-FK migration); (c) `monitor_creation`
  in `main.py` writes the second edge (MONITORS → DATA_SOURCE, same
  evidence row, same transaction as the MONITORS → ANALYSIS edge);
  (d) the graph projects `EVIDENCE_SOURCE` nodes (label = source
  name, kind = source kind) in all three endpoints.
  **No backfill:** existing monitors get no retroactive leg — their
  source leg stays `unknown`, and the response says so. Backfilling
  would invent evidence the creation run never recorded.
- **Files:** `backend/app/relationships.py` (enum + canonicalizer),
  `backend/app/database.py` (CHECK constraints),
  `backend/migrations/versions/0023_*.py` (new),
  `backend/app/main.py` (monitor_creation call site only),
  `backend/app/security_graph.py` (node builder),
  `backend/tests/test_v4_security_graph.py` + a migration test
  (upgrade 0022→0023 and downgrade, both dialects where the harness
  supports them).
- **Tests to add:** (a) a new monitor projects both MONITORS legs;
  (b) a pre-migration monitor projects only the ANALYSIS leg and an
  `unknown` source leg; (c) the migration upgrades and downgrades
  cleanly with existing rows intact; (d) the writer rejects a
  non-existent source id (evidence row must exist).
- **What stays out:** any other enum change; any backfill; any change
  to the writer's other rules; frontend work. **If GPT 2 vetoes the
  migration, this increment is dropped whole** — increments 1–4 stand
  without it, and the monitor source leg stays `unknown` by design.

### Increment 6 — Immutable evidence revisions (attribution drift)

- **Goal:** settle the B8 attribution problem for readers of the graph:
  a historical inventory's projected graph must not silently change
  when a later run re-verifies (and re-attributes) its edges.
- **Exact change — decision first, code second.** Three options, in
  order of preference: **(a) document + surface** (no schema change):
  the graph response gains an `attribution` block — for each edge,
  `evidence_id` + `last_verified_at` + a `reattributed` flag when the
  edge's current evidence differs from the evidence the inventory was
  promoted with — and the docs state that the graph reports current
  attribution, not a frozen revision; **(b) versioned edge rows:**
  extend the existing `source_version` mechanism so a re-verification
  writes a new row instead of rewriting provenance (a writer change,
  sequenced alone, with a migration only if a column is needed);
  **(c) stored graph revisions:** a new table snapshotting the
  projected graph at promotion time (a migration + a writer hook).
  The plan's recommendation is **(a) now** — it is honest, it costs no
  schema change, and it matches the v4 doc's own statement that the
  graph "remains separate from immutable witness inputs". (b) and (c)
  are decided by GPT 2 only if a consumer demonstrates a need for
  pinned history; they are not started on speculation.
- **Files (for option (a)):** `backend/app/security_graph.py`
  (attribution block + `reattributed` flag), `docs/` (the attribution
  statement), `backend/tests/test_v4_security_graph.py` (new tests).
  **No `main.py` change. No migration for (a).**
- **Tests to add (for (a)):** (a) re-verify an edge under a new scan
  and assert the inventory graph shows the new evidence id with
  `reattributed: true`; (b) an edge never re-verified shows
  `reattributed: false`; (c) the superseded history rows are still
  projected with their original evidence (history is not rewritten).
- **What stays out:** options (b) and (c) unless GPT 2 directs them;
  any change to the writer's re-verification behaviour (B8 refresh
  stays exactly as it is — the graph reports it, it does not fix it);
  frontend work.

### What stays out of all of P1

- **Frontend work.** No page, no component, no API client change. The
  18 pages keep their existing Twin / impact entry points.
- **Multi-hop traversal.** Depth stays 1 everywhere (increment 4
  enforces it with a 422). Blast radius and reachability are P3.
- **Inferred edges.** No transitive DEPENDS_ON, no RELEASE→WORKLOAD,
  no ADVISORY→CONTRACT/ANALYSIS, no COMPROMISED edge — design §9
  holds for the whole continuation.
- **New edge-writing endpoints.** No POST/PUT/DELETE on
  `/api/relationships` or any graph route. The writer stays internal.
- **Live collection (P2) and exposure/paths (P3).** No new collector,
  no identity/network collection, no derived impact.
- **Engine changes.** The 2.0 recoverability engine, the hardening
  solver and the certificate replay paths are untouched; the graph
  reads their saved rows, it never recomputes their verdicts.
- **The `assumption` provenance class stays unpopulated** until a
  later phase introduces assumption-marked edges with a named producer.

### Sequencing and file-ownership table

| Increment | Touches `main.py`? | Touches shared schemas / enums? | Touches migrations? | New test file? |
|---|---|---|---|---|
| 0 Security-review findings (F1–F6) | No (route check stays as backstop) | No | No | No (extends `test_v4_security_graph.py` + ports the 6 probes) |
| 1 Cross-domain nodes | No | No | No | No (extends `test_v4_security_graph.py`) |
| 2 Provenance classes | No | No | No | No (extends same file) |
| 3 Workspace graph | **Yes — one new route** | No | No | Yes (`test_v4_security_graph_workspace.py`) |
| 4 Per-entity graph | **Yes — one new route, after 3 is verified** | No | No | Yes (`test_v4_security_graph_entity.py`) |
| 5 EvidenceSource node + leg | Yes — monitor_creation only | **Yes — enums + CHECKs** | **Yes — 0023** | Yes (migration test) |
| 6 Attribution (option (a)) | No | No | No | No (extends same file) |

---

## 4. Verification bar per increment

Every increment is verified the same way the initial increment was
(Addendum 312): GPT 2 reads the module, the tests and the route diff in
full, and re-runs (or witnesses a live run of) the tests. No increment
is "done" on a self-report.

**Per increment, all four must hold:**

1. **New tests pass.** The increment's tests (listed in §3) pass in a
   fresh disposable workspace, on SQLite, with the real collector /
   worker / import paths — no mocks of the writer, no seeded edge rows
   written by hand. The existing 2 graph tests still pass unchanged —
   except in Increment 0, where the token-as-id probe's expectation
   changes from "returned verbatim" to "redacted", because that
   expectation change *is* the F2 fix (the report must say so) — and
   the targeted regression (the 26-test set from the v4 doc:
   graph + persisted relationships + recoverability) still passes.
2. **Targeted regression, no silent scope change.** The increment's
   diff is exactly the files §3 names — verified by `git diff`
   against the increment's base commit. A `main.py` diff outside the
   named route, a schema diff outside the named enums, or any frontend
   diff fails the increment. Full backend suite is not required per
   increment (that is P11's job); the targeted set plus the increment's
   tests is the bar.
3. **The invariants GPT 2 checks.** (a) No partial graph on limit
   breach — oversize returns 422 with no body, verified by a
   monkeypatched-limit test in every increment that touches limits.
   (b) No invented edges — every projected edge traces to a stored
   `domain_relationships` row with an existing evidence row; the
   coverage counters reconcile (projected + out-of-scope + unresolved
   = stored rows in scope; and from Increment 0, declared =
   projected-promoted + unpromoted on the inventory scope, per F4).
   (c) Provenance classes come only from the
   §2.3 mapping — no class is assigned from edge shape, and
   `assumption` is never returned on current data. (d) The `unknown`
   legs are explicit, never silent omissions. (e) For increment 5
   only: migration 0023 upgrades and downgrades cleanly on both
   dialects with existing rows intact, and no backfill exists.
   (f) For Increment 0 only: each of F1–F6 is re-probed with the
   fixed behaviour — the malformed-payload probe returns 200 with the
   row counted (not 500), the token-as-id probe returns a redacted id
   (not verbatim), the budget trip happens before serialization, the
   declared count reconciles, the principals gate trips, and the
   duplicate test names the surviving record. Red Panda re-runs the
   probes, or GPT 2 reads the diff + tests and confirms each one; a
   finding whose probe still shows the old behaviour fails the
   increment.
4. **Filing.** Each increment files a short report with GPT 2 (what
   changed, the diff, the test output, the counters) and the main chat
   gets a completion report ending YAYAYAY only after GPT 2's verdict.
   A failed verification stops the sequence — the next increment does
   not start until the failure is fixed and re-verified.

**What GPT 2 does not need to re-verify per increment:** the engine
semantics (unchanged), the writer rules (unchanged except increment
5's single enum addition), the r6 qualification (the P1 work is
additive and read-only; P11 re-qualifies the whole tree).

YAYAYAY
