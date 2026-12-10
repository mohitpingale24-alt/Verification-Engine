# P2 remainder — SERVICE_IDENTITY projection for the security graph: design

**Status:** design only. Read-only; no code written, no Mac touched, no test
run. **Branch:** `codex/cloudsentinel-v4`. **Base read:** the current Mac
files, copied byte-for-byte to `p2-service-identity-projection/mac/` on
2026-12-07 (md5s in §0). **Schema version at design time:** 6.
**Migration head:** 0023.

**Amended 2026-12-07 per MacBook Addendum 330 (PASS):** Finding 1
(material) — two strict schema-6 consumers the design wrongly claimed
did not exist; Finding 2 (minor) — the `canonical_id` branch §3
requires was missing from §9. All seven open questions ruled (§13).
One correction to the Addendum itself, verified by grep: the
"four" schema-6 test assertions are eight, all in
`test_v4_security_graph.py` — see §9.

**The gap (P7 Identity page finding):** there are no SERVICE_IDENTITY nodes
in the graph. The `mac_service_identity` collector's records live in the
collection layer and never reach the graph as identities, and PRINCIPAL nodes
carry ARN + name only. The Identity page (`~/workspace/v4-work/p7-identity-page/p7-identity-page-notes.md`,
"Backend data it needs", item 1) lists what it needs as "a SERVICE_IDENTITY
node type in the graph projection" plus "the allowed triples to connect it".
This design supplies exactly that, and nothing it does not supply.

**Design decision in one line:** add a 14th node type, SERVICE_IDENTITY, for
launchd service records — same canonical id string as the stored `service`
resource, projected from the payload / CollectedResource row, carrying the
kept record fields as node attributes, with exactly one edge type
(SERVICE_IDENTITY —COLLECTED_FROM→ DATA_SOURCE), classified `observed` from
its live run and `unknown` when the run/source link is gone. No edge to
PRINCIPAL, no edge for the program binary, no permissions, no trust.

## 0. Base files read (Mac, 2026-12-07)

| File | Size | md5 |
|---|---|---|
| backend/app/security_graph.py | 34,710 B, 687 lines | `619205ab…` |
| backend/app/workspace_graph.py | 18,048 B, 358 lines | `3cde9ad01…` |
| backend/app/relationships.py | 45,483 B, 916 lines | `09543f71…` |
| backend/app/schemas.py | 22,623 B, 540 lines | `50450cda…` |
| backend/app/database.py | 43,934 B | (read for the DDL CHECKs, §8) |
| backend/app/data_collection/mac_service_identity.py | 12,663 B, 290 lines | `acf827b8…` |
| backend/tests/test_mac_service_identity.py | 11,189 B, 300 lines | `0fe1a076…` |
| backend/app/data_collection/service.py (writer) | VM copy, collectors/mac/ | (Step 2a, deletion sweep) |
| backend/app/data_collection/adapters.py | VM copy, collectors/mac/ | (both `service`-kind writers) |
| backend/app/main.py | VM copy, security-review/mac/ | (three graph routes) |

Also read: `~/workspace/v4-work/p1-closeout-audit/p1-closeout-audit.md`
(F-A, F-B, §§2.1–2.2, 3.3, 3.4, 3.10, 3.11) and
`~/workspace/v4-work/p7-identity-page/p7-identity-page-notes.md`.

## 1. Current state — what already exists

1. **A service record already projects as a RESOURCE node in all three
   scopes.** The collector's adapter stores it as a resource of kind
   `"service"` with external id `mac-collector/<label>`
   (`adapters.py:1069-1071`), the payload builder turns it into a
   `Resource` with id `local://service/mac-collector/<label>` and the
   record dict in `properties` (`service.py:361-402`, `:375`, `:378`),
   and the inventory-scope payload loop builds every payload resource
   into a `{"type": "RESOURCE", "kind": resource["type"], …}` node
   (`security_graph.py:481-507`). The audit (§2.2) verified this: "a
   RESOURCE node of those kinds, once stored, projects with a
   deterministic `local://` id in all three scopes". The workspace
   scope builds the same node from the `CollectedResource` row
   (`workspace_graph.py:138-155`, `_collected_nodes`) or the snapshot
   payload (`:99-125`, `_snapshot_nodes`).
2. **Its COLLECTED_FROM leg already exists as a stored row.** Step 2a
   of the collection path writes, via `write_relationships` with
   producer `collection_persistence`, evidence kind `collection_run`,
   evidence id = run id, one `RESOURCE —COLLECTED_FROM→ DATA_SOURCE`
   edge per observed resource plus one for the run itself
   (`service.py:757-768`). The inventory evidence query already asks
   for `collection_run` evidence
   (`security_graph.py:253`), so the leg projects today — attached to a
   generic RESOURCE node.
3. **What is missing is therefore not a node, but identity semantics:**
   the RESOURCE node carries no attributes at all in inventory scope
   (only `type`/`id`/`kind`/`label`/`source_record_id`), so `program`,
   `program_inferred`, `state`, `type`, `path`, `domain`, `username`
   and `group` never reach any consumer; and nothing distinguishes a
   launchd service identity from any other `service`-kind resource
   (see §2.3 — the `mac_listeners` collector also writes kind
   `"service"`).
4. **No identity edge exists and none can be derived.** The only
   identity edge in the graph is
   `CONTRACT —RECOVERS_VIA→ PRINCIPAL` (audit §2.1). A PRINCIPAL node
   is an ARN (`canonical_principal_id`, `relationships.py:194-198`,
   requires the `arn:` prefix) — a local account name such as
   `_example-daemon` cannot be one, and there is no stored mapping
   from a local account to an IAM principal anywhere.

## 2. The decision — a 14th type, and the alternatives rejected

### 2.1 Recommended: new type SERVICE_IDENTITY

Add `SERVICE_IDENTITY` to `ENTITY_TYPES` (13 → 14), to `_NODE_TYPES`,
and the single triple
`(SERVICE_IDENTITY, COLLECTED_FROM, DATA_SOURCE)` to `ALLOWED_TRIPLES`.
The node is built from the same stored resource as the RESOURCE node it
replaces (same canonical id string, §3); the writer's Step 2a emits the
COLLECTED_FROM edge with the new source type for service-identity
resources (§4); already-stored rows are re-typed by the migration
backfill (§8).

Why a new type, rather than attributes on the RESOURCE node:

- **Identity is a first-class concept in this graph, like PRINCIPAL.**
  The graph does not model IAM identities as "RESOURCE nodes with kind
  iam_role" — it gives them their own type, their own canonicalizer,
  and their own page. A launchd service identity is the Mac-local
  analogue: an identity a service runs as, observed by a collector.
  The P7 page was built to query identities by type
  (`deriveIdentityFindings`, `identitySubgraph` — exported pure
  functions, extendable without touching the UI); kind-filtering
  RESOURCE nodes would push graph-model knowledge into the page.
- **It is the type the page asked for.** P7 notes item 1 names "a
  SERVICE_IDENTITY node type" and "the allowed triples to connect it".
  Building what the consumer asked for keeps the page follow-up a
  pure derivation extension (§10), not a rework of its node model.
- **It reserves the endpoint for the edges that may honestly exist
  later** (e.g. a future `RUNS_AS` to a local-account node, if local
  accounts ever become nodes — §7). A RESOURCE node cannot gain such
  edges without also gaining them for every other resource kind.

### 2.2 The audit's "no invented types" rule, answered

The close-out audit (§2.2) records the plan's rule of "no invented
types" and treats service-as-RESOURCE as correct *for the base it
audited* — where the P2 collector writer was not included and "the
collector-identity node's type is unverifiable here, not failed"
(§2.1). This design is the determination the audit deferred: the type
is not invented from nothing. It is the projection of a stored,
writer-validated resource kind (`"service"`, in the closed
`RESOURCE_KINDS`, `relationships.py:113-119`, and in `Resource.type`,
`schemas.py:70-76`) whose records the P2 collector already bounds and
fail-closes, and whose COLLECTED_FROM leg the writer already stores.
The new type re-types an existing stored fact; it does not create a
fact the evidence does not support. If MacBook disagrees with this
reading, Option B below is the fallback — the rest of the design
(node attributes, edges, provenance, caps) is unchanged in either
case, except the type name and the writer/backfill work, which Option B
drops.

### 2.3 Rejected alternative B — attributes on the RESOURCE node

Keep `type: "RESOURCE"`, add an `attributes` block with the record
fields for kind `"service"` in the three payload/collection loops.
Cost: projection-only, no writer change, no migration, no backfill.
Rejected because: it leaves the page kind-filtering RESOURCE nodes;
it cannot distinguish a launchd service from a TCP listener at the
type level (both are kind `"service"`, §2.4); and it forecloses the
future identity edges in §2.1. Keep as the fallback if the backfill
migration (§8) is judged too risky — the attributes, provenance and
caps in this design transfer verbatim, and the file list shrinks to
`security_graph.py` + `workspace_graph.py` + tests.

### 2.4 Rejected alternative C — dual projection

Project the same stored resource as BOTH a RESOURCE node (keeping the
existing COLLECTED_FROM edge resolving) AND a SERVICE_IDENTITY node.
Rejected: one stored resource would yield two nodes, breaking the
coverage reconciliation (the `duplicate_node_records` counter is for
payload duplicates, F6 — a second node from one record is a new kind
of duplication with no counter), double-charging the byte budget for
one fact, and leaving the old RESOURCE-typed edge attached to a node
the page is told to ignore. One stored resource, one node, one type.

### 2.5 The discriminator — service identity vs TCP listener

Kind `"service"` is shared by two collectors, and the design must not
confuse them:

| Collector | Resource kind | External id | Details |
|---|---|---|---|
| `mac_service_identity` | `"service"` | `mac-collector/<label>` (label matches `[A-Za-z0-9][A-Za-z0-9._-]*`, no `/`) | `label`, `program`, `program_inferred`, `state`, `type`, `path`, `domain`, `username`, `group` |
| `mac_listeners` | `"service"` | `mac-collector/tcp/<endpoint>` | `address`, `port`, `protocol`, `binding`, `scope`, `evidence_source` |

(`adapters.py:1069-1071` vs `:1125-1130`.) The projection rule is by
**id shape**: kind `"service"` AND external id `mac-collector/<label>`
with no second `/` → SERVICE_IDENTITY; kind `"service"` with
`mac-collector/tcp/…` → stays RESOURCE. The writer rule is by
**data-source kind** (§4): Step 2a emits the new source type when the
run's source kind is `mac_service_identity`. The two rules agree
because each collector's id construction is fixed; a test must pin the
agreement with a fixture holding both a service identity and a listener
(§9). Do NOT branch the projection on the presence of `program` in
`properties` — properties are untyped, and the id is the identity.

## 3. Node shape

**Canonical id.** The same string as the stored resource id:
`local://service/mac-collector/<label>`, built by the existing
`canonical_resource_id` (`relationships.py:136-173`). The type, not
the id, is what changes: the node key is
`("SERVICE_IDENTITY", "local://service/mac-collector/<label>")`.
Rationale: the id is already unique (the payload validator enforces
unique resource ids, `schemas.py:132-145`; the collector rejects a
duplicate label), already length-bounded (label ≤ 256 → id ≈ 280
chars, far under `MAX_ID_LENGTH` 2048), and already the string every
existing row and row-lookup uses. A second id scheme
(`local://service_identity/…`) would break the "node id = stored id"
invariant the graph relies on (`source_record_id` is the raw payload
id; for RESOURCE they coincide) and would need a translation in
`_collected_nodes`, `_snapshot_nodes`, `_resolve_endpoint` and the
backfill. The entity-scope canonicalizer accepts the id for the new
type by the rule: `SERVICE_IDENTITY` ids must start with
`local://service/mac-collector/` and carry no second `/` after the
prefix (§2.5); anything else is `RelationshipError`, never guessed. The enforcement point is a new `SERVICE_IDENTITY` branch in `canonical_id` (`relationships.py:201-228`) — added to §9 by Finding 2. Without it, `canonical_id` falls through to its verbatim tail (`return str(entity_id or "").strip()`) for any unlisted type, so an entity-scope request for a garbage SERVICE_IDENTITY id would return an empty graph (entity state `unknown`) instead of a 422.

**Node fields** (inventory scope builds from the payload resource;
workspace scope from the `CollectedResource` row / snapshot payload —
same values):

| Field | Source | Treatment |
|---|---|---|
| `type` | — | `"SERVICE_IDENTITY"` |
| `id` | canonical id | `_redacted_id` (F2: every id through `redact_text`) |
| `kind` | — | `"service_identity"` (the node kind string; cf. `"principal"`, `"contract"`) |
| `label` | record `label` | `_label` (redacted, ≤ 1024, else `None`) |
| `source_record_id` | raw payload id `local://service/mac-collector/<label>` | `_redacted_id` |
| `attributes.program` | record `program` | `_label` |
| `attributes.program_inferred` | record `program_inferred` | boolean, verbatim |
| `attributes.state` | record `state` | `_label` |
| `attributes.type` | record `type` (LaunchDaemon / LaunchAgent) | `_label` |
| `attributes.path` | record `path` (plist, or the `(submitted by …)` marker) | `_label` |
| `attributes.domain` | record `domain` (always `"system"` — the parser rejects anything else) | `_label` |
| `attributes.username` | record `username` | `_label`; **absent when the record omits it — never defaulted to root** (collector rule, `mac_service_identity.py:1-35`) |
| `attributes.group` | record `group` | `_label`; absent when omitted, same rule |

**Deliberately NOT projected.** Environment blocks (all three — they
can carry secrets; dropped by the collector's depth-skip and never
leaving the collector); `arguments` beyond the first item; `pid`,
`runs`, `last exit code`, sockets, memory/scheduling bookkeeping
blocks (all dropped at the collector,
`mac_service_identity.py:1-35`). The projection must not re-add any of
these from anywhere — there is nowhere to re-add them from: the
payload's `properties` hold only the kept record dict. A future
collector change that kept a new field does NOT surface it here until
this design's table is amended.

**Duplicate handling (F6).** Payload duplicates of the same canonical
id count in `duplicate_node_records` and collapse last-wins, exactly as
RESOURCE nodes do (`security_graph.py:492`). The `source_record_id`
is the raw id of the record whose label survived.

**Redaction.** Every surfaced string goes through `_label` /
`_redacted_id` (F2). A fake token in a label or username redacts to
`"[redacted]"` like every other id; a redaction collision raises
`GraphLimitError` → 422, no partial graph (the existing `_add_node`
rule). Over-long values surface as `None` via `_label`, never
truncated mid-secret.

## 4. Edges — exactly one, and the ones refused

**The one edge the stored evidence supports:**

```
SERVICE_IDENTITY —COLLECTED_FROM→ DATA_SOURCE
  producer: collection_persistence
  evidence_kind: collection_run
  evidence_id: <the promoting run id>
  producer_ref: <the promoting run id>
  stale_after_seconds: <none — lifecycle only, §6>
```

**Writer change (the only writer change).** Step 2a
(`service.py:757-768`) currently emits `source_type: "RESOURCE"` for
every observed resource. It must emit `source_type:
"SERVICE_IDENTITY"` for the resources of a run whose data-source kind
is `mac_service_identity` — keyed on the **source kind**, not the
resource kind (§2.5: the listener collision). The `known_resource_ids`
set passed to `write_relationships` is unchanged (the canonical id
strings are the same). No other writer call site changes: the payload
declares no relationships for services (the adapter attaches none —
"no user resource in this inventory to point at",
`adapters.py:1064-1067`), so the D2 promotion path is untouched.

**Writer validation (already correct once the type exists).**
`write_relationships` rejects unknown entity types, unknown rel types,
triples outside `ALLOWED_TRIPLES`, unresolvable endpoints and
self-edges (`relationships.py:390-414`). Adding `SERVICE_IDENTITY` to
`ENTITY_TYPES` and the one triple to `ALLOWED_TRIPLES` is what admits
the edge; nothing else in the validator changes. Endpoint resolution
for the new type is one branch in `_resolve_endpoint`
(`relationships.py:279-319`): resolve exactly like a RESOURCE, via
`_resolve_resource(db, entity_id, known_resource_ids)` — the same
canonical id string against the same `CollectedResource` row
(kind `"service"`). The implementer verifies `_resolve_resource`
accepts it; it must, since the RESOURCE path already passes the
identical string.

**Edges refused (state them so no implementer adds them):**

- **To PRINCIPAL (no `RUNS_AS`, no new rel type).** The local account
  is a name string, not an IAM principal; `canonical_principal_id`
  rejects non-ARNs, and no stored mapping from a local account to an
  ARN exists. Inventing one would fabricate an identity link. The
  username/group stay node attributes (§3).
- **To a RESOURCE for the program or plist path.** The program is a
  path string, not a stored resource; no `local_file` row exists for
  the binary, and the writer rejects unresolvable endpoints. No
  `DEPENDS_ON`, no `CONTAINS`, no `EXECUTES` (no such rel type).
- **From INVENTORY (`EVIDENCES`).** The inventory link is via the
  payload (the node is built from it), not an edge. No writer writes
  it; do not add one.
- **Between service identities.** No stored evidence relates two
  services to each other. None.

## 5. Provenance — the F-B rule, applied to the new leg

The node itself carries no provenance — nodes never do; provenance
lives on edges (`_edge_record`, `security_graph.py:374-394`). The
COLLECTED_FROM leg classifies through the **existing** classifiers,
unchanged:

| Case | Inventory scope (`classify_provenance`) | Workspace scope (`_classifications`) |
|---|---|---|
| Live `mac_service_identity` run (the normal case) | `observed` — run source kind is a live collector kind, not in `FILE_IMPORT_KINDS` | `observed` — the `collection_persistence` + `collection_run` branch (`workspace_graph.py:210-212`) |
| File-import run (kind `cloud_import` / `sbom_import`) | `imported_declaration` | `imported_declaration` — same branch |
| Promoting run/source link gone | `unknown` — `run_source_kind is None` (`security_graph.py:186-187`) | `unknown` (`workspace_graph.py:216`) |

In practice the leg is always `observed`: it is written only by a live
collection run (Step 2a), never by an import. The
`imported_declaration` row of the table exists so the classifiers stay
total, not because the leg can carry it today.

**Deletion cases — state them separately, because they differ:**

- **Data source deleted.** The leg's target DATA_SOURCE node is gone,
  so the leg drops as `unresolved` in **both** scopes (inventory:
  `_ensure_node` returns `None` for the missing backing row;
  workspace: the backing row is missing) and the coverage counters
  record it (`unresolved_relationships` in I, `unresolved_relationships`
  + `missing_evidence_relationships` in W — the §3.10 deletion
  behaviour). The SERVICE_IDENTITY node **survives** — it is built
  from the payload / `CollectedResource` row, which the deletion does
  not remove — and projects with no edges. The page must render it as
  "no data source in this graph", never as unobserved and never as
  deleted. The entity scope lists the missing leg in `unknown[]` via
  the `_IMPLIED_NEIGHBOURS` entry (§7).
- **Run deleted (no code path today).** If a run row were ever deleted
  while the source survived, the leg would still project (its
  endpoints exist) with classification `unknown` in both scopes — the
  F-B rule. No implementation work follows from this today; the rule
  covers it if a run-deletion path is ever added.
- **File-imported service resource (payload only, no run, no edge).**
  A payload may declare a kind-`"service"` resource with a
  launchd-label id (imports accept any `Resource.type`). The node
  projects with no edges. Its origin is visible in the response's
  `inventory.origin` (`"import"` vs `"collection"`); the page must not
  call it "observed". The node itself is an imported declaration by
  construction, but no provenance class is written onto it — nodes
  carry none, and the `assumption` class stays unpopulated.

**F-B test bar for this increment.** The close-out test
(`test_v4_security_graph_workspace.py:100-140`) deletes the source and
asserts the *surviving promotion edges* classify `unknown` in both
scopes. That test does not cover the COLLECTED_FROM leg (its target is
gone, so it drops rather than reclassifying). The increment's test must
assert the leg's own behaviour: `observed` in both scopes before
deletion; leg dropped as unresolved in both scopes after deletion, node
surviving in both; identical edge-id sets across scopes at each step
(§9).

## 6. Freshness, caps and bounds

**Freshness.** The COLLECTED_FROM leg carries no TTL
(`stale_after_seconds` is `None` — Step 2a does not pass one), so
`edge_freshness` (`relationships.py:229-238`) returns `"fresh"` unless
the row is `superseded` / `invalidated`, exactly like every other
COLLECTED_FROM leg. Do NOT invent a TTL for this leg alone: the TTLs
exist only for CONTAINS and AFFECTS (604800 s,
`relationships.py:106-109`). The observation's age is visible where it
belongs — the inventory's `collected_at` and the run's status — and
the page follow-up must show `collected_at` next to the service's
`state` (§7, §10), because `state: "running"` is a point-in-time
observation, not a live claim.

**Caps (unchanged numbers, new items charged to them).**
`MAX_NODES` 2000, `MAX_EDGES` 4000, `MAX_BACKING_ROWS` 4000,
`MAX_RESPONSE_BYTES` 2 MiB, `MAX_ID_LENGTH` 2048, `MAX_LABEL_LENGTH`
1024 (`security_graph.py:33-39`). The collector bounds one run to
512 services (`MAX_SERVICES`, `mac_service_identity.py:48`), and one
inventory has one promoting run, so one inventory contributes at most
512 SERVICE_IDENTITY nodes. The existing gates cover them: the
`resource_count > MAX_NODES` pre-check and the post-load
`len(resources) + len(principals) > MAX_NODES` check both count the
service resources (they are payload resources), and the F1 byte budget
charges each new node and edge at its exact serialized bytes
(`_charge`, `security_graph.py:459-465`) — a 512-service inventory
with max-size labels trips the budget exactly as 512 max-size RESOURCE
nodes would today. No cap changes. The workspace scope's
`MAX_SNAPSHOT_CHARS` 4 MiB (`workspace_graph.py:19`) is unchanged;
service payloads are small (≤ 512 records × ~1 KB).

## 7. Scope behaviour

**Inventory scope** (`inventory_security_graph`,
`security_graph.py:420-687`):

- The payload loop branches on the §2.5 predicate: kind `"service"`
  with a launchd-label id → `("SERVICE_IDENTITY", identity)` node
  with the §3 attributes; every other resource → RESOURCE as today.
  The `duplicate_node_records` / `unprojectable` counting is
  unchanged.
- `_ensure_node`: add SERVICE_IDENTITY to the early return with
  RESOURCE/PRINCIPAL — a SERVICE_IDENTITY endpoint not built from the
  payload is `unresolved` by design (there is no backing query for
  it; the node comes only from the payload, like RESOURCE/PRINCIPAL).
  No `_cross_domain_node` branch is needed.
- No new backing query: the COLLECTED_FROM leg's DATA_SOURCE endpoint
  already has one (F-A fix). The evidence kinds already include
  `collection_run`. No change to `_attributed_evidence`.
- `run_source_kind` resolution is unchanged (one lookup per call).
- `COVERAGE_NOTES`: "All 13 node types project in this scope" →
  "All 14 node types project in this scope". `SCHEMA_VERSION` 6 → 7 (§8: the response shape changes — a new node type plus an
`attributes` object on it). The original draft claimed no consumer pins
the version; that is false (Finding 1, Addendum 330). Two strict
consumers fail closed on a version mismatch and must be updated in the
same increment (§9): the Exposure page
(`SUPPORTED_SCHEMA_VERSION = 6`, `ExposureManagement.tsx:219`, strict
check at :345-346) and the P3 correlator (`SUPPORTED_SCHEMA_VERSION =
6`, `backend/app/exposure.py:108`, strict check at :280-283). Readers
that filter by type are unaffected, but strict-version readers are not —
so the bump is coordinated, not transparent. The unlanded Identity page
does NOT pin the version (it only displays `graph.schema_version`,
`IdentitySecurity.tsx:560`, type `number` at :92), so it needs no
change for the bump.

**Workspace scope** (`workspace_graph.py`):

- `_snapshot_nodes` (`:100-125`): same branch as the inventory loop —
  kind `"service"` with a launchd-label id → SERVICE_IDENTITY node
  (attributes from the payload resource's `properties`).
- `_collected_nodes` (`:130-150`): same branch, resolving via the
  `CollectedResource` row; the select gains the `details` column for
  kind-`"service"` rows only (the record fields live in `details` —
  see §3). The module's "scalar fields only" rule stands: only the
  kept scalar fields are surfaced, never raw `details`, and every
  surfaced string passes through `_label`.
- `_classifications` (`:191-218`): **no change** — the
  `collection_persistence` + `collection_run` branch already returns
  `observed` / `imported_declaration` / `unknown` for this leg.
- `project()` coverage: `nodes_by_type` gains a `SERVICE_IDENTITY`
  entry automatically (it counts node keys). No counter shape changes.
- No `_NODE_QUERIES` entry: SERVICE_IDENTITY nodes come from snapshot
  / collected rows, not a backing table — same as RESOURCE/PRINCIPAL.

**Entity scope** (`entity_security_graph`,
`workspace_graph.py:290-358`):

- Admission is automatic once the type is in `ENTITY_TYPES`: the type check is `entity_type not in ENTITY_TYPES` and canonicalization is `canonical_id` (§3 rule, enforced by the new `SERVICE_IDENTITY` branch — Finding 2); the route (`main.py:2043-2055`) already maps `RelationshipError` to an error response. No route change.
- `_IMPLIED_NEIGHBOURS` (`relationships.py:763-789`): add one entry
  under `SERVICE_IDENTITY` —
  `("DATA_SOURCE", "COLLECTED_FROM", "service identity -> data source",
  "COLLECTED_FROM edge from this service identity to its data source")`.
  A service identity with no COLLECTED_FROM leg (source deleted, or
  file import) lists it in `unknown[]` with the honest reason and
  `would_need`.
- **Do NOT add the reverse entry under `DATA_SOURCE`.** The static
  table cannot condition on the source kind, so a `DATA_SOURCE →
  SERVICE_IDENTITY` implied leg would list a missing service-identity
  leg on every data source in the workspace — including cloud imports
  that never had services. The leg is still discoverable from the
  SERVICE_IDENTITY root, and any existing SERVICE_IDENTITY neighbour
  still appears in the DATA_SOURCE view's `neighbours` set. Record
  this omission as deliberate (§11, Q1).
- Affected buckets: `_bucket_for` returns `None` for SERVICE_IDENTITY
  (it is not a component, scan, release, workload, contract or
  analysis). A service identity appears as a neighbour, never in
  `affected`. It is **not** a workload: `WORKLOAD_KINDS`
  (`workspace_graph.py:20`) is `ec2_instance` / `ebs_volume` /
  `container` only, and this design does not extend it — a service
  identity must not change the Exposure page's release→workload math.
  The `is_release` / `release_has_workload` logic is untouched (it
  applies to RESOURCE roots only).

## 8. Migration 0024 — the DDL gate and the backfill

**The DDL gate (verified, not assumed).** `DomainRelationship` carries
CHECK constraints enumerating exactly the 13 types
(`database.py:549-575`): `ck_domain_relationship_source_type`,
`ck_domain_relationship_target_type`. The audit (§3.11) could not
verify these from its base; this design verified them by direct read.
Adding the type therefore **requires a migration** — the type cannot
land by code change alone, or the writer's first SERVICE_IDENTITY edge
fails the CHECK on both dialects. The rel-type CHECK already contains
`COLLECTED_FROM`, the producer CHECK already contains
`collection_persistence`, and the evidence-kind CHECK already contains
`collection_run` — no other constraint changes.

**Migration 0024 (one migration, two parts):**

1. **Widen both CHECKs** to the 14 types (drop + recreate, in the
   migration's own dialect branches — follow the 0023 migration's
   pattern for SQLite vs PostgreSQL).
2. **Backfill: re-type the stored COLLECTED_FROM rows for service
   identities.** `UPDATE domain_relationships SET source_type =
   'SERVICE_IDENTITY' WHERE source_type = 'RESOURCE' AND rel_type =
   'COLLECTED_FROM' AND source_id LIKE
   'local://service/mac-collector/%' AND source_id NOT LIKE
   'local://service/mac-collector/%/%'` — the second LIKE excludes the
   listener ids (`mac-collector/tcp/…`, §2.5). This is an UPDATE of the
   existing rows, not an insert: the unique key
   (`uq_domain_relationship`) includes `source_type`, so inserting new
   rows would duplicate the leg. Verification query in the migration
   test: the same predicate joined to `CollectionRun` +
   `DataSource` on the edge's evidence run must agree (every row the
   LIKE predicate re-types has an evidence run whose source kind is
   `mac_service_identity`, and vice versa).

**Why the backfill is not optional.** Without it, every already-stored
service COLLECTED_FROM row keeps `source_type = 'RESOURCE'` while the
projection builds a SERVICE_IDENTITY node for the same id: the old
edge's source endpoint no longer exists, so the edge counts
`unresolved` and drops from every projection — and a re-collection
would write a second, SERVICE_IDENTITY-typed row for the same service,
leaving the stale RESOURCE row active forever (the upsert key includes
`source_type`, so the new write does not supersede the old row).
**Downgrade:** refuse once a SERVICE_IDENTITY edge exists (mirror the
0023 precedent: the evidence-sources test refuses a downgrade once an
EVIDENCE_SOURCE edge exists). Downgrade otherwise restores the 13-type
CHECKs.

**Other writer-adjacent code the implementer must touch or verify:**

- `supersede_edges_for_resource` (`relationships.py:714-731`): its
  filter matches only `source_type = 'RESOURCE' OR target_type =
  'RESOURCE'`. A SERVICE_IDENTITY-typed edge would NOT be superseded
  when its service is removed from a later collection. **Required
  change:** add `SERVICE_IDENTITY` to the type filter. (The
  data-source-deletion sweep, `service.py:246-277`, needs no change:
  the COLLECTED_FROM leg is caught by its target clause — target type
  DATA_SOURCE, target id = the deleted source — not the resource
  clause. Verify this in the deletion test, §9.)
- `database.py`: the CHECK strings change only via the migration, never
  by hand-editing the model — the model and the migration must agree,
  or a fresh `create_all` database and a migrated database diverge.
- `main.py`: no change (§7).

## 9. File list (implementation increment)

| File | Change |
|---|---|
| `backend/app/relationships.py` | `ENTITY_TYPES` + SERVICE_IDENTITY; `ALLOWED_TRIPLES` + `(SERVICE_IDENTITY, COLLECTED_FROM, DATA_SOURCE)`; `_resolve_endpoint` branch (resolve like RESOURCE); `supersede_edges_for_resource` type filter + SERVICE_IDENTITY; `_IMPLIED_NEIGHBOURS` entry under SERVICE_IDENTITY; `canonical_id` branch enforcing the §3 id-shape rule (Finding 2) |
| `backend/app/security_graph.py` | `SCHEMA_VERSION` 6 → 7; `_NODE_TYPES` + SERVICE_IDENTITY; payload loop branch (§2.5 predicate) building the §3 node; `_ensure_node` early return + SERVICE_IDENTITY; `COVERAGE_NOTES` "13" → "14" |
| `backend/app/workspace_graph.py` | `_snapshot_nodes` branch; `_collected_nodes` branch + `details` select for kind `"service"`; `_classifications` — no change, verify |
| `backend/app/database.py` | CHECK strings widened to 14 types (via migration 0024 only — model and migration must agree) |
| `backend/migrations/0024_*.py` | Widen both type CHECKs (dialect branches); backfill UPDATE (§8); downgrade refuses once a SERVICE_IDENTITY edge exists |
| `backend/app/data_collection/service.py` | Step 2a: `source_type` SERVICE_IDENTITY when the run's source kind is `mac_service_identity`; deletion sweep — verify, no change expected |
| `backend/app/main.py` | No change |
| `frontend/src/ExposureManagement.tsx` (Mac, landed 1691755) | `SUPPORTED_SCHEMA_VERSION` 6 → 7 (Finding 1). The strict check at :345-346 fails the derivation on any other version, so the page breaks on a schema-7 response until this is bumped in the same increment |
| `backend/app/exposure.py` (Mac, P3 correlator, landed ee71457) | `SUPPORTED_SCHEMA_VERSION` 6 → 7 (Finding 1). Strict check at :280-283 rejects a schema-7 graph; the output envelope at :761 writes the constant, so it follows automatically once the constant is bumped |
| `frontend/src/*` | None in this increment (page follow-up separate, §10) |
| `backend/tests/test_v4_security_graph.py` | Inventory-scope tests (§10); the eight `assert graph["schema_version"] == 6` assertions (:342, :537, :640, :694, :763, :790, :811, :827) become `== 7` (Finding 1 — Addendum 330 said four; the Mac file carries eight, verified by grep) |
| `backend/tests/test_v4_security_graph_workspace.py` | Workspace-scope tests (§10) |
| `backend/tests/test_v4_security_graph_entity.py` | Entity-scope tests (§10); add the garbage-id → 422 test (Finding 2) |
| `backend/tests/test_mac_service_identity.py` | Unchanged (collector already green, 33 passed; the vacuous token assertion, C-3 in the 2026-12-07 security review, is a separate fix, not this increment) |
| `backend/tests/test_v4_graph_migrations.py` (or the 0023 test's file) | Migration 0024 round-trip test (§10) |
| `backend/tests/test_exposure.py` (P3 correlator tests) | Schema-bump updates (Finding 1): fixture `"schema_version": 6` at :101 → 7; assertions at :145, :152, :448 → 7. `test_wrong_schema_version_rejected` (:320-322, sets 5) is unaffected |
| `backend/tests/test_cut_sets.py` (P3 slice 3 tests) | Schema-bump update (Finding 1): fixture `"schema_version": 6` at :64 → 7 |
| `backend/tests/test_relationships.py` (writer tests) | Writer tests (§10) |

Out of scope for this increment (separate follow-ups, §10): the
Identity page derivation extension; principal policy attributes (P7
item 2); any new rel type; any change to `WORKLOAD_KINDS`, the
Exposure page, or the impact route.

## 10. Test list

**Writer tests** (`test_relationships.py` or the Step 2a test file):

- Step 2a emits `SERVICE_IDENTITY —COLLECTED_FROM→ DATA_SOURCE`
  for a `mac_service_identity` run and `RESOURCE —COLLECTED_FROM→
  DATA_SOURCE` for a `mac_listeners` run, in the same fixture DB.
- Writer rejects a SERVICE_IDENTITY edge whose endpoint does not
  resolve (unknown service id) with `RelationshipError`.
- Writer rejects a SERVICE_IDENTITY edge with any rel type other than
  COLLECTED_FROM (triple not allowed).
- `supersede_edges_for_resource` supersedes the SERVICE_IDENTITY leg
  when its service is removed from a later collection.
- Data-source deletion supersedes the leg via the target clause
  (assert the leg's status is `superseded` with reason
  `data_source_removed`, and the inventory stays readable).

**Migration test** (mirror the 0023 evidence-sources test,
`test_v4_graph_evidence_sources.py:36-85`):

- Upgrade 0023 → 0024 and downgrade 0024 → 0023 round-trip on SQLite
  with existing rows intact.
- Backfill: a fixture DB with pre-migration service-identity and
  listener COLLECTED_FROM rows re-types exactly the former (assert by
  counting rows per source type before/after, and by the run-kind
  join agreement query, §8).
- Downgrade refused once a SERVICE_IDENTITY edge exists.

**Inventory-scope tests** (`test_v4_security_graph.py`):

- Chain pins in inventory scope: seed a `mac_service_identity`
  source, collect, assert the response has a SERVICE_IDENTITY node
  with the §3 attributes exact (label, program, program_inferred,
  state, type, path, domain, username, group) and a COLLECTED_FROM
  edge to the DATA_SOURCE node, provenance `observed`, freshness
  `fresh`.
- Listener stays RESOURCE: the same fixture with a `mac_listeners`
  source asserts the listener projects as a RESOURCE node (kind
  `"service"`) with its own COLLECTED_FROM leg — the §2.5 agreement
  test.
- File-imported service: a payload declaring a kind-`"service"`
  resource with a launchd-label id projects a SERVICE_IDENTITY node
  with no edges; `inventory.origin` is `"import"`.
- Source deletion: before deletion the leg is `observed` in inventory
  scope; after deletion the leg drops as unresolved, the node
  survives with no edges, and the coverage reconciliation holds.
- Redaction: a fake token in a label/username redacts; a redaction
  collision raises 422 with no partial graph.
- Caps: a 512-service inventory projects; the node/byte gates still
  trip on an over-cap fixture (existing gate tests, extended with a
  service-heavy payload).

**Workspace-scope tests**
(`test_v4_security_graph_workspace.py`):

- Same chain via `CollectedResource` rows; `nodes_by_type` counts
  SERVICE_IDENTITY; coverage reconciliation holds
  (`stored = projected + missing_evidence + unresolved`).
- F-B agreement for the leg: `observed` in both scopes before
  deletion; leg dropped as unresolved in both scopes after deletion;
  identical edge-id sets across scopes at each step.
- A service removed from a later collection supersedes its leg
  (status `superseded`, freshness `superseded`, still projected as
  history).

**Entity-scope tests** (`test_v4_security_graph_entity.py`):

- SERVICE_IDENTITY root resolves; its COLLECTED_FROM neighbour lists
  the DATA_SOURCE; `affected` buckets are all empty for it.
- Missing leg: after source deletion the entity view lists
  `service identity -> data source` in `unknown[]` with the honest
  reason and `would_need`.
- DATA_SOURCE root does NOT list a service-identity unknown leg
  (deliberate omission, §7) — pinned so a future implementer does not
  "fix" it silently.
- Role matrix: reviewer + collaborator read 200 (mirror the F-H
  tests).
- Finding 2: an entity-scope request for a SERVICE_IDENTITY id that
  violates the §3 shape (e.g. `not-an-id`, or a `mac-collector/tcp/…`
  listener id) returns 422 via the `canonical_id` branch; a valid
  launchd-label id resolves.

**Schema-bump updates (Finding 1).** The increment bumps the
schema version in four places, atomically: `SCHEMA_VERSION` 6 → 7 in
`security_graph.py`; `SUPPORTED_SCHEMA_VERSION` 6 → 7 in
`ExposureManagement.tsx` and in `exposure.py`; and the test pins in
§9 (eight graph assertions, three P3 correlator assertions, two P3
fixtures). A test run against a mixed-version tree (e.g. backend at 7
with the page still at 6) must fail loudly — that is the strict checks
working as designed, not a regression.

**Acceptance bar for the increment (F-A-style).** The type projects in
I, W and E; the chain SERVICE_IDENTITY —COLLECTED_FROM→ DATA_SOURCE
is pinned in inventory scope; both scopes agree on the leg's
provenance (`observed` before deletion, dropped-as-unresolved after,
identical edge-id sets); the backfill is verified (zero pre-migration
RESOURCE —COLLECTED_FROM→ rows for service-identity ids remain; zero
unresolved edges attributable to the re-type in a seeded DB); migration
0024 round-trips and refuses its downgrade once the type exists; the
full graph test files are green; no other scope's counts change on a
fixture without services (regression guard for the 13 existing types).

## 11. What stays UNKNOWN (the graph must not claim these)

- **Permissions, policies, trust.** The collector never observes
  them, and the PRINCIPAL policy attributes (identity_policies,
  permissions_boundary, trust_policy, session_policies — P7 item 2)
  are a separate increment, not this one. A service identity has no
  permissions to display; the page must not infer any from the account
  name.
- **Whether the service is running now.** `state` is the state at
  `collected_at`. The page shows it only next to the collection time.
- **The IAM principal behind a local account.** `username`/`group`
  are name strings launchd reported; they are never resolved to ids
  (collector rule) and never mapped to ARNs. There is no
  SERVICE_IDENTITY → PRINCIPAL edge and no `RUNS_AS` rel type.
- **The program binary's provenance.** `program` is a path string.
  The graph knows nothing about the binary at that path — no hash, no
  signer, no resource node for it.
- **Anything about other machines.** One Mac, system domain only.
- **Environment contents.** Dropped at the collector by design;
  unrecoverable, and the graph must never ask for them back.
- **The service's future.** No liveness claim, no "guaranteed
  eventual recovery" style language: the node is an observation, not a
  promise.

## 12. Page follow-up (separate P7 increment, not this one)

When this increment lands, the Identity page gains a second finding
kind — one per SERVICE_IDENTITY node: label, account
(`username`/`group`, or "no named account" when omitted), program (+
"inferred from arguments" when `program_inferred` is true), state with
`collected_at`, and its COLLECTED_FROM leg (data source name, provenance
`observed`). A service identity with no COLLECTED_FROM leg is still
listed, like the auditor principal today ("No data source in this
graph", worst freshness `unknown`, 0 evidence edges). The page's
derivation functions are exported pure functions, so this is a
derivation extension, not a UI rework; the page's graph types (which
belong in `types.ts` when the page lands) gain the SERVICE_IDENTITY
node shape. The Exposure page needs no change: no finding derives from
a COLLECTED_FROM leg, and a new node type it does not consume is
ignored by its derivation (confirm in the page follow-up's
verification, do not assume it).

## 13. Open questions — ruled (Addendum 330, 2026-12-07)

All seven questions below were ruled by MacBook in Addendum 330 (PASS).
The question text is kept for traceability; the ruling is the design.

1. **DATA_SOURCE-root implied leg: omit (recommended), or add?**
   **Ruled: omit.** The design's recommendation stands — no
   `DATA_SOURCE → SERVICE_IDENTITY` entry in `_IMPLIED_NEIGHBOURS`.
   The leg is discoverable from the SERVICE_IDENTITY root, and the
   static table cannot condition on the source kind.
2. **Schema version: is 6 → 7 the right bump?** **Ruled: yes.** The
   bump is right, with the Finding 1 correction: it is coordinated,
   not transparent — the Exposure page and the P3 correlator must be
   updated in the same increment (§9), and no consumer may pin
   `schema_version == 6` after it.
3. **Migration shape: one migration 0024 (CHECK widening + backfill),
   or two?** **Ruled: one migration.** CHECK widening plus backfill
   together in 0024, so a partially-migrated database can never hold
   SERVICE_IDENTITY rows the CHECKs reject (or vice versa).
4. **Type name: SERVICE_IDENTITY, or LOCAL_SERVICE_IDENTITY?**
   **Ruled: SERVICE_IDENTITY.** The name stays as designed.
5. **Does this design satisfy the audit §2.2 "no invented types" rule?**
   **Ruled: yes.** The §2.2 argument (re-typing a stored,
   writer-validated resource kind) satisfies the rule. No fallback to
   Option B.
6. **`program_inferred`: show it, or hide it?** **Ruled: show it,
   labelled as inferred.** The page renders "program inferred from
   arguments" — never presenting an inferred program as observed.
7. **Backfill scope check.** **Ruled: correct and complete.** MacBook
   tested the backfill in SQLite: it re-types exactly the service ids
   and excludes exactly the listener ids.

YAYAYAY
