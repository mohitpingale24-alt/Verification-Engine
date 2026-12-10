# P1 close-out audit — CloudSentinel-X 4.0 unified security graph

**Date:** 2026-12-07 ~12:00 IST. **Auditor:** Red Panda (read-only; no code changed).
**Branch:** `codex/cloudsentinel-v4`, reported commit `17524095ef3b580ab51f20e5f93dc3dedcdbf242`
(reported by Mohit 2026-12-07 ~11:39 IST; **not independently verified by Max**),
migration head 0023, graph schema 6.
**Work dir:** `~/workspace/v4-work/p1-closeout-audit/` (this file only).

## Verdict: NOT COMPLETELY INTEGRATED

P1 is substantially integrated and the three graph scopes are real, tested
projections — but **not completely integrated against the plan**.
Three items fail the close-out bar (F-A, F-B, F-C), two are partial
(F-G, F-H), and several deferred decisions are still undecided (F-J).
Everything else checked passes.

| # | Item | Verdict |
|---|---|---|
| F-A | Inventory scope projects DATA_SOURCE + EVIDENCE_REVIEW | **FAIL** — never project in inventory scope |
| F-B | Provenance classification agrees across scopes | **FAIL** — workspace returns `unknown` where inventory returns `imported_declaration` for the same edge |
| F-C | Increment 6 attribution (plan option (a)) | **PARTIAL** — digest + response-level binding only; no per-edge `reattributed` flag |
| F-D | Response documentation matches the code | **FAIL (Low)** — COVERAGE_NOTES + a code comment state evidence-monitor legs are not projected; they are |
| F-G | One database snapshot per request | **PARTIAL** — not established by the audited code (dialect-dependent) |
| F-H | Authorization of the workspace + entity routes | **PARTIAL** — route code not in the audit base; role matrix untested |
| F-J | Deferred Increment 0 items decided | **OPEN** — `principal_count` column never added; writer-side ARN validation unverified |
| — | Everything in §§3–5 unless listed above | **PASS** |

## 1. Base files and method

### 1.1 Base files (read in full; md5 verified at audit time)

| File | Lines | md5 |
|---|---|---|
| `~/workspace/v4-work/mac-current/security_graph.py` | 626 | `595d53bcfb5bd8be80d6128fbfd6480d` |
| `~/workspace/v4-work/mac-current/workspace_graph.py` | 358 | `3cde9ad0114683f13226199d906dc87d` |
| `~/workspace/v4-work/mac-current/relationships.py` | 916 | `09543f7102b427ed8ac81cee01377b4d` |
| `~/workspace/v4-work/mac-current/test_v4_security_graph.py` | 843 | `d82f6b125822239f79da1c36d68d4f08` |
| `~/workspace/v4-work/mac-current/test_v4_security_graph_workspace.py` | 111 | `52c1329cf9b1fedb8d5096d2e407c9f4` |
| `~/workspace/v4-work/mac-current/test_v4_security_graph_entity.py` | 126 | `928de3da67f5ff8d43553d8bd15eb9ab` |
| `~/workspace/v4-work/mac-current/test_v4_graph_evidence_sources.py` | 86 | `59f4a609b4850c1e19b5bcbc5df202dd` |
| `~/workspace/v4-work/p1-continuation-plan.md` | 833 | `55f4bbb9d747a0adc9a606d42f5e8f58` |
| `~/workspace/v4-work/register.md` | 71 | `2a8e704992bff2ecb7e0533f98081aa3` |
| `~/uploads/2AF723CC-BDEA-485E-AA86-2551F86D49F7/cloudsentinel-v4-implementation.md` | 158 | `3e2ce4512e8b571318f562f23b1adae9` |

The plan is the close-out bar: its §2 schema (12 node types + EvidenceSource,
15 rel types, 5 provenance classes, freshness rules, limits) and its §3
increments 0–6 with their stated tests, plus the task's 13 functional kinds.
The Mac register (GPT Agent's, current as of 11:41 IST) is treated as a
**claim**, not as evidence — every claim used here was checked against the
code or the tests in the base files.

### 1.2 What was NOT in the base — scope limits of this audit

- **`backend/app/main.py` is not in the base.** The three route handlers
  (`GET /api/v4/inventories/{id}/security-graph`,
  `GET /api/v4/security-graph`, `GET /api/v4/graph/{type}/{id}`), their
  auth decorators, query-param defaults and validation, and the 404/422
  mapping live only on the Mac. Route-level behaviour in this audit is
  evidenced **only by the tests** (which call the routes) and by the Mac
  register — not by code I read. The VM copy `dev-v4/backend/app/main.py`
  has only the inventory route (line 1998); the workspace/entity routes
  do not exist there, so it cannot corroborate them.
- **`backend/app/database.py`, the migration files, `schemas.py`, the
  writer call sites (`service.py`, `worker.py`, `main.py` producers) and
  the P2 collector writers are not in the base.** DDL CHECK constraints,
  column lengths, writer invariants (e.g. analysis/contract snapshot
  agreement), and the P2 collector-identity / Docker-network writers
  could not be re-verified from code. Where this audit relies on them,
  it says so.
- **No test was executed.** The four test files were read in full (35 test
  functions: 25 + 4 + 4 + 2), but there is no runnable app tree in the VM
  for this code: `mac-current/` holds 7 files only, and `dev-v4/` is the
  Increment-2-era tree (schema 4, head 0022, no workspace/entity code).
  Overlaying the Mac files onto `dev-v4/` would build a hybrid tree the
  Mac never ran, so it would prove nothing. All "tested" statements below
  mean "a test in the base files asserts this", per the Mac register's
  reported runs (36 SQLite graph tests on the Mac; GPT 2 passed 35).
  The 35 test functions counted here match GPT 2's 35; the register's 36
  is unreconciled by one (possibly a test outside these four files) — F-K.
- **PostgreSQL behaviour was not re-verified.** The Mac register reports
  PG-16 runs for all three scopes (0023, digest recomputation, source
  deletion); those runs are not in the base files and are taken as
  reported, not verified.

### 1.3 Scopes

- **I** = inventory scope (`inventory_security_graph`, security_graph.py:372).
- **W** = workspace scope (`workspace_security_graph`, workspace_graph.py:279).
- **E** = entity scope (`entity_security_graph`, workspace_graph.py:290).
- Node/edge counts below are from the code, not from a run.

## 2. The 13 kinds — per-kind verdicts

The store has 13 entity types (`ENTITY_TYPES`, relationships.py:31-35:
12 + `EVIDENCE_SOURCE`, added by migration 0023). The task's 13 functional
kinds map onto them as follows. "Projects" means a node of that kind is
built from its backing row with a deterministic id, a label from saved
data, and its edges resolved in that scope.

| # | Task kind | Store type(s) | I | W | E | Notes |
|---|---|---|---|---|---|---|
| 1 | resources | RESOURCE | PASS | PASS | PASS | `local://{kind}/{external}`, relationships.py:134-173 |
| 2 | principals | PRINCIPAL | PASS | PASS | PASS | ARN verbatim, relationships.py:194-198 |
| 3 | identities | PRINCIPAL (+ P2 collector identity, see §2.1) | PASS | PASS | PASS | No separate IDENTITY type exists in the code |
| 4 | software components | COMPONENT | PASS | PASS | PASS | purl or synthetic `pkg:eco/name@version`, relationships.py:177-185 |
| 5 | vulnerabilities | ADVISORY | PASS | PASS | PASS | `GHSA\|CVE\|OSV\|PYSEC\|RUSTSEC\|GO-…`, relationships.py:187-191 |
| 6 | network interfaces | RESOURCE kinds `service` / `container` | PASS | PASS | PASS | No distinct type; writer not in base (§2.2) |
| 7 | services / endpoints | RESOURCE `service`; EVIDENCE_SOURCE | PASS | PASS | PASS | Ingestion endpoints are EVIDENCE_SOURCE nodes |
| 8 | containers / networks | RESOURCE `container` | PASS | PASS | PASS | Bridge-network writer not in base (§2.2) |
| 9 | recovery dependencies | CONTRACT, ANALYSIS | PASS | PASS | PASS | Versioned via `source_version`; PROTECTS / BACKS_UP / RECOVERS_VIA / ASSESSES / EVIDENCES / SUPERSEDES |
| 10 | backup / recovery points | RESOURCE `recovery_point` / `backup_vault` / `backup_file` / `ebs_snapshot` | PASS | PASS | PASS | STORED_IN / BACKS_UP edges |
| 11 | encryption dependencies | RESOURCE `kms_key` | PASS | PASS | PASS | ENCRYPTED_BY edges, as declared |
| 12 | monitoring records | EVIDENCE_MONITOR, EVIDENCE_SOURCE | PASS | PASS | PASS | Increment 5; legacy monitors keep ANALYSIS leg + explicit unknown source leg in E only (§2.3) |
| 13 | verification evidence | EVIDENCE_REVIEW, ANALYSIS, INVENTORY | **FAIL** | PASS | PASS | EVIDENCE_REVIEW never projects in I (F-A) |

### 2.1 Kind 3 — identities

There is no `IDENTITY` entry in `ENTITY_TYPES` and no identity
canonicalizer in the base code. "Identities" in the graph are PRINCIPAL
nodes (ARN identity, deterministic, redacted like every id). The P2
collector-identity evidence ("the graph has a collector-scoped identity
evidence node", Mac register §P2) has **no determinable node type from
the base files**: the P2 collector writer is not included, and the
register does not name the type. The kind is therefore verified as
PRINCIPAL only; the collector-identity node's type is unverifiable here,
not failed.

### 2.2 Kinds 6–8 — network interfaces, services/endpoints, containers/networks

These project as RESOURCE nodes: `RESOURCE_KINDS`
(relationships.py:108-114) includes `service` and `container` among its
21 closed kinds, and the P2 listener records "the observed TCP address,
port and binding scope as a service" (Mac register §P2). No distinct
network/interface entity type exists, which matches the plan's rule of
no invented types. The writers themselves (Mac listener, Docker bridge
promotion) are not in the base, so the projection side only is verified:
a RESOURCE node of those kinds, once stored, projects with a
deterministic `local://` id in all three scopes. The bridge network's
own node kind (the promoted bridge itself) is likewise unverifiable
from the base.

### 2.3 Kind 12 — monitoring records, and the legacy-monitor unknown leg

Increment 5 is genuinely integrated: a new monitor projects both
MONITORS legs (ANALYSIS + EVIDENCE_SOURCE) in all three scopes, and a
pre-migration monitor projects only the ANALYSIS leg — pinned by
test_v4_graph_evidence_sources.py:6-34, which also asserts the writer
rejects a MONITORS→EVIDENCE_SOURCE edge to a missing source
(`RelationshipError`). The explicit unknown leg for the legacy monitor
("monitor -> evidence source") exists **only in E**
(workspace_graph.py:290ff via `_IMPLIED_NEIGHBOURS`,
relationships.py:763-789). In I and W the missing leg is simply absent —
no `unknown[]` array exists in either response. That matches the plan
(unknown legs were assigned to Increment 4's entity endpoint), so it is
recorded as a scope limitation, not a defect.

## 3. Cross-cutting checks

### 3.1 Typed relationships — PASS (W/E 15 of 15; I 13 of 15)

All 15 `REL_TYPES` (relationships.py:37-42) are enforced at write time
against the 21 `ALLOWED_TRIPLES` (relationships.py:44-66) with
closed-enum checks in `write_relationships` (relationships.py:395-401);
no projected edge can carry a type the writer never wrote, and no edge
is ever reversed or inferred (stored direction only; E adds a
query-relative `direction` field, workspace_graph.py:252-254).
- **W:** every stored row is read (`_read_edges` with no evidence
  filter, workspace_graph.py:279-284), so all 15 types are projectable.
- **E:** any stored edge touching the root is read
  (workspace_graph.py:303-306), so all 15 types are projectable.
- **I:** only 13 of 15. The evidence query
  (security_graph.py:206-221) covers `inventory`, `analysis`,
  `contract`, `evidence_monitor`, `sbom_scan` — it never queries
  `collection_run` or `evidence_review` evidence, so COLLECTED_FROM
  legs and INVENTORY—EVIDENCES→EVIDENCE_REVIEW legs never project
  (see F-A). `COVERAGE_NOTES` (security_graph.py:70-74) admits this.

### 3.2 Deterministic ids — PASS

Canonicalizers are pure functions of stored data
(`canonical_resource_id` relationships.py:134-173 — `local://` ids pass
through, any other `://` scheme is rejected, never guessed;
`canonical_component_id` :177-185; `canonical_advisory_id` :187-191;
`canonical_principal_id` :194-198; `canonical_id` :201-224, which
requires `kind=` for a native resource id). Node order is deterministic
(I sorts nodes, security_graph.py:623; W iterates `sorted(keys)`,
workspace_graph.py:240; edges are ordered by `DomainRelationship.id`,
security_graph.py:232-247). Backing-row selection is first-wins under
deterministic orderings (components by `created_at desc, id desc`,
workspace_graph.py:58-77; findings by `scan_id, created_at, id`,
security_graph.py:520-530; promoting run by `created_at desc, id desc`,
security_graph.py:559-563). The fingerprint is recomputable from the
response (test_v4_security_graph.py:818-843 asserts exact recomputation
and stability across identical requests).

### 3.3 Provenance — PASS in I; FAIL across scopes (F-B)

- **I:** `classify_provenance` (security_graph.py:131-161) implements
  the plan §2.3 mapping with the Addendum-316 correction (origin is the
  promoting run's data source kind, not the producer). Tests (a)–(f)
  (test_v4_security_graph.py:631-785) pin collection→`observed`,
  import→`imported_declaration`, scan/contract→`derived_fact`,
  `assumption` never returned, superseded edges keep their class.
  `assumption` has no return path anywhere in the code — it exists only
  as domain membership (`PROVENANCE_CLASSES`, security_graph.py:103-108).
- **W/E:** `_classifications` (workspace_graph.py:191-218) agrees with I
  in the normal case (pinned by
  test_v4_security_graph_workspace.py:88-111, which asserts
  `imported_declaration` in both scopes for a file import) but falls
  back to `"unknown"` (workspace_graph.py:216) where I falls back to
  `imported_declaration` — see F-B. The plan §2.3 says `unknown` is "a
  query-time answer only and is never written onto an edge"; W/E write
  it onto edges as `provenance.classification`, and count it
  (`unknown_provenance_relationships`, workspace_graph.py:271-272).

### 3.4 Freshness — PASS

`edge_freshness` (relationships.py:229-238): status overrides
(`superseded`/`invalidated` win); otherwise TTL expiry on CONTAINS and
AFFECTS only (604800 s, relationships.py:106-109); everything else is
lifecycle-only. Every projected edge carries both `status` and
`freshness` (`_edge_record`, security_graph.py:335-355). Stale edges are
reported labelled stale, never dropped — pinned by the entity test
(test_v4_security_graph_entity.py:15-45: a stale AFFECTS edge is
projected with `freshness: "stale"` and top-level `advisory_freshness`).
Invalidated and superseded edges project as history (inventory tests
test_v4_security_graph.py:226-246 and :589-629).

### 3.5 Coverage accounting — PASS (with one asymmetry, F-M)

- **I:** `declared == promoted + unpromoted` (security_graph.py:596-601),
  pinned by test_v4_security_graph.py:322-337; each fetched row lands
  in exactly one of projected / out_of_scope / unresolved
  (security_graph.py:570-585). Unfetched rows (other inventories'
  evidence, non-payload scans) are counted nowhere — by design, since
  the scope is one inventory; the response documents the per-universe
  counters (`COVERAGE_NOTES`, security_graph.py:57-74).
- **W/E:** `stored == projected + missing_evidence + unresolved`
  (workspace_graph.py:266-272), pinned by
  test_v4_security_graph_workspace.py:62-87 after source deletion.
  Evidence existence is re-checked at read time (`_valid_evidence`,
  workspace_graph.py:45-56) against all eight evidence models
  (`_EVIDENCE_MODELS`, relationships.py:80-89); rows whose evidence is
  gone are counted, never silently dropped.
- **F-M (observation):** a malformed cross-domain backing row counts
  only via the edge's `unresolved` bucket (`_cross_domain_node`
  returns None on `KeyError/TypeError/AttributeError`,
  security_graph.py:332-334); `unprojectable_nodes` counts payload
  records only. The counters do not claim otherwise.

### 3.6 Explicit unknown states — PASS in E and W; counters only in I

- **E:** `unknown[]` entries with `missing_link`, `reason`,
  `would_need`, from `_IMPLIED_NEIGHBOURS` (relationships.py:763-789,
  all 13 types covered) plus the structural unknowns: `release ->
  workload` (no producer ever writes it) and `advisory ->
  contract/analysis`, plus an `entity record` unknown when the root
  does not resolve (workspace_graph.py:308-335). The release→workload
  leg requires a typed, fresh, incoming CONTAINS/DEPENDS_ON edge
  (workspace_graph.py:296-306) — pinned by
  test_v4_security_graph_entity.py:112-126.
- **W:** absence is counted (`missing_evidence_relationships`,
  `unresolved_relationships`, `unknown_provenance_relationships`)
  but never named as a leg — there is no `unknown[]` array in the
  workspace response. Missing legs (e.g. a legacy monitor's source
  leg) are invisible except through the counters.
- **I:** absence is counted only (`unpromoted`, `unresolved`,
  `out_of_scope`, `unprojectable`). No missing leg is named. This
  matches the plan (unknown legs were assigned to Increment 4), so it
  is a scope limitation, not a defect — but a caller using only the
  inventory endpoint cannot distinguish "no such leg" from "leg exists
  but unprojected", except through the counters.

### 3.7 Authorization — PASS in I; PARTIAL in W/E (F-H)

- **I:** the route requires a signed-in user (register + tests):
  unauthenticated → 401, unknown id → 404
  (test_v4_security_graph.py:71-75); reviewer and collaborator both
  read 200 (test_v4_security_graph.py:170-182). No owner-only gate —
  the graph returns strictly less than the inventory detail endpoint
  for the same callers (established by the December review).
- **W/E:** tests prove unauthenticated → 401
  (test_v4_security_graph_workspace.py:50-52,
  test_v4_security_graph_entity.py:91-93) and signed-in → 200, but no
  test pins the reviewer/collaborator matrix for either new route, and
  the route code is not in the audit base (see §1.2). The Mac
  register's "Signed-in users can filter…" is the only source for the
  workspace auth claim. The workspace default `status` filter (plan
  Increment 3: default active only) is likewise unpinned — every
  workspace test uses all-active data except the deletion test, which
  passes `status=all` explicitly — and the route default is not in
  the base.

### 3.8 Secret redaction — PASS

Every id the projections return passes through `redact_text`
(`_redacted_id`, security_graph.py:167-175; reused by workspace_graph
via `graph._redacted_id`): node ids, edge endpoint ids, principal
ARNs, `source_record_id`, `producer_ref`, `evidence_id`. Labels pass
through `_label` (security_graph.py:163-165), which redacts and drops
labels over 1,024 chars. Advisory severity/fixed_version come from the
finding row with `fixed_version` labelled. The redacted-id collision
check raises a generic 422 with no secret in the message
(security_graph.py:421-428; workspace_graph.py:243-246), pinned by
test_v4_security_graph.py:786-795, which asserts the raw token appears
nowhere in the response. `affected` buckets carry redacted node ids
only; `unknown[]` entries carry no ids. What is deliberately verbatim:
edge UUIDs, enum values (`producer`, `status`, `rel_type`), counts,
timestamps, and the `collected_at` timestamp (not a secret carrier).
One genuine corner, already recorded in Addendum 315 and unchanged: a
secret-bearing scan target is stored redacted, so it cannot match the
raw payload id and that scan is missed by the inventory-scope lookup
(test_v4_security_graph.py:680-695 names it). Fail-closed and rare.

### 3.9 Resource limits — PASS (with two observations, F-F and F-L)

- **I:** `resource_count` pre-check (resources only,
  security_graph.py:373-374) + post-load `len(resources) +
  len(principals)` check (:378-385, the F5 gate); node cap enforced in
  `_add_node` including cross-domain nodes (:421-428); edge cap in
  `_read_edges` (`MAX_EDGES + 1`, :232-247); backing-row cap per query
  (`MAX_BACKING_ROWS + 1`, :225-230); build-time byte budget with
  exact per-item serialized bytes (:380-419, `_item_bytes` :176-185),
  pinned by test_v4_security_graph.py:299-320, which proves the trip
  happens during the build, not after serialization; per-id 2,048 cap
  (:435, :464); per-label 1,024 cap (:163-165). All caps 422 with no
  partial graph.
- **W/E:** endpoint-count cap (`len(keys) > MAX_NODES`,
  workspace_graph.py:229-230); same edge/backing/byte caps via the
  shared helpers; aggregate inventory-document scan cap of 4 Mi
  characters (`MAX_SNAPSHOT_CHARS`, workspace_graph.py:19, :99-116),
  pinned by test_v4_security_graph_workspace.py:56-61; root id length
  cap in E (workspace_graph.py:298).
- **F-F (observation):** W has no per-id length check on projected ids
  (only the E root is checked); I enforces 2,048 on payload ids. W ids
  come from DB string columns (length enforced by PostgreSQL, not by
  SQLite); the 2 MiB response budget still caps the response.
- **F-L (observation):** the 4 MiB snapshot cap counts characters
  (`length(cast(payload, Text))`, workspace_graph.py:112-116), not
  bytes — a multi-byte UTF-8 payload can exceed 4 MiB in memory while
  under 4M chars. The response byte budget still caps output.

### 3.10 Deletion — PASS

`domain_relationships` rows are never deleted; supersession and
invalidation are status changes, and an invalidated row is terminal
(one-way invalidation with a TOCTOU `WHERE status != 'invalidated'`
upsert guard, relationships.py:340-371). Deleting a data source leaves
its historical edges in place and counted: after deletion the
workspace graph reports `missing_evidence_relationships > 0` and
`unresolved_relationships > 0` with the reconciliation holding
(test_v4_security_graph_workspace.py:62-87), and the entity graph
reports the deleted source's entity as `unknown` with
`missing_evidence_relationships > 0` and no edges
(test_v4_security_graph_entity.py:91-111). The inventory itself
remains readable after its source is deleted. What is not in the base:
the delete route's cascade (which rows it removes) and any inventory
delete path — the read-side handling of missing evidence is generic
(`_valid_evidence`) and covers both.

### 3.11 Database consistency — PARTIAL

Verified in code: the writer requires the evidence row to exist before
writing (`write_relationships`, relationships.py:378-381, and the
re-verification path at :626); endpoints must resolve
(:407-414); self-edges are rejected (:405-406); closed enums and
allowed triples are enforced (:395-401); the 0023 migration round-trips
on SQLite with existing rows intact and refuses a downgrade once an
EVIDENCE_SOURCE edge exists (test_v4_graph_evidence_sources.py:36-85).
Not verifiable from the base: the DDL CHECK constraints
(`database.py` not included), column length enforcement, and the Mac
register's PostgreSQL equivalence runs — taken as reported. The writer
also depends on invariants stated nowhere in the base (e.g. that an
analysis's snapshot agrees with its contract's snapshot — see F-I).

### 3.12 Determinism and concurrency — determinism PASS; concurrency PARTIAL (F-G)

Determinism is established (§3.2): pure canonicalizers, sorted node
order, `ORDER BY id` edge order, deterministic first-wins backing
selection, recomputable fingerprint. Concurrency is not: the projection
modules run many sequential queries on one session with no transaction
demarcation or isolation setting anywhere in the audited code. On
SQLite the session's read transaction gives a consistent snapshot; on
PostgreSQL under the default READ COMMITTED isolation each statement
takes a new snapshot, so a concurrent writer could change results
mid-request (an edge fetched, its backing row deleted before the
backing query → `unresolved`; a digest computed over a mixed state).
The Mac register's Increment-6 sentence — "All graph queries within a
request use one database snapshot" — is therefore **not established by
the audited code**; whatever enforces it would have to live in the
session/route setup in `main.py`, which is not in the base. The
functional PG runs reported in the register recompute the digest from
the same response, which cannot detect a mixed snapshot.

## 4. Findings in detail

### F-A — FAIL: DATA_SOURCE and EVIDENCE_REVIEW never project in inventory scope

`_NODE_TYPES` (security_graph.py:199-203) lists 11 types; DATA_SOURCE
and EVIDENCE_REVIEW are absent. No backing query loads either type
(the `backing` dict, security_graph.py:533-535, has no entry for them),
and the `_cross_domain_node` branches for them
(security_graph.py:309-312 for DATA_SOURCE, :321-327 for
EVIDENCE_REVIEW) read `backing.get(...)` on a key that is never
populated, so they always return `None`. Any fetched edge with such an
endpoint is counted `out_of_scope_relationships`
(security_graph.py:570-577). Consequences: COLLECTED_FROM legs
(RESOURCE/COLLECTION_RUN → DATA_SOURCE, evidence `collection_run`) and
INVENTORY—EVIDENCES→EVIDENCE_REVIEW legs (evidence `evidence_review`)
never project in inventory scope, because the evidence query
(security_graph.py:206-221) never asks for those two evidence kinds.
The plan's Increment 1 goal was amended (Addendum 315) to "9 of 12"
with the remaining three "sequenced later — their natural home is
Increment 3's workspace scope or a dedicated follow-up". Increments 3
and 5 closed EVIDENCE_MONITOR and EVIDENCE_SOURCE in inventory scope,
but nothing closed these two. W and E do project them (`_NODE_QUERIES`,
workspace_graph.py:37 and :41), so the gap is inventory-scope only —
but the inventory endpoint is the per-inventory view, and a caller
using only it never sees a COLLECTED_FROM leg or a review leg.
**Closes when:** the inventory evidence query gains `collection_run`
and `evidence_review` kinds (fixed FK lookups, as Increment 1 did for
the others), both types join `_NODE_TYPES` with backing queries, and a
test pins a chain containing both legs in inventory scope.

### F-B — FAIL: provenance classification disagrees across scopes for the same edge

`_classifications` (workspace_graph.py:191-218) returns `"unknown"`
(workspace_graph.py:216) for any row it cannot classify. The case that
matters is a promotion edge whose promoting run or source is no longer
available: the `kinds` map (workspace_graph.py:193-200) is built by
joining `CollectionRun` to `DataSource`, so after the source (and its
runs) is deleted the inventory is absent from `kinds` and the edge
classifies `"unknown"`. The same edge in inventory scope classifies
`imported_declaration`: `classify_provenance`
(security_graph.py:131-161) resolves `run_source_kind` with the same
join (security_graph.py:559-563), gets `None`, and falls back to
`imported_declaration` (security_graph.py:161) — a fallback the
docstring calls "fail-closed toward not claiming an observation", but
whose effect after a source deletion is to **mislabel a genuinely
observed collection fact as an import declaration**. The workspace
scope's `"unknown"` is the honest answer; the inventory scope's is
wrong. Direct imports do not trigger this (they never promote, so they
have no stored edges); the trigger is strictly "promoting run/source
lost after promotion", which is exactly the scenario the deletion
tests exercise — without asserting classifications
(test_v4_security_graph_workspace.py:62-87,
test_v4_security_graph_entity.py:91-111). The normal case agrees
(pinned by test_v4_security_graph_workspace.py:88-111 for a file
import with a run), and the inventory scope pins `"unknown"` as never
returned (test_v4_security_graph.py:717-752) — so the two scopes'
contracts contradict each other, and no test pins the post-deletion
case in either scope. This also contradicts plan §2.3's "unknown is a
query-time answer only and is never written onto an edge": W/E write
it onto edges as `provenance.classification`.
**Closes when:** both classifiers agree on the no-run-link case (the
honest value is `"unknown"`, or a documented shared fallback), the
plan §2.3 rule is amended to match, and a test deletes the source and
asserts equal classifications across I and W for the surviving edges.

### F-C — PARTIAL: Increment 6 attribution is digest-only, not the plan's option (a)

The plan's Increment 6, option (a), requires a per-edge `reattributed`
flag plus an attribution block. What shipped is response-level only:
`with_current_attribution` (security_graph.py:357-369) adds
`attribution: {binding: "current", prior_binding: "unknown",
projection_sha256}` — a digest over the redacted projection minus
`as_of`. There is **no `reattributed` string anywhere in the base
code** (verified by grep), and no per-edge attribution field. A
consumer can detect that *something* changed (the digest moves on a
scan refresh, and `first_recorded_at` is stable across the refresh —
pinned by test_v4_security_graph.py:818-843), but cannot tell *which*
edge was re-attributed, nor distinguish a same-evidence refresh from a
new-evidence refresh. The Mac register records this as "the
implementation's deviation from the proposed historical reattribution
flag" (Increment 6 section), but the plan itself was never amended to
match — it still specifies option (a) with the flag and its tests (a)
re-verify → `reattributed: true`, (b) never re-verified → `false`,
(c) superseded history keeps original evidence. Of those, only the
substance of (c) is covered (evidence refresh changes `evidence_id`
while `first_recorded_at` holds). The shipped design is honest about
its limits ("prior_binding": "unknown"), and the digest is genuinely
recomputable — but it is not option (a) as specified.
**Closes when:** either the per-edge flag is implemented per the plan,
or the plan is amended and GPT 2 accepts the digest-only design as
the Increment 6 outcome.

### F-D — FAIL (Low): response documentation contradicts the code

`COVERAGE_NOTES` (security_graph.py:57-74) is served inside every
inventory-scope response. It states (lines 73-74) that "evidence-review
and evidence-monitor legs need their own evidence kinds and are not
projected yet". The evidence-monitor half is false: the inventory
evidence query includes `evidence_monitor` (security_graph.py:215),
the monitors backing query filters on it (:529), EVIDENCE_MONITOR is
in `_NODE_TYPES` (:202), and the evidence-source test proves inventory
scope projects both MONITORS legs (test_v4_graph_evidence_sources.py:6-34).
The same staleness is in the `_NODE_TYPES` comment
(security_graph.py:194-198: "DATA_SOURCE, EVIDENCE_REVIEW and
EVIDENCE_MONITOR have no builder yet"). The evidence-review half of
both statements is still true (see F-A). A consumer reading the
response is told a projected leg does not exist.
**Closes when:** both strings are corrected to name only the
still-unprojected legs (DATA_SOURCE / EVIDENCE_REVIEW in inventory
scope).

### F-E — Observation: dead branches in the shared node builder

In inventory scope the `_cross_domain_node` DATA_SOURCE
(security_graph.py:309-312) and EVIDENCE_REVIEW (:321-327) branches can
never return a node, because the inventory-scope `backing` dict never
contains those keys. The branches are live only in workspace scope,
where `_load_node_evidence` populates them. They exist because the
builder is shared; combined with the stale comment in F-D they invite
misreading the inventory scope as projecting those types. Not a defect.

### F-F — Observation: no per-id length cap in workspace scope

See §3.9. Inventory scope caps payload ids at 2,048
(security_graph.py:435, :464); workspace scope checks id length only
for the entity root (workspace_graph.py:298). Stored ids come from DB
string columns (length enforced by PostgreSQL, not SQLite); the 2 MiB
response budget bounds the response either way.

### F-G — PARTIAL: one-snapshot-per-request not established by the audited code

See §3.12. The claim lives in the Mac register, not in any line of the
audited code. **Closes when:** the session/transaction setup in
`main.py` is read and either confirms a single snapshot per request
(e.g. an explicit transaction spanning the projection, or documented
SQLite-only semantics) or the claim is narrowed to what the code
actually guarantees.

### F-H — PARTIAL: workspace + entity route authorization unverified at code level

See §3.7. Inventory-scope auth is verified; the two newer routes are
verified only to "unauthenticated → 401, signed-in → 200" by tests,
with no role-matrix test and no route code in the base. **Closes when:**
the `main.py` route code is read (or the Mac tree is uploaded) and the
auth decorator + `status` default are confirmed against the plan
(`require_user`; default `status=active`).

### F-I — Observation: inventory-scope backing queries double-filter contracts/analyses/scans/monitors

The backing queries for CONTRACT, ANALYSIS, SBOM_SCAN and
EVIDENCE_MONITOR require the row to be **both** an edge endpoint **and**
in the attributed evidence set (security_graph.py:496-531), while the
queries for COLLECTION_RUN, INVENTORY, COMPONENT, ADVISORY and
EVIDENCE_SOURCE require endpoint only. A genuinely attributed edge
whose endpoint contract/analysis/scan belongs to a different snapshot
— e.g. an analysis assessing a contract from another snapshot — would
project as `unresolved` even though the edge is in scope. Whether this
can occur depends on writer invariants (analysis snapshot agrees with
its contract's snapshot) that are stated nowhere in the base files,
and no test covers a cross-snapshot contract or analysis.
**Closes when:** the writer invariant is confirmed in the writer code,
or the second filter is dropped for these types (endpoint-only, like
the others).

### F-J — OPEN: deferred Increment 0 items never decided

- The stored `principal_count` column (plan Increment 0, F5) was
  "deferred to Increment 5's migration window for GPT 2 to decide".
  Migration 0023 adds only the EVIDENCE_SOURCE constraint
  (test_v4_graph_evidence_sources.py:36-85); no `principal_count`
  column exists (only a comment noting its absence,
  security_graph.py:380). The post-load gate plus the 25 MB body cap
  remain the accepted control. The decision was never recorded.
- Writer-side `Principal.arn` validation (plan Increment 0, F2,
  deferred to "the first schemas.py window") cannot be verified from
  the base (`schemas.py` not included); the projection redaction
  remains the control.

### F-K — Observation: test-count reconciliation

The four base test files contain 35 test functions (25 + 4 + 4 + 2).
The Mac register reports "36 Mac SQLite graph tests passed" while
"GPT 2 independently passed 35". The 35 matches the base files; the
36th is unreconciled by one — possibly a test outside these files
(e.g. a P2 identity test). Minor; worth one line in the register, not
a re-run.

### F-L — Observation: snapshot cap counts characters, not bytes

See §3.9. `MAX_SNAPSHOT_CHARS` is enforced on
`length(cast(payload, Text))` (workspace_graph.py:112-116). Multi-byte
UTF-8 payloads can exceed 4 MiB in memory while under 4M characters.
The response byte budget still caps output.

### F-M — Observation: malformed backing rows count as unresolved, not unprojectable

See §3.5. `unprojectable_nodes` counts payload records only; a
malformed cross-domain backing row surfaces only through the edge's
`unresolved` bucket. The counters do not claim otherwise.

## 5. Increment-by-increment close-out vs the plan

| Increment | Plan bar | State in the audited code |
|---|---|---|
| 0 — F1–F6 | All six findings closed; schema v2 | Closed and verified (Addenda 313/314). F1 budget during build (security_graph.py:380-419); F2 redaction (:167-175); F3 skip-and-count in both loops (:432-477); F4 `unpromoted` counter (:596-601); F5 gate pinned by test (:339-352) with the column deferred (F-J); F6 independent count + `source_record_id` (:443, :469, :451). Schema is now 6, superseding v2. |
| 1 — Cross-domain nodes | 9 of 12 types on the inventory route; schema v3 | As amended (Addendum 315): 9 types in the chain test, plus EVIDENCE_MONITOR/EVIDENCE_SOURCE added later (11 total in I). DATA_SOURCE + EVIDENCE_REVIEW still missing in I (F-A). Fixed-FK evidence lookups (:206-221); non-payload scan counted nowhere (test :550-587). |
| 2 — Provenance classes | Every edge classified; `assumption` never returned; schema v4 | Implemented in I with the Addendum-316 correction; tests (a)–(f) pass per the register. W/E classifier diverges on the no-run-link case (F-B). Schema is now 6. |
| 3 — Workspace graph | `GET /api/v4/security-graph`, all 12 types, same budgets, filters | Implemented: all 13 types project (W), filters + limits + snapshot cap, reconciliation holds. Route code + `status` default not in base (F-H). |
| 4 — Per-entity graph | `GET /api/v4/graph/{type}/{id}`, depth 1, explicit unknown legs | Implemented with direction, freshness, `affected` buckets and `unknown[]` (workspace_graph.py:290-358). Depth/type validation pinned by tests. `impact_for` itself untouched, as required. |
| 5 — EvidenceSource + leg | Migration 0023, both MONITORS legs, no backfill | Implemented: enum + constraints (per the migration test), both legs in all three scopes, legacy monitors keep ANALYSIS-only + unknown leg in E, downgrade refused once an EVIDENCE_SOURCE edge exists. |
| 6 — Attribution | Option (a): per-edge `reattributed` flag + attribution block | **Not as specified** (F-C): digest + response-level binding only, no per-edge flag; deviation recorded in the Mac register but the plan unamended. |

## 6. What was verified clean (no finding)

- No authorization bypass in the projection code: the graph reads only
  through `require_user`-gated routes (per tests + register) and returns
  strictly less than the inventory detail endpoint for the same callers.
- No cross-workspace leak: every edge query is scoped to
  `WORKSPACE_ID = "primary"` (relationships.py:29;
  security_graph.py:234-236; workspace_graph.py via `_read_edges`), and
  `Inventory` carries no `workspace_id` — single-workspace by design.
- No newly exposed secret class: ids/ARNs/labels redacted; raw payload
  properties, identity policy documents and relationship `detail`
  payloads are never projected (the backing queries select scalar
  columns only — security_graph.py:225-230, workspace_graph.py:24-43).
- No unbounded work: every read path is capped (node/edge/backing/byte/
  snapshot caps) and every cap 422s with no partial graph.
- No error-path leak: `GraphLimitError` messages are generic; the 500
  body for a malformed stored record is exactly `Internal Server
  Error` (established by the December review; the F3 fix now skips and
  counts such records instead).
- No invented edges: every projected edge traces to a stored
  `domain_relationships` row with an existing evidence row (W/E), or to
  a fixed attributed-evidence set (I); the structurally absent legs
  (RELEASE→WORKLOAD, ADVISORY→CONTRACT/ANALYSIS, transitive
  DEPENDS_ON) are reported as `unknown` in E, never fabricated.
- Writer integrity: closed enums, evidence-existence gate, endpoint
  resolution, self-edge rejection, one-way invalidation with a TOCTOU
  guard (relationships.py:322-460).
- The `assumption` provenance class is unpopulated and has no return
  path; `unknown` as a *stored* class does not exist.

## 7. What would make P1 complete

1. F-A: project DATA_SOURCE + EVIDENCE_REVIEW in inventory scope
   (evidence kinds `collection_run` + `evidence_review` via fixed FK
   lookups, both types in `_NODE_TYPES` with backing queries, chain
   test).
2. F-B: one provenance fallback for the no-run-link case, shared by
   both classifiers, with a cross-scope test after source deletion;
   amend plan §2.3 to match.
3. F-C: implement the per-edge `reattributed` flag per plan option (a),
   or amend the plan and obtain GPT 2's acceptance of the digest-only
   design as the Increment 6 outcome.
4. F-D: correct the two stale statements (one is served to API consumers).
5. F-G + F-H: read the `main.py` route/session code (upload the Mac
   tree or the file) and confirm the snapshot guarantee, the auth
   decorators, and the workspace `status` default.
6. F-J: record the decisions on the `principal_count` column and the
   writer-side ARN validation — accept the current controls or schedule
   them — so they stop being open deferrals.

YAYAYAY
