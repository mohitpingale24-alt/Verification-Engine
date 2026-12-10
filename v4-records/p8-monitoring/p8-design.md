# P8 — Monitoring and incremental requalification (DESIGN)

**Status: DESIGN ONLY. No source file in any app tree was edited, no
migration written, no route added, no Mac touch.** Work lives in
`~/workspace/v4-work/p8-monitoring/` only.

**Scope source:** resume directive §13 ("Implement P8 — Monitoring and
Incremental Requalification"): extend the existing monitoring
infrastructure; dependency-scoped change detection; exposure
reassessment; identity permission drift; network topology drift; threat
intelligence changes; formal property invalidation; verification
certificate invalidation; incremental requalification; policy
reassessment; recovery dependency reassessment; notifications and audit
records. "Independently establish that incremental verification
produces sound results relative to complete verification." "Do not
preserve a previously successful verdict when its supporting evidence
is stale or invalidated." Migration 0023's monitor-to-evidence-source
relationships, verified history and downgrade protections are preserved.

**Amendment 1 (2026-12-07, Addendum 326 verification): R1 is closed
on the Mac — the design's §6.3 and §12 said otherwise.** Verified
from the Mac's `backend/app/engine/recoverability.py` (md5
`8c4859fe…`, 41,159 bytes): `_minimum_cost_killing_set` takes a
`deadline`, computes `timeout_ms = int((deadline - monotonic()) *
1000)`, calls `optimizer.set(timeout=timeout_ms)`, and falls back
to bounded enumeration when the deadline passes or the optimum is
unproven (`objective.lower() != objective.upper()`). The P4 audit's
R1 ("no solver timeout") described the old `dev-v4` engine
(md5 `c7039b3f…`), whose `_minimum_cost_killing_set` has no
`optimizer.set(timeout=...)` in that function. What is true now:
the guard exists and is **unpinned** (security review V-1 —
"timeout landed but unpinned"), so a change to the guard would
not trip the fingerprint. P8's first increment (the extended
`SEMANTICS` table, §9) pins `_minimum_cost_killing_set` and the
other `recoverability.py` declarations, which is what makes the
guard visible to change detection. §6.3 and §12 are corrected
accordingly; no other section claimed the call was unbounded.

**Base:** branch `codex/cloudsentinel-v4`, Mac commit `1691755`
(reported; P2 service identity + P7 Exposure Management page
landed), migration head `0023`, graph schema `6` (verified from the
Mac files read: `SCHEMA_VERSION = 6` in `security_graph.py`). Mac files read for this design:
`backend/app/security_graph.py` (md5 `619205ab…`, 34,710 bytes —
contains the P1 close-out fixes F-A/F-B/F-D; the audit base was
`595d53bc…`), `backend/app/schemas.py` (md5 `50450cda…`, 22,623 bytes —
contains the F-J `arn_valid` validator), `backend/validation/
refinement_scope.py`, `backend/validation/recovery_properties.py`
(sha `c1157923…`, identical to `next-increments/SHA256SUMS`). The
§2.3 amendment (no promoting run/source link → `unknown`) is APPROVED
(Addendum 321, Ruling 1); `principal_count` is an accepted control,
no column (Ruling 2). The VM `dev-v4/` tree is stale (head 0022, no
Increment 5 writer, no 0023 migration) and was read only for the
mechanisms it shares with the Mac tree — it is **not** the
implementation base. The implementation base is the Mac tree, via the
usual numbered-hold process; this design does not authorize any Mac
touch.

**What P8 is not:** a new monitoring system. The monitor, review,
reassessment and requalification machinery already exists (see §1)
and P8 extends it with dependency-scoped change detection and
incremental requalification. Where the existing machinery already
answers a P8 item, this design says so and does not re-specify it.

## 0. Governing rules (non-negotiable; a violation fails the increment)

1. **Never preserve a successful verdict on stale or invalidated
   evidence.** A result whose dependencies changed, whose evidence
   rows are gone, whose freshness window elapsed, or whose scope was
   tripped by a trigger is `stale` — it is not cited, not counted
   among current results, and not presented as verified until it is
   re-run and re-recorded. Preservation is a positive, checked fact
   (hashes recomputed and compared), never the absence of a report.
2. **`unknown` is a verdict, not a gap.** Where the evidence cannot
   establish a result's continued validity, the result is `unknown`
   (or `stale`), never silently kept, never silently dropped, never
   guessed. A missing leg is reported with `would_need`, as the
   impact query does today.
3. **Dependency-scoped, nothing broader.** A change invalidates
   exactly the results whose dependency set intersects the change
   set, plus the closure of their dependents (§4). A change never
   invalidates the whole workspace by default — and a result is never
   preserved because "the change was probably unrelated".
4. **No invented edges, findings, scores or verdicts.** P8 writes no
   `domain_relationships` rows, invents no exposure finding, assigns
   no risk score, and never claims a compromise, an exploitation, or
   a likelihood. Threat-intelligence enrichment is annotation, not
   verdict (see §2.4). Design §9 holds throughout.
5. **Fail-closed on unboundable work.** If the change set cannot be
   bounded, the dependency index cannot be built, or a preserved
   result's dependency cannot be proven disjoint from the change
   set, the increment falls back to a **full re-run** — never to a
   partial requalification presented as complete.
6. **History is append-only.** A verification record is never
   rewritten. A requalification appends a new run row and moves the
   result's state (`current` → `stale` → `requalified` /
   `withdrawn`); the original record keeps its manifest and its
   state transitions are recorded, not erased.
7. **Migration 0023 is untouched.** No change to the 0023 migration,
   to the `EVIDENCE_SOURCE` enum, to the MONITORS legs, or to any
   downgrade protection. P8's new tables arrive in one new migration
   (0024, §9) whose downgrade drops only the new tables.

## 1. What already exists (P8 extends this; it does not replace it)

### 1.1 Monitors — `backend/app/evidence_monitoring.py`

- `EvidenceMonitor`: `analysis_id`, `source_id`,
  `interval_seconds` (10–31,536,000, CHECK constraint),
  `max_snapshot_age_seconds`, `enabled`, `revision`, `next_due_at`,
  `active_job_id`, `last_error`, `created_by`. One monitor watches
  one analysis against one evidence source.
- `EvidenceSource`: administrator-declared account/regions scope;
  `latest_sequence` advances by compare-and-swap on each accepted
  submission. `EvidenceSubmission`: immutable, sequenced,
  idempotency-keyed, `payload_sha256`-bound; a reused key for
  different facts is rejected; the source head never moves backwards.
- `prepare_monitor_job` freezes **all** review facts before a job is
  queued (certificate, original + comparison snapshots, frozen +
  current contracts, bounds) and binds them with `inputs_sha256`;
  no later lookup substitutes them.
- `execute_monitor_review` replays **only** the frozen inputs
  through `qualify_evidence` — every run re-verifies from scratch;
  a stored "verified" flag is never trusted.
- `queue_due_monitors`: one frozen review per due monitor, CAS
  ownership on (`revision`, `next_due_at`, `active_job_id`), missed
  periods coalesced to one job, at most one active job per monitor,
  queue cap 50. A blocked monitor writes audit
  `evidence.monitor.blocked` and notifies `collector_stale` once per
  monitor per day. Empty sources wait without fabricating a review.
- **Monitorability limit (E11, Addendum 227 — binding on P8):**
  `validate_monitor_binding` requires an analysis whose
  `strategy.timed_model.strategy_certificate` is `available` with a
  certificate dict. Only analyses with a **winning timed model**
  carry one. In the whole 3.0 chain only one analysis (J1) was
  monitorable; the rest are not monitorable by construction. P8
  must not present non-monitorable analyses as monitored, and must
  not invent a monitor for them. Their staleness is detected by the
  mechanisms in §1.3/§1.4, not by monitors.

### 1.2 Reviews — `backend/app/evidence_reviews.py`

`qualify_evidence` reviews frozen inputs only; it never authorizes
execution and never refreshes the original absolute model clock.
Statuses: `evidence_matches` / `reanalysis_required` / `unknown`.
Reason codes (the vocabulary P8's triggers reuse): `inventory_changed`,
`contract_changed`, `contract_version_changed`, `comparison_stale`,
`collection_in_future`, `comparison_older_than_baseline`,
`original_deadline_elapsed`, `original_sessions_elapsed`,
`certificate_invalid`, `certificate_unsupported`,
`certificate_unknown`, `malformed_evidence`,
`review_budget_exhausted`. `_drift` counts added / removed /
changed per group (resources by `id`, principals by `arn`, each
record by canonical SHA-256; relationships and gaps by canonical
multiset, duplicates preserved), reports at most 100 identifiers,
and lists pure reordering separately as `ordering_changed`. Review
budget: 2.0 s, 20,000 states. **Any content change — including
timestamps, metadata, unknown fields and sequence order — requires
reanalysis in a review.** P8's classifier (§2) is finer-grained
than the review's whole-input rule, and it never weakens it: a
review still returns `reanalysis_required` on any content change;
P8 adds the scoped statement of *which* results that change
affects.

### 1.3 Graph — `backend/app/security_graph.py` (Mac, schema 6)

- 13 node types project in inventory scope; edges attributed by
  fixed FK lookups across 7 evidence kinds (`inventory`,
  `analysis`, `contract`, `evidence_monitor`, `sbom_scan`,
  `collection_run`, `evidence_review`).
- Provenance classes are read-time: `observed` /
  `imported_declaration` / `derived_fact` / `assumption`
  (unpopulated, never returned) / `unknown` (query-time answer when
  the promoting run/source link is gone — the approved F-B rule).
- Freshness: TTL 604,800 s on CONTAINS / AFFECTS only; `status`
  (`active` / `superseded` / `invalidated`) overrides; a stale edge
  is reported labelled stale, never silently dropped (B6).
- Limits fail closed: 2,000 nodes, 4,000 edges, 2 MiB response —
  oversize returns 422 with no partial graph.
- `begin_projection_read` gives all projection queries one
  snapshot (REPEATABLE READ on PostgreSQL). `with_current_attribution`
  fingerprints the projection (`projection_sha256`, `binding:
  "current"`, `prior_binding: "unknown"`).
- **F-C is NOT implemented** (recorded deviation): attribution is
  digest-only — there is no per-edge `reattributed` flag. A
  re-verification that rewrites an edge's `evidence_id` (B8) is
  therefore visible to readers only as a changed projection digest
  with an unchanged edge-id set. P8's attribution-drift trigger
  (§5, M10) is built on exactly that signal.

### 1.4 Reassessment and requalification jobs — `backend/app/worker.py`

- Job kind `reassessment`: re-runs the assessment for a flagged
  analysis's contract by queueing a fresh analysis job; it never
  re-queues itself, so no reassessment loop can form. Dedupe key
  `reassessment:<analysis_id>:<advisory_id>:<version>` (migration
  0016 partial unique index). A sync that flags analyses stale
  queues one reassessment job per (analysis, advisory, version)
  triple (E08).
- Job kind `requalification`: runs `requalify_osv_scans` — resets
  defective OSV scans and invalidates their AFFECTS / CONTAINS
  edges. The `requalification` producer exists in the writer's
  enum but **no call site passes it**; the requalification
  workflow writes no edges. P8 must not confuse its new job kind
  (§6.4) with this existing one, and must not change what
  `requalify_osv_scans` does.
- `Job.kind` is `String(20)` — any new job-kind value must fit in
  20 characters (see §6.4).

### 1.5 Formal layer — `backend/validation/`

- `refinement_scope.py`: pins 5 engine files by AST dump
  (`SEMANTICS` table); reviewed pin `a8e60c15…`; states
  `conditional_review` / `requalification_required`; always lists
  the 3 open obligations (coverage of implementation effects and
  observations; sound transfer from the repair oracle to the
  declared predicate; coverage of all handoff callers and provider
  behaviors). Demonstrated gaps (P4 remainder): an unpinned
  `_plan_backup` semantic edit and a `recoverability.py` edit both
  leave the pin matching; only pinned declarations trip it.
- `recovery_properties.py` (sha `c1157923…`): finite checker,
  MAX_STATES 4096, MAX_TRANSITIONS 32768; EF / AF / AG over
  `goal` / `failure` labels plus symbolic `EF≤k failure` (k ≤ 32);
  `unknown` is a resource verdict, never a truth value. Witnesses:
  explicit BFS shortest path (canonical); symbolic Z3 path
  (deterministic run-to-run on one machine, not canonical across
  machines; within the Mac records it differs from the BFS path in
  13 of 24 counterexample cases — Addenda 320/320a).
- P4 design §A.1–A.3 (the machinery P8 wires into triggers):
  the extended `SEMANTICS` table (named declarations in
  `recoverability.py`, `hardening.py`, `analysis.py`,
  `policy.py`, `gaps_recovery.py`, `schemas.py`,
  `validation/`), the call-closure test, the manifest schema
  (`record`, `engine_commit`, `engine_fingerprint`,
  `dependencies` as file → sha256, `state` current | stale),
  the stale rule, and triggers T1–T7. **§A.1–A.3 are specified,
  not implemented** (Addendum 320, note 3) — P8 is the phase that
  implements the trigger side of that design; the extended
  fingerprint table itself is P8's first dependency (see §9).

### 1.6 Exposure — P3 slice 1 + P7 page

- `correlate_exposure(graph)`: chain ADVISORY —AFFECTS→ COMPONENT
  ←CONTAINS— SBOM_SCAN ←HAS_SCAN— RESOURCE (`release_artifact`).
  A finding carries the affected resource, the vulnerability
  (advisory id + component + version, severity and fixed version
  from the advisory node, `None` when absent), the three chain
  edge ids and evidence ids, scan / advisory / component / release
  node ids, freshness (worst of the chain edges), per-edge
  provenance, assumptions, the `release -> workload` unknown leg,
  and the modeled statement. Only `active` edges form chains;
  superseded / invalidated links are counted in
  `coverage.excluded_chain_links`; unresolved links are counted,
  never guessed. Deduplicated on (advisory, component, scan,
  release), sorted, capped at 500 (fail-closed). Pure over a graph
  response; no finding is invented; no finding names a workload;
  no finding claims a compromise.
- P7 Exposure Management page consumes `GET
  /api/v4/inventories/{id}/security-graph` + `GET /api/impact`
  (single-hop) and renders findings from stored edges only; no
  risk score, no multi-hop, no claim beyond the graph.

### 1.7 Threat intelligence — P6 design (design only)

- Cache rows keyed by (`source`, `key`, `sha256`) with
  `fetched_at`; sources CISA KEV, FIRST EPSS, MITRE ATT&CK,
  public CVE/NVD records. Join key is the CVE id
  (`ADVISORY.cve_id == EPSS.cve`); enrichment carries `epss`,
  `epss_percentile`, `epss_model_version`, `epss_score_date`.
  Freshness bound: an EPSS row with `score_date` > 7 days old is
  stale. **A source that cannot be fetched is `unknown`, never
  silently stale and never clean; absence from a source (KEV
  non-membership, no EPSS row, no CVE record) is a fact about
  that source's coverage, not a fact about the vulnerability.**
  Forbidden: presenting EPSS as a per-asset likelihood, combining
  EPSS with CVSS / KEV / severity into a merged score, or showing
  EPSS without its model version and score date. OSV is the
  retrieval pattern (genuine live retrieval, `ADVISORY_MAX_AGE_SECONDS`
  = 7 days); P6 is design-only, so P8's threat-intel triggers
  (§5, M4) are specified against the P6 cache-row shape and land
  when P6 lands — P8 does not implement the fetchers.

### 1.8 Notifications and audit

- `audit(db, actor, action, target_id, details)` writes
  `audit_events` (actor, action, target, details, created_at).
- `gaps_notify.notify` (`kind`, `title`, `body`, `link`,
  `record_id`, `dedupe_key`, `user_id`): the existing pattern
  notifies once per monitor per day (`collector_stale:<monitor_id>:
  <date>`) for a blocked monitor. P8 reuses this helper and its
  dedupe discipline; it does not invent a second channel.

## 2. Change detection

Change detection is **dependency-scoped**: a change is a difference
between two content hashes of one dependency — one edge, one
principal record, one finding, one cache row, one file — never "the
inventory changed" as an undifferentiated event. The detector
computes a change set (a list of changed dependency ids, each with
its before/after hash and its kind) and hands it to §4's rule. It
never decides invalidation itself.

The hash functions are the ones the codebase already uses:
canonical SHA-256 of the record JSON (`canonical_sha256`, as
`_drift` and the submission binding use it); AST dump for code
declarations (`refinement_scope.py`); `projection_sha256` for a
whole graph response (`with_current_attribution`). No new hash
function is introduced.

### 2.1 Signal families

| # | Family | Signal (what is hashed / compared) | Counts as a change | Source of truth |
|---|---|---|---|---|
| S1 | Identity drift | One principal record: canonical hash of its `arn` + identity / session / boundary / trust policies + coverage | Any hash difference: principal added, removed, or any policy document or coverage flag changed | Inventory payload `principals[]` (per-record hash, as `_drift` does); contract `recovery_principal_arn` / `compromised_principal_arn` fields |
| S2 | Network drift | One resource record (canonical hash) + one payload relationship record (canonical hash, duplicates preserved) | Any hash difference in a resource or relationship that describes network-reachable structure (see §2.2) | Inventory payload `resources[]` / `relationships[]`; `CollectedResource` / `ResourceObservation` change kinds per run |
| S3 | Vulnerability drift | One finding: (advisory, component, version, severity, fixed_version); one scan: target + tool + component/finding counts + `correction_notice` | Finding added / removed / changed; `fixed_version` changed; a scan corrected (`correction_notice` set); an advisory refresh propagated a finding change | `VulnerabilityFinding` rows; `SbomScan` rows; `AdvisoryCache` payloads (`ADVISORY_MAX_AGE_SECONDS` = 7 days) |
| S4 | Threat-intel drift | One P6 cache row: (`source`, `key`, `sha256`, `fetched_at`) | Row added / removed / content hash changed; `fetched_at` past its freshness bound (EPSS `score_date` > 7 days); fetch failure (→ `unknown`, never clean) | P6 cache rows (when P6 lands); until then, S4 has no rows and reports nothing — it never fabricates a signal |
| S5 | Graph / evidence drift | One edge: (`id`, `status`, `evidence_kind`, `evidence_id`, `last_verified_at`); one projection: `projection_sha256` | Edge status changed (`active` → `superseded` / `invalidated`); edge re-attributed (B8: `evidence_id` rewritten); run/source deleted (provenance → `unknown` per F-B); projection digest changed with an unchanged edge-id set (attribution drift, M10) | `domain_relationships` rows; `inventory_security_graph` response digest |
| S6 | Engine / refinement drift | Pinned declarations (AST dump); checker / model files (sha256); bounds and caps (values); Z3 version; engine commit | Any P4 trigger T1–T7 (§5) | `refinement_scope.py` fingerprint; manifest checker (§A.2); `recovery_properties.py` / `external_recovery_model.py` hashes |

### 2.2 Network drift — an honest scoping note

The store has **no dedicated network-topology model**: there is no
`CONNECTED_TO` or `RUNS_ON` edge type in the 15 `REL_TYPES`, no
interface / endpoint node type in the 12 `ENTITY_TYPES`, and no
network resource type among the 21 `Resource.type` values (the
closest are `service`, `ec2_instance`, `container`). Network
structure in this system is carried by resources plus
`DEPENDS_ON` / `CONTAINS` relationships plus the payload's
`relationships[]` list and `gaps[]` entries naming blocked
network services. Network drift is therefore defined over those
records: a change to a `service` / `ec2_instance` / `container`
resource, or to a `DEPENDS_ON` / `CONTAINS` relationship, or to a
gap naming a network service, is a network-drift signal. The
classifier is a **kind list, not a redefinition**: when P2's
network collectors add network entity types, their kinds are added
to the list; the rule (hash difference = change) does not change.
P8 does not invent a network model, and a network question the
store cannot answer is reported `unknown`, never bridged.

### 2.3 What counts as a change, and what is ignored as noise

| Observation | Classification | Reason |
|---|---|---|
| A record's canonical hash differs (content changed) | **Change** | The fact the result depended on is a different fact now |
| A record added or removed | **Change** | The dependency set itself changed |
| An edge's `status` changed, or its `evidence_id` rewritten (B8) | **Change** | Lifecycle / attribution changed; dependent citations name the old evidence |
| A run or source deleted (provenance → `unknown`) | **Change** | The origin signal is gone; the F-B rule applies |
| A pinned declaration changed, a bound/cap changed, Z3 changed, the engine commit advanced | **Change** (T1–T7) | The verification machinery changed; records citing it are stale |
| A TI cache row's content hash changed, or its freshness bound passed, or its fetch failed | **Change** (S4) | Enrichment changed or became `unknown` |
| Pure reordering of records in a payload (no content change) | **Noise — recorded, not invalidating** | The graph projection is order-insensitive (nodes are a set; `_drift` lists reordering separately as `ordering_changed` and the review's binding is the stricter rule — P8's classifier does not weaken the review, it scopes it) |
| A timestamp-only change: a re-collection with identical resources / principals / relationships but a new `collected_at` | **Freshness event, not an invalidation** | No node or edge changed; only `as_of` / `inventory.collected_at` move. It updates the freshness attestation and resets the comparison-age clock; it invalidates nothing. (Contrast the review, where any content change including timestamps requires reanalysis — the review's rule stands; P8's classifier says which results that reanalysis must cover.) |
| Telemetry events, job progress, monitor policy edits that do not change the watched analysis / source | **Noise — admin / operational, recorded in audit** | A monitor `revision` bump is an admin action with its own audit row; it re-baselines the monitor, it is not drift |
| A new collection run with zero discovered / new / changed / removed counts | **No change** | The run's counts are the detector's own evidence of no change; the run is recorded, nothing is invalidated |

**Two traps the classifier must not fall into.** (a) The review's
`inventory_changed` fires on *any* content difference, including
timestamps and order. P8's classifier is *not* the review: it
classifies per dependency so that a timestamp-only re-collection
does not invalidate 500 findings. The review still runs and still
returns `reanalysis_required` on such an input — P8's job is to say
which results that reanalysis must actually recompute. (b) An
advisory refresh **propagates** findings but deliberately does **not**
restore invalidated edges (plan §1.2: a refresh is cache-derived,
weaker evidence than a fresh scan). A refresh that changes a finding
is therefore a change (S3), and an invalidated edge stays
invalidated until a fresh scan re-verifies it as a new row under a
bumped `source_version` (`restore_invalidated_edges`). P8 never
treats a refresh as a restoration.

## 3. The dependency map — what each verified result depends on

Every verified result P8 tracks carries a **manifest**: the list of
its dependencies (each with its identity and content hash at
verification time), the engine commit and fingerprint it was verified
against, and its state. The manifest is the P4 §A.2 schema,
extended from files to stored rows and edges. A result without a
manifest cannot be preserved — it is `unknown` until it is
re-run and manifested.

```json
{
  "record": "exposure-finding:<advisory>:<component>:<scan>:<release>",
  "record_kind": "exposure_finding | formal_property | policy_certificate | recovery_dependency | analysis_verdict | monitor_verdict",
  "engine_commit": "<commit>",
  "engine_fingerprint": "<sha256 or null when not engine-derived>",
  "dependencies": {
    "edge:<edge-id>": {"status": "active", "evidence_kind": "sbom_scan", "evidence_id": "<id>", "sha256": "<edge-row hash>"},
    "finding:<advisory-id>": {"sha256": "<finding-row hash>"},
    "inventory:<inventory-id>": {"payload_sha256": "<sha256>"},
    "contract:<contract-id>": {"version": 3, "body_sha256": "<sha256>"},
    "file:backend/validation/recovery_properties.py": "<sha256>"
  },
  "state": "current | stale | withdrawn | unknown"
}
```

| Result | Depends on (each entry hashed at verification time) |
|---|---|
| Exposure finding (P3 slice 1) | Its 3 chain edges (ADVISORY—AFFECTS→COMPONENT, SBOM_SCAN—CONTAINS→COMPONENT, RESOURCE—HAS_SCAN→SBOM_SCAN) by edge id + status + evidence id; the advisory node (severity, fixed_version); the scan row (target, tool, `correction_notice` absence); the release resource record; the inventory payload hash. **Not** on TI enrichment (S4 changes annotate the finding, they do not invalidate it — see §5 M4), **not** on any principal, **not** on any contract |
| Formal property verdict (P4 checker: EF / AF / AG / EF≤k on one model) | The checker file (`recovery_properties.py` sha), the model file that built the transition system (sha), the bounds in force (`MAX_STATES`, `MAX_TRANSITIONS`, `MAX_KILLING_SETS`, `Bounds` / `ContainmentTiming` values), the Z3 version, the engine fingerprint at run time, the 42/33-case crosscheck record it cites (by record hash) |
| Policy certificate (2.0 `verify_strategy_certificate` replay) | The certificate dict itself; the original snapshot (payload hash); the frozen contract (body hash + version); the bounds; the original timing window (baseline `collected_at` + `deadline_ticks` + `sessions_valid_through_tick`); the verifier version (`EVIDENCE_REVIEWER_VERSION`) |
| Recovery dependency (contract edges PROTECTS / BACKS_UP / RECOVERS_VIA; recovery plans) | The contract body hash + version (`workload_id`, `backup_ids`, recovery principal ARNs); the workload / recovery-point / principal records the edges cite; the engine fingerprint (plans are computed by `plan_recovery`); the recovery-point usability facts (backup vault, KMS key records) |
| Analysis verdict (1.0 / 2.0 assessment of a contract) | The snapshot inventory (payload hash); the contract body + version; the engine fingerprint; the bounds; the analysis's own `result` hash (killing sets, verdicts) |
| Monitor verdict (`evidence_matches` for one monitor run) | The certificate; both snapshots (payload hashes); frozen + current contracts; the timing window; the monitor policy (revision, interval, max age); the submission (source sequence + payload hash) |

**Dependency closure.** A result's dependents are the results that
cite it: an exposure finding depends on its chain edges; a blast
radius (P3 slice 4) depends on the findings it aggregates; an
attack path (slice 2) depends on every hop edge; a monitor verdict
depends on the certificate it replays; a policy certificate depends
on the analysis verdict it certifies. Invalidation walks the
closure: invalidating a dependency invalidates every dependent.
The closure is computed from the manifests (each manifest names its
dependencies; the reverse index is built at requalification time,
§6.2) — it is never hand-maintained.

## 4. The invalidation-vs-preservation rule

**The rule.** A previously verified result is **preserved** if and
only if **all four** hold, each checked, not assumed:

1. **No dependency changed.** Every dependency listed in its
   manifest recomputes to the same hash as at verification time
   (edge rows, finding rows, inventory payload, contract body,
   files, bounds values, Z3 version — §3).
2. **No trigger fired for its scope.** No trigger in §5 whose
   scope includes this result has fired since verification.
3. **Its freshness window still holds.** TTLs and age bounds have
   not elapsed: edge freshness (CONTAINS / AFFECTS 604,800 s),
   advisory age (`ADVISORY_MAX_AGE_SECONDS` 7 days), TI freshness
   (EPSS `score_date` ≤ 7 days), comparison age
   (`max_snapshot_age_seconds`), and the original timing window
   (`deadline_ticks` / `sessions_valid_through_tick` from the
   baseline `collected_at`).
4. **Its evidence still exists with the same identity.** Every
   evidence row and edge the result cites still exists; a deleted
   run / source (provenance → `unknown`) or a superseded /
   invalidated edge fails this condition — deletion is never
   treated as "no change".

If any one fails, the result is **`stale`** (invalidated). A stale
result is excluded from every "current" count, is never cited as
evidence for anything else, and is shown only with its stale reason
(see §7). It becomes `current` again only by being **re-run**
(§6) and re-recorded with a fresh manifest — never by the passage
of time, never by a newer unrelated verification, never by an
operator's assertion.

**States.** `current` → `stale` (on a failed check or a fired
trigger) → `requalified` (re-run, verdict unchanged, fresh
manifest) or `withdrawn` (re-run, verdict changed / refuted, or
the evidence is gone and cannot be re-run). `unknown` is the
state of a result whose dependencies cannot be checked at all
(manifest missing, evidence rows unreadable, checker unavailable)
— it is never preserved, and a re-run is required before it can
be cited. State transitions are recorded in the requalification
run row (§7); the original verification record is never rewritten.

**What preservation does NOT require.** A preserved result does
not need its *neighbours* to be unchanged — only its own
dependency set. A finding for advisory A is preserved when
advisory B gains a finding; an analysis verdict is preserved when
an unrelated inventory is re-collected. That is the whole point of
dependency scoping: the blast radius of a change is the closure
of its dependencies, not the workspace.

**What preservation DOES require that is easy to miss.** (a) The
check must recompute hashes — a result is not preserved because
no change was *reported*; unreported change is the failure mode
this design exists to close. (b) A result that cites a *record*
(the 42-case crosscheck, a certificate) is stale when that record
goes stale, even if its own direct dependencies are untouched —
the closure rule (§3). (c) A result verified against engine
commit X is stale when the engine advances past X (T7), even if
no file in its dependency list changed — the commit is itself a
listed dependency.

## 5. Requalification triggers

Each trigger fires **requalification_required** for its scope; a
triggered result is `stale` until the stated re-run completes.
Triggers are checked by the change detector (§2), the manifest
checker (§3 / P4 §A.2) and the test suite — not by inspection.
The P4 triggers T1–T7 are adopted unchanged and mapped to P8
scopes; the M-triggers are P8's own.

| # | Trigger | Scope | Invalidates | Required re-run |
|---|---|---|---|---|
| M1 | Identity drift (S1): a principal record hash changed, a principal added / removed | Recovery dependencies citing that principal (RECOVERS_VIA edges, recovery plans); attack paths with a principal hop; monitor bindings naming the principal | Re-run recoverability verification for the affected contracts; re-derive the affected paths. Exposure findings are **not** invalidated by M1 alone (their chain cites no principal) — unless the principal change is also a contract change (M7), which fires separately |
| M2 | Network drift (S2): a resource / relationship hash changed in network-reachable structure | Exposure findings whose chain includes the changed resource; attack paths / blast radius touching it; analyses whose snapshot includes it | Re-correlate exposure for the affected advisories / releases; re-derive the affected paths / radius; the affected analyses go through the review (`inventory_changed`) and reassessment |
| M3 | Vulnerability drift (S3): finding added / removed / changed; `fixed_version` changed; scan corrected; advisory refresh propagated a change | Exposure findings for that (advisory, component); analyses flagged stale by the sync (E08 triple rule); the scan's AFFECTS / CONTAINS edges | Re-correlate exposure for the advisory; queue one reassessment job per (analysis, advisory, version) triple; a corrected scan re-runs `requalify_osv_scans` semantics (defective scan reset, edges invalidated — never silently restored) |
| M4 | Threat-intel drift (S4): KEV membership added / removed; EPSS score / model version / score date changed; CVE record changed; TI fetch failed | **Enrichment only.** The exposure finding's TI annotations are marked stale (or `unknown` on fetch failure); any P6-derived prioritization is invalidated | Re-fetch / re-annotate the affected findings; re-run whatever P6 consumer derived a verdict from the changed row. **M4 does not invalidate the finding's existence** — the chain is OSV/scan evidence, not TI. If a future P6 slice derives a verdict from TI, that verdict is invalidated by M4; until then, M4's scope is annotation |
| M5 | Formal property invalidation (S6 / T1–T7): fingerprint trip, checker / model / bounds change, Z3 change, engine commit advance | The crosscheck record(s) citing the changed dependency; every formal verdict citing those records | Re-run the full crosscheck suite (§4 of the P4 design); recompute the fingerprint; record the new pin only after a reviewer confirms the change is intended (T1) |
| M6 | Certificate invalidation: `certificate_invalid` on replay; contract changed; original window elapsed (`original_deadline_elapsed` / `original_sessions_elapsed`) | The monitor's `evidence_matches` verdict; anything citing the certificate | The monitor's next run re-reviews from frozen inputs (it already does — `execute_monitor_review` replays every run); the certificate is never "re-validated" by assertion — a new assessment is required for a new certificate |
| M7 | Policy reassessment: contract version changed; contract body changed; hardening candidate / iteration caps changed | Policy certificates for that contract; containment verdicts (hardening recommendations) for that contract | Re-run policy synthesis for the affected contract (P5 owns the synthesis; P8 triggers it and records the invalidation). A re-synthesized policy is a new certificate, never an edit of the old one |
| M8 | Recovery dependency reassessment: contract body changed (`workload_id`, `backup_ids`, principal ARNs); backup vault / KMS key record changed; recovery point became unusable | Recovery plans for the affected contract; RECOVERS_VIA / PROTECTS / BACKS_UP-derived results | Re-run recoverability verification (`verify_recoverability`) for the affected contract against the changed dependency set; re-derive the killing sets |
| M9 | Evidence deletion: a collection run / data source deleted; an edge superseded / invalidated | Every result citing the deleted evidence or edge (provenance → `unknown` per F-B) | Re-run against the surviving evidence; if the evidence cannot be re-established, the result is `withdrawn`, not preserved. Deletion is never treated as "no change" |
| M10 | Graph attribution drift (S5): projection digest changed with an unchanged edge-id set | Results citing evidence ids (their cited evidence changed identity under B8 re-attribution) | Re-run the affected correlations / verifications against the current attribution; record the new evidence ids in the fresh manifest. (F-C's per-edge `reattributed` flag does not exist — the digest is the only signal, and this trigger is the reason P8 needs it. If a later increment implements F-C, M10 narrows to the flagged edges.) |
| T1 | Any pinned `SEMANTICS` declaration changes | Fingerprint verdict; all records citing the fingerprint | As M5; new pin only after reviewer confirmation |
| T2 | Any transitive callee of a pinned declaration changes (once the §A.1 call-closure test exists) | Fingerprint verdict | As M5 |
| T3 | Any bounds / default / cap change | All crosscheck records + audit bounds table | Full crosscheck suite **and** the audit's bounds table updated; a cap change can turn a former `complete` into `unknown` without any semantic change |
| T4 | Z3 version change, solver-timeout change, new solver call site | All symbolic (`bounded_smt`) results + audit risk R1 | Full crosscheck suite; re-check every symbolic witness still replays |
| T5 | Any change to `backend/validation/` checkers or to the external / extended model files | The crosscheck record(s) that use them | Re-run the affected validator; the record is stale until its pinned hashes match again |
| T6 | Any change to a case generator | The record that generator feeds | Re-run the affected validator; new cases carry hand-computed expectations, never expectations copied from a checker run |
| T7 | The engine commit advances past the commit recorded in a manifest | Every record naming that commit | Full crosscheck suite against the new commit; a record never silently carries forward across a commit |

**What a trigger does not do.** A trigger never *discharges* an
obligation. Re-running the suite after M5 restores the record to
`current`; it does not discharge R2 (oracle-to-predicate transfer),
R3 (handoff callers / provider behavior), or any of R1–R7. Those
are discharged only by the evidence named for each of them in the
composition theorem — a fingerprint match and a green crosscheck
are necessary preconditions for *re-running* that evidence, not
substitutes for it. (P4 design §A.3, adopted verbatim.)

## 6. Incremental requalification

### 6.1 The algorithm

Incremental requalification is a bounded recomputation: re-run
exactly the results whose dependencies intersect the change set,
plus the closure of their dependents — and prove that everything
else is preserved by §4's rule. Six steps, in order:

1. **Compute the change set.** Run the §2 detector over the new
   evidence (a new submission, a new collection run, a new scan, a
   TI refresh, a code change): per-dependency before/after hashes.
   The change set is a list of changed dependency ids with kinds,
   never a bare "something changed". If the change set cannot be
   computed (no baseline hashes, manifest missing), stop: fall
   back to a full re-run (§8), do not proceed incrementally.
2. **Map the change set to affected results.** Build the reverse
   index (§6.2) from result manifests: dependency → results. The
   affected set is the change set's image under that index, closed
   under dependents (§3). Everything outside the affected set is
   a *candidate* for preservation — it is preserved only after
   step 3 checks it.
3. **Check preservation positively.** For every result outside
   the affected set, recompute its manifest hashes and verify
   §4's four conditions. This is the step that makes the
   increment sound: preservation is established by recomputation,
   not by "it wasn't in the affected set". A result whose hashes
   cannot be recomputed (evidence row unreadable) is `unknown`,
   not preserved.
4. **Mark stale.** Every affected result moves to `stale` with
   its trigger and its change-set entries recorded. Stale results
   leave every "current" count immediately, before any re-run —
   a result is never shown as current while its re-run is pending.
5. **Re-run only the affected computations**, with the exact
   function per result type (§6.3). Each re-run is bounded by the
   same limits as the original computation (finding cap 500,
   checker MAX_STATES / MAX_TRANSITIONS, review timeout 2.0 s);
   a re-run that exceeds its bound returns `unknown` for that
   result, never a partial verdict.
6. **Record.** Write one requalification run row per affected
   result (§7) with a fresh manifest; update the result's state
   to `requalified` (verdict unchanged) or `withdrawn` (verdict
   changed / refuted / evidence gone). Notify (§7). The original
   verification record is never rewritten.

### 6.2 The dependency index

The index is **built at requalification time from the manifests**,
not maintained as a separate live structure (a live index would
itself need invalidation logic, and would be a second source of
truth). The build scans result manifests in the workspace and
inverts dependency → result ids. Bounds: findings are capped at
500 per inventory (P3 slice 1); analyses, contracts, monitors
and certificates are bounded by the workspace's stored rows; the
index build itself is capped (proposed: 10,000 manifest entries
per requalification run — an implementation constant to be set
from measurement, §8.3). **If the scan exceeds its bound, the
run aborts to a full re-run** (§8) — a partial index is never
used to claim preservation. The index is an in-memory structure
of one run; it is not persisted, and it is not cited as evidence.

### 6.3 What "re-run" means, per result type

| Result | Re-run (exact function, no substitute) |
|---|---|
| Exposure finding | `correlate_exposure` on the current graph response, restricted to the affected advisories / releases (the correlation is pure over a graph response, so the restriction is a filter on its input, not a change to the function); the re-run must cite the same chain shape (3 edges + evidence ids) or the finding is `withdrawn` |
| Formal property verdict | `check_recovery_properties` + `bounded_failure_check` on the affected model, with the same bounds; the crosscheck record is re-generated by the affected validator (`validate_recovery_properties.py` / `validate_extended_recovery_models.py`) and re-recorded — a stale record is never edited in place |
| Policy certificate | `verify_strategy_certificate` replay against the original frozen inputs (the review's replay); a changed contract requires a **new** assessment and a new certificate, never a patched one |
| Recovery dependency | `verify_recoverability` for the affected contract against the changed dependency set; killing sets recomputed (`_minimum_cost_killing_set` — deadline-guarded on the Mac, see the amendment note: the re-run inherits a timeout-guarded call whose guard is unpinned (V-1), and P8's extended fingerprint table pins the declaration so the guard is covered by change detection) |
| Analysis verdict | A fresh analysis job for the contract (the `reassessment` job kind's path: queue a fresh analysis, never re-queue itself) |
| Monitor verdict | The monitor's next scheduled run (`execute_monitor_review` on frozen inputs); a monitor whose certificate is invalidated cannot return `evidence_matches` until a new assessment produces a new certificate |

### 6.4 Scheduling — reuse the monitor scheduler, do not build a second one

Requalification jobs are queued through the same machinery as
monitor reviews: `queue_due_monitors`' CAS ownership,
`active_job_id` discipline, coalescing of missed periods, and
the 50-job queue cap. The new job kind is
**`p8_requalification`** (18 characters — `Job.kind` is
`String(20)`). Its params bind the run the way monitor jobs bind
theirs: `{trigger, scope, change_set_sha256, affected_result_ids,
manifest_hashes, inputs_sha256}` — the params are hashed at queue
time and verified at execution time (the `prepare_monitor_job` /
`execute_monitor_review` pattern: freeze everything, bind it,
replay only the frozen inputs). A requalification job that finds
its frozen inputs changed fails with `unknown`, it does not
re-read live state. The existing `requalification` kind (OSV scan
reset, worker.py:423) is untouched; the two kinds must not be
confused in code, logs, or the UI — the old kind resets scans,
the new kind re-runs results.

A requalification job never queues another requalification job:
if a re-run's own inputs change mid-run, the job fails
`unknown` and the next scheduled pass picks it up. No
requalification loop can form — the same rule as the
`reassessment` job's no-self-requeue rule.

## 7. Notifications, audit records, verification history

### 7.1 What is recorded per requalification

One **requalification run row** per affected result (new table
`p8_requalification_runs`, migration 0024, §9):

| Field | Contents |
|---|---|
| `id`, `created_at`, `finished_at`, `duration_seconds` | Identity and timing |
| `trigger` | The trigger id (M1–M10 / T1–T7) that fired |
| `change_set` | The changed dependency ids + kinds + before/after hashes (hashes only — never secret content: no policy documents, no ARNs beyond the redacted ids the graph already returns, no payload bodies) |
| `result_id`, `result_kind` | The affected result |
| `state_before`, `state_after` | `current` → `stale` → `requalified` / `withdrawn` / `unknown` |
| `re_run_inputs_sha256` | Hash of the frozen re-run inputs (params binding, §6.4) |
| `re_run_output` | The re-run's verdict + its fresh manifest (dependencies + hashes + engine commit + fingerprint) |
| `verdict_changed` | Boolean — the finding that matters most to the reader |
| `actor` | `system` (scheduled / triggered) or the user id that queued it |
| `job_id` | The `p8_requalification` job that ran it, or null for a synchronous check |

Plus audit rows via `audit()`: `p8.requalification.started`
(job queued, trigger, change-set hash), `p8.result.stale`
(result id, trigger, reason), `p8.result.requalified` /
`p8.result.withdrawn` (result id, verdict_changed),
`p8.requalification.completed` (run id, counts:
affected / requalified / withdrawn / unknown). A blocked
requalification (frozen inputs changed, index bound exceeded,
queue full) writes `p8.requalification.blocked` with the reason
and falls back to a full re-run — the block is itself audit
evidence, never a silent skip.

### 7.2 Who is told

- **Workspace owner**: every requalification that withdraws a
  result or changes a verdict (notify `p8.verdict_changed`,
  dedupe once per result per day — the `collector_stale`
  dedupe pattern). A requalification that requalifies everything
  unchanged is recorded in audit + history, not notified —
  notification fatigue is a real failure mode, and an unchanged
  verdict is not news.
- **The monitor creator**: monitor-scoped events (certificate
  invalidated, monitor verdict moved to `unknown`), via the
  monitor's existing notification path.
- **Collaborators / reviewers**: read access to the history (same
  role gates as the graph routes: reviewer and collaborator read
  200; no action). Notifications are read-only signals, never
  actions — a notification never authorizes execution, collection,
  or a policy change.
- **In the UI** (P7 pages, no new page in P8): stale findings
  appear in the Exposure Management page's stale section with
  their trigger and reason, excluded from the current findings
  count; checker / certificate staleness appears on the Formal
  Verification page with the trigger and the re-run state. P8
  specifies the data the pages read (`state`, `trigger`,
  `reason`, `re_run_output`); the pages' rendering is P7's
  follow-up, not smuggled into P8.

### 7.3 Verification history

History is the run rows themselves, append-only, keyed by result
id: for any result, its history is the ordered list of its run
rows (state transitions + manifests + verdicts). The original
verification record is never edited; a re-run appends. A result's
current state is the latest run row's `state_after` — a single
read, no reconstruction. History is retained with the workspace
(no retention cap in this design; a cap is a P11 / operations
decision, and any cap must archive, never delete, the rows that
a qualification record cites).

## 8. Incremental vs complete verification

### 8.1 When incremental is sound

Incremental requalification is sound **iff** all four hold for
the run:

1. The change set is complete: every dependency that changed is
   in it (the detector ran over all six signal families, §2, with
   no family skipped and no baseline missing).
2. The affected set is the exact image of the change set under
   the dependency index, closed under dependents (§3, §6.2) —
   no affected result omitted, no result re-run unnecessarily
   (unnecessary re-runs are wasteful, not unsound, but they are
   counted and reported).
3. Every result outside the affected set passed §4's positive
   preservation check (hashes recomputed, all four conditions
   verified).
4. The re-runs used the exact functions of §6.3 with the same
   bounds as the original computations, and their outputs were
   recorded with fresh manifests.

The soundness claim is therefore a **checkable property of a
run**, not a property of the design: a run that satisfies 1–4
produces the same verdict set as a complete re-run on the same
inputs. That claim is established by the experiment in §8.3, not
asserted here.

### 8.2 When a full re-run is required

A full re-run (complete verification: the whole crosscheck suite,
the whole exposure correlation, all monitor reviews due, all
analyses re-assessed as flagged) is required — incremental is
**not** attempted — when any of these holds:

1. **The change set cannot be bounded.** Baseline hashes
   missing (a result without a manifest), a signal family
   unrunnable, or the detector itself errored. (Fail-closed, rule
   5.)
2. **The verification machinery changed.** Any of T1 / T2 / T4 /
   T7: a pinned declaration, a transitive callee, the Z3 version
   or solver timeout, or the engine commit changed. The
   incremental shortcut's own correctness depends on that
   machinery, so the shortcut cannot vouch for itself — the full
   suite re-runs (M5).
3. **A preserved result's dependency cannot be proven disjoint
   from the change set.** The index scan exceeded its bound
   (§6.2), a manifest is unreadable, or an evidence row is
   missing. Unknown, not preserved — and the run goes full.
4. **The soundness experiment disagrees.** An incremental run
   whose verdict set differs from a spot-check complete run on
   the same inputs (§8.3) disables incremental mode for that
   scope until the disagreement is explained and fixed. A
   disagreement is a defect in the increment, never a rounding
   difference.
5. **On schedule, as a backstop.** A periodic complete
   verification runs regardless of drift — proposed: on every
   engine-commit advance (T7, automatic) and on a calendar
   cadence set by configuration (proposed default: weekly; the
   cadence is a GPT 2 ruling, §13). The scheduled full run is
   the control that catches detector blind spots (changes no
   signal family sees).

### 8.3 The measurement plan (what is measured; no numbers invented here)

P8 defines the experiment; P10 ("Full versus incremental
verification") runs the formal evaluation. The experiment, on a
seeded disposable chain (the P9 lab chain, once it exists; until
then the E-series-style stage chain — seeded inventories,
contracts, analyses, scans, monitors):

1. Seed the chain; run **complete** verification; record the
   verdict set V_c and the wall time T_c (plus rows re-read and
   results re-computed).
2. Apply one drift event from each family (S1–S6, one at a time);
   run **incremental** requalification; record the verdict set
   V_i, the wall time T_i, the change-set size, the affected-set
   size, and the preserved count.
3. Run **complete** verification again on the same post-drift
   inputs; record V_c'.
4. **Acceptance: V_i == V_c' exactly** (same verdicts, same
   states; ordering excluded). Any difference fails the
   increment, whatever T_i / T_c says. Report T_i / T_c as a
   ratio with the change-set and affected-set sizes — a speedup
   number without those sizes is meaningless.
5. Repeat for a multi-family drift event (two families at once)
   and for a no-op drift event (timestamp-only re-collection):
   the first must still satisfy V_i == V_c'; the second must
   invalidate nothing (affected set empty, preserved count =
   total).

**Measured baselines available today (the only numbers this
design cites):** 42-case crosscheck ~5.2 s on this VM, 1.67–3.03 s
on the Mac; extended 33-case crosscheck 0.23 s; review replay
timeout 2.0 s, max_states 20,000; full VM backend baseline
5,457 passed / 29 skipped / 29 failed / 460 errors of 5,975
(2026-12-06 — every non-pass classified, none an app defect);
finding cap 500; graph caps 2,000 nodes / 4,000 edges / 2 MiB.
Every other cost (index-build time, incremental wall time per
change-set size, notification volume) is **to be measured at
implementation** and reported with the numbers, not estimated
here.

## 9. File list (implementation increment)

Base: the Mac tree at 1691755+ (head 0023). All files below are
new or extend existing Mac files; no file outside this list is
touched. The P4 §A.1 extended `SEMANTICS` table is P8's first
dependency — it lands first, as its own increment, before any
trigger code reads it.

| File | Change |
|---|---|
| `backend/validation/refinement_scope.py` | Extend `SEMANTICS` per P4 §A.1 (named declarations in `recoverability.py`, `hardening.py`, `analysis.py`, `policy.py`, `gaps_recovery.py`, `schemas.py`, `validation/`); add the call-closure test (a test that fails when a pinned declaration's callee is unpinned and unlisted); recompute + record the new reviewed pin only after reviewer confirmation (T1) |
| `backend/validation/manifests.py` (new) | Manifest schema (§3) + manifest checker: recompute hashes, report `current` / `stale` / `missing` per record; the generator file is a listed dependency of its own record (closes the SHA256SUMS gap, P4 §A.2) |
| `backend/app/change_detection.py` (new) | The §2 detector: per-dependency hash comparison over S1–S6; the noise table (§2.3) as code; returns the change set (ids + kinds + before/after hashes) |
| `backend/app/requalification.py` (new) | The §6 algorithm: reverse-index build (§6.2), the §4 preservation check, stale marking, per-type re-runs (§6.3), run-row recording (§7.1) |
| `backend/app/worker.py` | One new job-kind branch: `p8_requalification` (§6.4). The existing `requalification` (OSV reset) and `reassessment` branches are untouched |
| `backend/app/evidence_monitoring.py` | Wire requalification runs into the monitor path only where a monitor verdict is the affected result (M6): the monitor's next run re-reviews; no change to `prepare_monitor_job`, `execute_monitor_review`, `queue_due_monitors`, or the CAS discipline |
| `backend/app/main.py` | Read-only routes only: `GET /api/v4/requalification/history/{result_id}` (history, §7.3) and `GET /api/v4/requalification/runs` (list, filtered by trigger / state). No new edge-writing endpoint; no POST/PUT/DELETE on any graph route |
| `backend/migrations/versions/0024_*.py` (new) | One new table: `p8_requalification_runs` (§7.1). Both dialects (SQLite batch mode where a CHECK rewrite is needed — none is expected). Downgrade drops only this table. **0023 is untouched.** |
| `backend/app/database.py` | One new model (`P8RequalificationRun`) + its CHECK constraints only. No change to any existing model |
| `backend/tests/test_p8_change_detection.py` (new) | §10, group A |
| `backend/tests/test_p8_requalification.py` (new) | §10, groups B–C |
| `backend/tests/test_p8_soundness.py` (new) | §10, group D (the §8.3 experiment as tests) |
| `backend/tests/test_p8_history.py` (new) | §10, group E |

**Not** in the file list: `security_graph.py` (read-only for P8 —
the graph is an input, and M10 reads its digest; no projection
change), `relationships.py` (no enum change), `schemas.py` (no
schema change — the F-J validator already constrains ARNs),
`evidence_reviews.py` (the review's whole-input rule stands;
P8 scopes it, it does not edit it), any frontend file (P8
specifies the data the P7 pages read; rendering is P7's
follow-up), any fetcher (P6 owns TI retrieval).

## 10. Test list

All tests run in a fresh disposable workspace on SQLite, with the
real collector / worker / import paths — no mocks of the writer,
no hand-written edge rows, no seeded manifest rows written by
hand. Fixtures use the genuine E03 OSV data (PyYAML 5.3.1
GHSA-8q59-q68h-6hv4; requests 2.31.0 GHSA-9wx4-h78v-vm56) and
the P3 exposure fixtures' shape.

- **A. Change detection** (`test_p8_change_detection.py`): (a) a
  principal policy change is detected as S1 with the changed
  record's before/after hash; (b) a pure reordering of principals
  is reported as `ordering_changed` and invalidates nothing;
  (c) a timestamp-only re-collection is a freshness event and
  invalidates nothing; (d) a `fixed_version` change is detected
  as S3; (e) a scan `correction_notice` is detected as S3; (f) a
  deleted run yields provenance `unknown` (F-B) and is detected
  as S5; (g) an advisory refresh that changes a finding is S3,
  and an invalidated edge stays invalidated after the refresh;
  (h) a TI cache-row hash change is detected as S4, and a fetch
  failure reports `unknown`, never clean (runs only when P6
  lands; until then the test asserts S4 reports nothing).
- **B. Invalidation and preservation** (`test_p8_requalification.py`):
  (a) an M2 change invalidates exactly the findings whose chain
  includes the changed resource, and preserves the rest (hashes
  recomputed, §4); (b) an M3 `fixed_version` change invalidates
  the finding for that advisory and preserves findings for other
  advisories; (c) an M4 EPSS change annotates the finding stale
  and does **not** invalidate its existence; (d) an M9 deletion
  invalidates every result citing the deleted evidence, and the
  result is `withdrawn` when the evidence cannot be
  re-established; (e) a fingerprint trip (pinned declaration
  edited) invalidates the dependent crosscheck record and forces
  requalification (M5/T1); (f) a stale result is excluded from
  current counts and shown only with its stale reason.
- **C. Jobs, audit, history** (`test_p8_requalification.py` /
  `test_p8_history.py`): (a) a `p8_requalification` job re-runs
  only the affected results and records one run row per result
  with a fresh manifest; (b) frozen inputs changed mid-run →
  job fails `unknown`, no live re-read; (c) a requalification
  job never queues another requalification job; (d) audit rows
  exist for started / stale / requalified / withdrawn /
  completed, and a blocked run writes `p8.requalification.blocked`;
  (e) history for a result lists its state transitions in order
  and the original verification record is unedited; (f) the
  index-bound breach aborts to a full re-run (fail-closed).
- **D. Soundness** (`test_p8_soundness.py`): the §8.3 experiment
  as tests — (a) single-family drift (one per family S1–S6):
  incremental verdict set == complete verdict set; (b)
  multi-family drift: same equality; (c) no-op drift
  (timestamp-only): affected set empty, nothing invalidated;
  (d) a deliberately broken increment (a detector that drops
  one family) is caught by the experiment: verdict sets differ
  and the test fails. (d) is the test that proves the experiment
  can catch an unsound increment — an experiment that cannot
  fail proves nothing.
- **E. Regression**: the existing graph tests (42 after the P1
  close-out patches), the monitor tests, the review tests, and
  the exposure tests (19) still pass unchanged. The targeted
  regression set (graph + persisted relationships +
  recoverability + monitors + reviews) still passes.

## 11. Acceptance bar

The increment is accepted only when **all** of these hold, each
verified by GPT 2 (read the diff + tests in full, re-run or
witness a live run):

1. **No preserved verdict on stale evidence.** For every test
   drift event, every result that should have gone stale did,
   and no result that should have stayed current went stale
   (§10 B). A single preserved-on-stale case fails the
   increment.
2. **Soundness experiment green.** §10 D passes in full,
   including the negative control (d) — the experiment
   demonstrably catches an unsound increment.
3. **No weakened security, no fabricated evidence.** No new
   edge-writing endpoint; no finding, score, or verdict without
   a cited stored row; no `assumption` edge in stored data; no
   silent test suppression; no weakened test (any expectation
   change is the fix itself and is named in the report, as the
   Increment 0 F2/F3 changes were).
4. **0023 preserved.** The 0023 migration, the
   `EVIDENCE_SOURCE` enum, the MONITORS legs and their
   downgrade protections are byte-identical to the base
   (`git diff` shows no change); the 0024 migration upgrades
   and downgrades cleanly on both dialects, dropping only the
   new table.
5. **Diff discipline.** The diff is exactly the files §9 names.
   A `main.py` diff outside the two read-only routes, a schema
   diff outside the one new model, or any frontend diff fails
   the increment.
6. **Measured costs reported.** T_i / T_c with change-set and
   affected-set sizes, index-build time, and notification
   counts are reported with the numbers from the §8.3 runs —
   not estimated, not asserted.
7. **Filing.** A short report (what changed, the diff, the
   test output, the soundness numbers) is filed with GPT 2;
   the main chat gets a completion report ending YAYAYAY only
   after GPT 2's verdict. A failed verification stops the
   sequence — no next increment starts until it is fixed and
   re-verified.

## 12. Sequencing and ownership

- **First:** the P4 §A.1 extended `SEMANTICS` table + the
  call-closure test + the new reviewed pin (T1) — as its own
  increment, filed and verified before any trigger code reads
  the fingerprint. Nothing in P8 may cite a pin computed from
  the five-file table as evidence about any file outside it.
- **Second:** manifests (§3) + the manifest checker — the
  dependency lists must exist before any trigger can consult
  them. Existing verified results without manifests are
  `unknown` until re-run and manifested; there is no backfill
  by guessing.
- **Third:** the detector (§2) + the requalification algorithm
  (§6) + the job kind (§6.4), filed together (the detector
  without the algorithm has no consumer; the algorithm without
  the detector has no input).
- **Fourth:** notifications / audit / history (§7) + the two
  read-only routes, then the soundness experiment (§8.3) as the
  closing verification.
- **Ownership:** one active task per chat; explicit file
  ownership confirmed with GPT 2 before any edit; the Mac tree
  is touched only through the numbered-hold process (a direct
  ask starts the hold, never skips it); GPT Agent is the primary
  4.0 working agent — P8 implementation coordinates with it
  before touching shared files, and this design does not assign
  implementation to any chat.

### What stays out of P8

- Frontend work (P7 owns the pages; P8 specifies the data).
- TI fetchers (P6 owns retrieval; P8 specifies the trigger
  against the cache-row shape).
- Policy synthesis itself (P5 owns it; P8 triggers it and
  records the invalidation).
- The R1 solver timeout fix: already landed on the Mac — there is
  no hole for P8 to fix (see the amendment note). What stays out is
  re-litigating it; P8's extended fingerprint table pins the
  declaration instead, so the guard is covered by change detection
  (V-1).
- F-C's per-edge `reattributed` flag (recorded deviation — M10
  uses the projection digest; if a later increment implements
  F-C, M10 narrows to the flagged edges).
- Any change to the engine, the writer rules, the review's
  whole-input rule, or the r6 qualification (P11 re-qualifies
  the whole tree).

## 13. Open questions for GPT 2 (ruling required before implementation)

1. **Scheduled full re-run cadence** (§8.2.5): proposed weekly
   default + on every engine-commit advance. Rule the cadence,
   or rule that commit-advance-only is sufficient.
2. **Index-build bound** (§6.2): proposed 10,000 manifest
   entries per run, aborting to full re-run above it. Rule the
   number, or rule that the bound should be derived from
   measurement at implementation time.
3. **Stale presentation** (§4, §7.2): proposed — stale results
   are excluded from current counts and shown only in a stale
   section with trigger + reason. Rule whether any stale result
   may ever appear in a current count (the design's answer is
   no), and whether the exposure page's stale section is in
   P8's scope or P7's follow-up.
4. **M4's scope** (§5): TI drift invalidates enrichment only,
   not finding existence. Rule whether any TI change should ever
   invalidate a finding's existence (the design's answer is no
   while no P6 slice derives a verdict from TI).
5. **Monitor-verdict re-baselining** (§2.3): a monitor policy
   edit (revision bump) re-baselines the monitor and is not
   drift. Rule whether a policy edit should also invalidate
   the monitor's last verdict (the design's answer is no — the
   verdict was computed under the old policy and its history
   says so).

## Appendix — worked example (one drift event, end to end)

*Setup (seeded disposable chain, genuine E03 data):* inventory
with a `release_artifact` resource; SBOM scan of that release
finds requests 2.31.0 with GHSA-9wx4-h78v-vm56 (severity from the
advisory node; fixed version present); `correlate_exposure`
produces one finding F (advisory GHSA-9wx4-h78v-vm56, component
requests 2.31.0, scan S, release R), manifested with its 3 chain
edge ids + evidence ids + the advisory node's severity /
fixed_version + the scan row hash. An analysis A of the contract
protecting R holds `Holds Within Bounds`; a monitor M watches A
(certificate available, winning timed model).

*Event:* a new OSV retrieval returns a changed fixed version for
GHSA-9wx4-h78v-vm56; the advisory refresh propagates it
(`advisory_refresh`, derived_fact). The detector (S3) computes
the change set: one finding row changed (fixed_version
before/after hash).

*Invalidation:* the reverse index maps the finding row to F and
to A's staleness flag (E08 triple rule: one reassessment job for
(A, GHSA-9wx4-h78v-vm56, version)). F → `stale` (M3), excluded
from the current findings count, listed with trigger M3 and
reason "fixed_version changed". A's verdict is **not**
invalidated by M3 alone — its snapshot did not change — but A is
flagged stale by the sync and its reassessment job is queued.
M's verdict is untouched (its frozen inputs did not change).

*Re-run:* `correlate_exposure` re-runs for the advisory: the
finding returns with the new fixed version → F is `requalified`,
fresh manifest, `verdict_changed: true` (the fixed version is
part of the finding). One run row, one audit row
`p8.result.requalified`, one notification to the owner
(verdict changed). The reassessment job re-runs A's analysis; if
A still holds, A is `requalified` with a fresh manifest; if the
new fixed version changes A's verdict, A is `withdrawn` and its
dependents (M's certificate, M's verdict) go stale by closure
(M6 fires on the next monitor run).

*What did NOT happen:* no other finding went stale; no monitor
was re-run early; no edge was written; no score was assigned;
the refresh did not restore any invalidated edge; the original
finding record was not edited — its history is the run rows.
