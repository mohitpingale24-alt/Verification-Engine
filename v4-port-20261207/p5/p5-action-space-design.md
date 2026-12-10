# P5 action-space gap — design note (Beta, 2026-12-07)

**Status:** DESIGN ONLY. Read-only, VM only, no code, no Mac touch.
Nothing in this delivery has touched the Mac, and nothing here
changes any landed file.
**Work dir:** `~/workspace/v4-work/p5-action-space/`
**MacBook verifies the design before any build.**

## §0 What this is, and what it is not

The P5 record carries two open follow-ups (implementation note §7,
followed-hop note §"Boundaries"):

1. **The action-space gap:** only mapping-table controls name graph
   edges; landed controls name none. A control that closes a finding
   by naming a chain edge exists only via the mapping table.
2. **The dedicated proposal table:** v1 stores the synthesis result
   in the Job row's `params`; a dedicated proposal table is still
   owed before any list/search UI is built on proposals.

This note designs both. It does not implement either. It also
answers whether the gap blocks P9 or P10 (§4): it does not — but
it limits what L7 can offer and what D9 can claim, and those
limits must be recorded where the runs and the evaluation read
them.

### Sources read (exact)

- P5 design `~/workspace/v4-work/p5-policy-synthesis/p5-design.md`
  (1,012 lines): §1.4 candidate controls, §2 the synthesis problem,
  §3.2 the mapping table, §7 the what-if workspace, §12 open
  questions (Q1 cost weights, Q5 draft persistence).
- P5 implementation note `.../p5-implementation-note.md` §2 (the
  Addendum 325 worked example), §6 (seed corrections), §7
  (decisions: Job-params storage, mapping-table cost None, R1
  re-check).
- The landed module, read from the followed-hop mac-mirror
  (byte-identical to the Mac file, md5 `b64cb015…`):
  `backend/app/policy_synthesis.py` — `validate_controls` (:379),
  `MAPPING_TABLE` (:478), `mapping_table_fingerprint` (:512).
- The landed worker, same mirror:
  `backend/app/worker.py` — `_policy_synthesis_mapping_controls`
  (:104), `_policy_synthesis_landed_controls` (:147),
  `_policy_synthesis_reverify` (:196), `run_policy_synthesis`
  (:240).
- The landed routes, same mirror: `backend/app/main.py`
  (:1821–1870) — propose 202 + poll, preview, no apply endpoint.
- The landed tables, same mirror: `backend/app/database.py` —
  `Job` (:116), `ContainmentPolicy` (:657),
  `HardeningRecommendation` (:677).
- The followed-hop closure note
  `~/workspace/v4-work/p5-followed-hop/followed-hop-note.md`
  (183 lines): the producer gap is CLOSED in the VM mirror;
  Addendum 348 VERIFIED PASS; landed on the Mac via Hold 10,
  full suite 6,305 green (HANDOVER.md:5928).
- P9 design `~/workspace/v4-work/p9-operational-lab-design/p9-operational-lab-design.md`
  L5–L7 (§7 prerequisites: P5 landed 49fe834, producer gap closed
  Addendum 348 — the "waits on P5's verdict" gate no longer
  applies).
- P10 design `~/workspace/v4-work/p10-research-evaluation-design/p10-research-evaluation-design.md`
  §2 dimensions 7 and 9, §4 metrics, §8 prerequisites (line 400,
  "producer gap STILL OPEN", is STALE — corrected by HANDOVER.md
  line 5928: dimensions 7 and 9 no longer wait on it).
- The P7 graph, schema 7:
  `~/workspace/v4-work/p5-followed-hop/graph-response.schema7.json`
  (8 nodes, 6 edges, fingerprint `cc6afbe32ec72855…`).

## §1 The gap, stated precisely

The synthesis's decision variables are one Boolean per candidate
control (§2.1). A control closes a finding only by naming one of
its chain edges (§2.4: "A cut that closes a finding without naming
the edge is not reported as closing it"). Today the worker builds
exactly two kinds of controls:

| Kind | Built by | Names edges? | Closes findings? |
|---|---|---|---|
| Mapping-table | `_policy_synthesis_mapping_controls` — one per distinct **CONTAINS** chain edge in a finding's evidence | Yes, exactly one CONTAINS edge | Yes — any finding whose chain includes that edge |
| Landed | `_policy_synthesis_landed_controls` — from `candidate_controls` (hardening), one per contract | No — `edge_ids` is always `[]` | No — `findings_closed` is always `[]` |

On the P7 graph that is exactly **two** edge-naming controls:

- `remove-component:pkg:pypi/pyyaml@5.3.1@local://release_artifact/release-artifact-1`
  (edge **e4**, SBOM_SCAN → COMPONENT CONTAINS)
- `remove-component:local://ec2_instance/i-web@local://release_artifact/release-artifact-1`
  (edge **e1**, RESOURCE → RESOURCE followed-hop CONTAINS)

The landed control in the worked example, `protect-key:key-x`,
protects the key atom, names no edge, and closes no finding —
pinned by test, and correct: it is an atom control, not a cut.
The synthesis therefore has, on any graph, only as many
finding-closing actions as there are distinct CONTAINS chain
edges. Every other edge kind in a finding's chain has no control
that names it. That is the gap: not that synthesis fails, but
that its action space is one edge kind wide.

## §2 (a) The dedicated proposal table

### §2.1 Why Job `params` is not a proposal store

Today the worker stores the result in the Job row's `params` as
`{"input": <original>, "result": <synthesis>}` (implementation
note §7), and the poll route returns `(record.params or
{}).get("result")`. That is a correct v1 execution record. It is
not a proposal store, for five reasons:

1. **Nothing is queryable.** A proposal's status, findings closed,
   advisory, contract, or cost live inside unbounded JSON. Listing
   proposals by inventory, contract, status, or finding means
   loading and parsing every `policy_synthesis` Job row's `params`
   (deferred JSON, potentially the whole graph + findings +
   plan_sets as the `input` half).
2. **A Job is not a proposal.** A Job's lifecycle is
   queued → running → done/failed; a proposal's lifecycle is
   draft → verified → stale → superseded/rejected (§2.3). The two
   are different records that happen to share a creation event.
3. **Re-verification has no home.** A re-run creates a new Job,
   not a new version of the same proposal. There is no link from a
   re-verified proposal back to the proposal it re-verifies, so
   "this verified proposal is the re-verification of that draft"
   cannot be stated, only inferred from timestamps.
4. **Rejection has no home.** P9 L6 needs a rejection record
   (policy hash + verdict + killing set + reason) that is absent
   from every enforced-policy list. A Job row has no rejection
   status and no reason field; a rejected proposal today is a Job
   whose result nobody reads.
5. **Retention is coupled to job pruning.** Jobs are operational
   records. Pruning them deletes proposals. A proposal is evidence;
   its retention must be decided as evidence, not as job hygiene.

Storing a proposal as an `Analysis` or `ContainmentPolicy` row
would be a schema lie, as the implementation note already records:
`Analysis` rows are single-contract with their own FKs, and
`ContainmentPolicy` rows are operator-authored — "the engine never
invents one". A synthesis proposal is neither.

### §2.2 The table

`proposals` — one row per synthesis result the worker produces
(the `closest` proposal of each run; alternatives live in the
result JSON, not as rows — see §2.4). Follows the
`ContainmentPolicy` / `HardeningRecommendation` patterns in
`database.py`: `String(36)` uuid pk, `String(20)` status with a
CHECK, JSON detail, `created_by` FK to `users.id`, `created_at`
float indexed.

| Column | Type | Notes |
|---|---|---|
| `id` | String(36), PK, `uid` | The proposal id. The poll route keeps returning the Job id; the proposal id is separate and stable across re-verification versions (§2.3). |
| `job_id` | String(36), FK `jobs.id`, indexed | The Job that produced this proposal. The Job row keeps the full `{"input", "result"}`; the proposal row does NOT duplicate the input. |
| `inventory_id` | String(36), FK `inventories.id`, indexed | The inventory the graph was projected from. |
| `contract_ids` | JSON (list of str) | Every contract in scope. A proposal is multi-contract by construction; a single-contract FK would be the schema lie §2.1 refuses. |
| `graph_fingerprint` | String(64), indexed | `attribution.projection_sha256` of the graph the proposal was computed from. Staleness is decided on this value (§7.4). |
| `engine_commit` | String(64), nullable | The engine commit in the manifest, when known (VM trees record `uncommitted-tree`; the Mac run records the real commit). Nullable because the synthesis input does not always carry it. |
| `mapping_fingerprint` | String(64) | `mapping_table_fingerprint()` at run time. A proposal computed under a different mapping table is a different proposal. |
| `status` | String(20), default `"draft"`, indexed, CHECK | §2.3. |
| `cut_ids` | JSON (list of str) | The proposal's cuts, in ranked order. |
| `findings_closed` | JSON (list of str) | Finding ids closed, as the synthesis reports them. |
| `advisories_closed` | JSON (list of str) | Advisory ids closed. |
| `cost_total` | Float, nullable | The proposal's cost, or NULL when the total is a lower bound (`cost_lower_bound` true — every mapping-table control carries cost None today). NULL means "unknown", never 0. |
| `cost_is_lower_bound` | Boolean, default False | True exactly when `cost_total` is a lower bound. The D9 cost statement (§4) reads this flag. |
| `verification` | String(20), CHECK | `"verified"` / `"not re-verified"` / `"unknown"` — the Stage-2 verdict on this proposal, not a free-text label. |
| `verdicts` | JSON (dict) | Per-contract Stage-2 verdicts from `reverify` (`verdict`, `witness`, `unknown_reasons`, `required_operations`, `falsified_plans`), exactly as the synthesis returns them. Empty when `verification` is `"not re-verified"`. |
| `stale_reason` | String(200), nullable | Set when status becomes `stale`: which input changed (graph fingerprint, contract, findings, engine commit). NULL otherwise. |
| `rejection_reason` | String(500), nullable | Set when status becomes `rejected` (P9 L6): the verdict + killing set + reason, in the operator's words. NULL otherwise. |
| `supersedes_id` | String(36), FK `proposals.id`, nullable, indexed | The previous version this proposal re-verifies. NULL for a first proposal. |
| `superseded_by_id` | String(36), FK `proposals.id`, nullable | Set on the old row when a newer version lands. A proposal is never mutated in place; a new version supersedes it. |
| `created_by` | String(36), FK `users.id` | The user who proposed (the Job's `created_by`). Owner-only reads follow the Job's existing gate. |
| `created_at` | Float, default `time.time`, indexed | |

Indexes: `(inventory_id, status)`, `(status, created_at)`,
`graph_fingerprint`. No unique constraint on
`(inventory_id, graph_fingerprint, cut_ids)`: two identical
proposals from two runs are two rows (the second supersedes the
first only when it is a re-verification of it, i.e. when the
caller passes `supersedes_id`).

### §2.3 Status machine

```
draft ──(Stage 2 holds)──> verified ──(fingerprint changes)──> stale
  │                           │                                  │
  │                           └─(re-verified)──> new row (verified),
  │                                              old row ──> superseded
  └─(operator rejects)──> rejected (terminal; L6 record)
draft ──(any verification leg unknown)──> unknown (not verified)
```

- `draft`: Stage 1 only (`verification: "not re-verified"`). This
  is the state every preview-derived and every
  stage1-only proposal is born in. A draft is never presented as
  verified.
- `verified`: Stage 2 ran and every contract in scope returned
  `holds_within_bounds` with at least one surviving plan. The
  `verdicts` column holds the evidence.
- `stale`: the graph fingerprint, a contract in scope, the
  findings input, or the engine commit changed after the proposal
  was recorded (design §7.4). `stale_reason` names the change.
  A stale row is shown with its stale reason and its old results
  marked stale; it is never re-presented as current, and it is
  never silently re-verified — re-verification is an explicit
  action that produces a new row.
- `superseded`: a newer version exists (`superseded_by_id` set).
  The old row is kept as evidence; it is not deleted.
- `rejected`: the operator rejected the proposal (P9 L6). Terminal.
  `rejection_reason` carries the verdict + killing set + reason.
- `unknown`: a verification leg returned `unknown`. Not verified,
  not a draft — a distinct state, so an unknown proposal can never
  be mistaken for a verified one.

Transitions are enforced by the writer, not by the CHECK alone:
the CHECK admits the six values; the writer admits only the
transitions above (draft → verified/unknown/rejected;
verified → stale/superseded; stale → superseded; nothing leaves
`rejected` or `superseded`).

### §2.4 What the table stores, and what it does not

- **Stores:** the proposal (the `closest` of the run) with its
  cuts, findings/advisories closed, cost + lower-bound flag,
  verification + per-contract verdicts, fingerprints, owner,
  timestamps, and its version links. Alternatives stay in the Job
  result JSON: they are ranked candidates, not proposals, and
  promoting one to a row would conflate "ranked" with "proposed".
  An operator who wants an alternative proposes it (a new Job),
  and it gets its own row.
- **Does not store:** the synthesis input (graph, findings,
  plan_sets, controls) — that stays in the Job row's `params`,
  referenced by `job_id`. No duplication, no drift between the
  two copies.
- **Does not do:** apply a policy. There is still no apply
  endpoint. A `verified` proposal is a verified draft, not an
  installed policy. Installing one is operator action through the
  existing `ContainmentPolicy` route, and the proposal row records
  nothing about installation — installation is a different
  record's business.

### §2.5 Does it need a migration? Yes.

A new table is a schema change: **migration `0028`,**
`down_revision = "0027"` (P9's `0027_p9_lab_runs.py` is the
current head — Addendum 366 rules the collision: P9 keeps 0027,
Beta takes 0028), creating `proposals` and dropping it on
downgrade. No data migration: there are no existing proposal rows
to backfill — Job `params` stay exactly as they are. The
migration-head assertions move `0027` → `0028`: the head is
pinned in three test files — the evidence-monitoring and
evidence-review migration tests and the step2a relationships
test (`test_fresh_head_0028_schema`) — confirmed against the P9
work tree at build time (the mirror used for this design does
not carry those files; the Mac's head is 0026 and P9 takes
0027). The worker writes the Job result and the proposal row in
the same transaction: a Job that completes without its proposal
row is a partial write, and the poll route must not report
success for it.

R2 note: the table is storage, not semantics — it changes no
mapping, no solver call, no verdict. The mapping table stays
pinned (`mapping_table_fingerprint()` is recorded per proposal,
§2.2). The new writer calls `synthesize()` (already in the app
pin); if the R2 obligations checker's caller inventory lists
production callers of pinned names, the writer file joins that
inventory — a checklist item for the implementation, not a design
decision.

### §2.6 API surface (sketch, for the implementation)

- `POST /api/v4/policy-synthesis/proposals` (202) — unchanged:
  creates the Job; the worker writes the proposal row on
  completion. The response gains `proposal_id` once the Job
  completes (the poll response already returns the result; the
  proposal id rides alongside it).
- `GET /api/v4/policy-synthesis/proposals/{record_id}` — unchanged:
  polls the Job. Not repurposed: changing what `{record_id}` means
  would break every existing caller.
- `GET /api/v4/policy-synthesis/proposals` (new, list) —
  `?inventory_id=&contract_id=&status=` filters, owner-scoped
  (the same `require_user` gate; an operator sees their own
  proposals). This is the endpoint the "list/search UI" need is
  actually about; it does not exist until the table does.
- `GET /api/v4/policy-synthesis/proposals/{proposal_id}` (new) —
  one proposal row by its own id (distinct path from the Job poll;
  the two ids must never be confused — the route distinguishes
  them by prefix, e.g. `/proposals/p_<id>` vs the Job poll, or by
  separate path segments; the implementation picks the form, the
  rule is only that a Job id must never resolve as a proposal id).
- Preview stays synchronous and writes nothing: a preview
  candidate becomes a proposal only by going through the propose
  Job (design Q5, decided v1: drafts client-side).

## §3 (b) Additional edge-naming controls

### §3.1 Which edges have controls today, on the P7 graph

The P7 graph has six stored edges. Two kinds have controls; four
do not.

| Edge | Type | In a finding's chain? | Control today? |
|---|---|---|---|
| e1 | CONTAINS i-web → release (followed hop) | Yes, both findings | Yes — `remove-component:<i-web>@<release>` |
| e2 | AFFECTS GHSA → pyyaml@5.3.1 | Yes, GHSA finding | **No** |
| e3 | AFFECTS PYSEC → pyyaml@5.3.1 | Yes, PYSEC finding | **No** |
| e4 | CONTAINS scan-1 → pyyaml@5.3.1 | Yes, both findings | Yes — `remove-component:<pyyaml>@<release>` |
| e5 | HAS_SCAN i-web → scan-1 | Yes, both findings | **No** |
| e6 | PROTECTS contract-1 → i-web | No (not a chain edge) | **No, and must never have one** (§3.3) |

The gap is therefore two edge kinds wide on this graph: AFFECTS
and HAS_SCAN. The rest of this section designs the AFFECTS
controls, refuses the HAS_SCAN and PROTECTS cuts with reasons,
and names the future kinds.

### §3.2 Admission rule for a new control kind

A new control kind is admitted to the action space only if it
satisfies all five, checked by `validate_controls` (which already
enforces provenance and shape) plus the worker that builds it:

1. **Names stored edges.** `edge_ids` is non-empty and every id
   is a stored, active edge in the graph the findings were
   computed from. A control that names no edge is an atom control,
   not a cut — it may exist (landed controls do), but it closes
   no finding and must never be ranked as if it did.
2. **Declares its atom effects from the mapping table.**
   `falsifies_atoms` names only atoms that exist in the plans, and
   never a shared atom (C2 — the module already refuses this).
   `denies_actions` names only real IAM actions; a deny of a
   repair action for a trusted principal counts as touching the
   repair path (C3 — the module already derives this).
3. **Carries a cost, or carries cost None honestly.** A new kind
   with no hardening weight reports `cost: None` and the proposal
   reports `cost_total: None, cost_lower_bound: True` — the same
   rule mapping-table controls already follow. What it must never
   do is invent a weight (Q1, §12, still open: add weights, or
   report cost unknown).
4. **Provenance `mapping_table`.** New edge-naming controls are
   mapping-table controls: their meaning comes from the §3.2 table,
   and the table's fingerprint covers them. A control kind whose
   meaning cannot be stated in the mapping table is not admitted.
5. **States its physical meaning.** The control's title and the
   worker's docstring must say what happens in the world when the
   cut is applied (upgrade the package, undeploy the release,
   record a VEX statement) — not only which edge it invalidates.
   A cut whose physical meaning cannot be stated is a suppression,
   and §3.3 refuses suppressions.

### §3.3 The candidate kinds

#### (i) `upgrade-component:<component>@<old-version>→<new-version>` — ADMIT

Names the **AFFECTS** edges of the advisories the new version
fixes. Physical meaning: upgrade the component in the release to
a version at or above every named advisory's `fixed_version`.
On the P7 graph: `upgrade-component:pkg:pypi/pyyaml@5.3.1->6.0`,
`edge_ids: ["e2", "e3"]` — 6.0 is ≥ GHSA's fixed 5.4 and ≥
PYSEC's fixed 6.0. It names no other edge: the old scan's
CONTAINS edge (e4) stays true as history (the scan did find
5.3.1); a re-scan supersedes it through the scan lifecycle, not
through a cut. `denies_actions: []`, `falsifies_atoms: []`,
`cost: None` (no hardening weight exists for upgrades — Q1).
Verified by the run in §3.4: closes both findings, touches no
atom.

Admission condition, enforced by the worker that builds it: the
target version must be ≥ the `fixed_version` of every advisory
whose AFFECTS edge it names, read from the advisory node
attributes — never from the control id string, never assumed.
A target below any named advisory's fixed version is a worker
error, not a control: the control is not built, and the
proposal's `excluded_controls` records it with reason
`target_below_fixed_version`. An advisory with no `fixed_version`
cannot be named by an upgrade control at all (Addendum 366
clarification): there is no version the target could be shown to
be at or above, so the control is not built and `excluded_controls`
records it with reason `no_fixed_version`.

#### (ii) `vex-not-affected:<advisory>@<component>` — ADMIT, with evidence

Names the **AFFECTS** edge for one advisory. Physical meaning: a
VEX statement records that this component is not affected by this
advisory in this release (e.g. the vulnerable code path is not
reachable in the built artifact). The control must name the VEX
document: `evidence_id` of the VEX statement is a required field
on the control, and the proposal records it in
`supporting_evidence`. Without a VEX document id, the control is
not built (`excluded_controls`, reason `vex_evidence_missing`).
Who may assert a VEX statement is an open decision (§5, D3) —
the design does not decide it here. A VEX control closes the
finding it names, touches no atom, and is the standard industry
mechanism for "this advisory does not apply here" — it is a
remediation of the record, not a suppression of the evidence,
because the VEX statement itself is evidence and is cited.

#### (iii) `remove-component:<scanned-resource>@<release>` (the followed hop) — ALREADY EXISTS, keep, and label honestly

This is the e1 control the worker already builds. Physical
meaning: remove the release from the scanned resource — undeploy
it. It closes every finding whose chain includes the followed hop,
touches no atom, and is the most disruptive of the three
single-cut alternatives on the P7 graph (the workload loses its
release). Its title today reads "Remove `<i-web>` content from
`<release>`", which understates it. The implementation renames
the title to "Undeploy `<release>` from `<instance>`" (a
one-line change in the worker's title string, not a semantic
change) so the operator is never misled about what the top-ranked
alternative does. See §3.4 for why this matters: today this
control wins the ranking.

#### (iv) Cutting HAS_SCAN (e5) — REFUSE

A control naming the HAS_SCAN edge would close both findings by
removing the evidence that found them. That is suppression, not
remediation: the vulnerable component stays in the release, and
the next scan re-creates the finding. The scan lifecycle already
handles the legitimate cases: a superseding scan replaces the
old scan's edges (the correlator counts superseded edges and
re-correlation drops the finding), and a genuinely erroneous scan
is withdrawn through the scan worker, not through synthesis.
Synthesis must never be able to close a finding by deleting the
evidence for it. **Rule: no synthesis control names a HAS_SCAN
edge, in any increment.** If a future increment wants scan
correction as a synthesis action, it must first prove the scan
was wrong (a named superseding scan id) — and that proof belongs
in the scan worker, not in the synthesis module.

#### (v) Cutting PROTECTS (e6) — REFUSE

A PROTECTS edge is a contract protecting a resource. Cutting it
removes protection; it closes no finding (e6 is in no finding's
chain) and can only increase exposure. No control names a
PROTECTS edge. Stated so the refusal is on record, not assumed.

#### (vi) Cutting COLLECTED_FROM / DATA_SOURCE legs — REFUSE (no effect)

The correlator does not read collection legs; cutting one closes
no finding. The SERVICE_IDENTITY leg is collection evidence, not
exposure evidence. No control names these edges.

#### (vii) Adding a contract (a new PROTECTS edge) — NOT A CONTROL (future direction)

The synthesis problem is cut-only: one Boolean per candidate
control, cut or not (§2.1). Deploying a new contract that
protects the release does not close a P3 finding — the
correlator's findings are about exposure over stored evidence,
not about missing contracts. A future increment could extend the
objective to "findings closed OR contracts added", but that is a
different synthesis problem (it needs a new objective, a new
verdict on what a contract proves, and a new Stage-2 check that
the contract's plans hold). It is not a control kind, and it is
not designed here.

#### (viii) Network / identity edges (LISTENS_ON, ALLOWS) — FUTURE, gated

The Microsegmentation design defines these edge kinds, but no
network edge exists in the graph today (P7 design: "the graph has
NO network edge"). A control naming a LISTENS_ON or ALLOWS edge
is designed only when those edges exist and a finding's chain
can include one. Until then, naming them is inventing evidence.

### §3.4 Worked example — the upgrade control on the P7 graph (verified by run)

**The run.** `verify/verify-worked-example.py` (a verification
script, not a deliverable) runs the landed correlator and the
landed synthesis module on the schema-7 P7 fixture, with four
controls: the two mapping-table controls the worker builds today
(e4, e1), the proposed upgrade control (e2, e3), and a
landed-style atom control (`protect-key:key-1`, no edges).
`verify/worked-example-run-1.txt` is the output. Run command and
interpreter are recorded in the script header. Exit 0.

**The findings (real correlator output).** Two release-level
findings, both followed-hop:

- `96890b9f0ab0…` GHSA-8q59-q68h-6hv4 (high, fixed 5.4),
  chain `[e2, e4, e5, e1]`
- `e235a05b574a…` PYSEC-2023-74 (medium, fixed 6.0),
  chain `[e3, e4, e5, e1]`

**The plan set (constructed for the run, stated here, not
hidden).** One resource, `local://ec2_instance/i-web`, under
`contract-1`, baseline `holds_within_bounds`, one plan with the
six atoms (`point`, `key`, `auth`, `assoc`, `dest`, `val`),
validation action `kms:Decrypt`, trusted principal the deployer
ARN. The plan set is the run's input, not a claim about the real
P7 contract: the fixture is a graph projection, not an inventory
snapshot, so no real engine re-verification is possible here.
That is why the run is Stage 1 only (below).

**The result.** `status: stage1_only`, `method: proven_optimum`,
5 alternatives. The three single-cut alternatives each close
both findings (2/2) and both advisories (2/2), with
`touches: []` and `cost_total: None, cost_lower_bound: True`,
`verification: "not re-verified"`:

| Rank | Cut | Edges | Findings | Touches | Cost |
|---|---|---|---|---|---|
| 1 (closest) | `remove-component:<i-web>@<release>` | e1 | 2 | [] | None (lower bound) |
| 2 | `remove-component:<pyyaml>@<release>` | e4 | 2 | [] | None (lower bound) |
| 3 | `upgrade-component:pyyaml@5.3.1->6.0` | e2, e3 | 2 | [] | None (lower bound) |

The landed `protect-key:key-1` closes 0 findings and appears
only inside two 2-cut alternatives (cost 1) — correctly never
preferred alone.

**What the upgrade control proves.** It closes a real finding —
both findings — on the real P7 graph, naming stored edges (e2,
e3), touching no recovery atom (`touches: []`, confirmed by the
module, not asserted by this note), denying no repair action,
and falsifying no atom. The recovery-plan preservation at Stage 1
is by construction: a chain-edge cut touches no atom (the
module's own rule, `policy_synthesis.py` header comment), so
every plan survives (C1), no shared atom is touched (C2), and no
repair path is removed (C3). **Stage 2 is not run here and is not
claimed:** the real re-verification needs the real P7 snapshot
and contract body, which the fixture does not carry. The worked
example is `stage1_only` until the implementation re-verifies it
on the Mac with the real snapshot. The note states this plainly
so the example is never quoted as a verified proposal.

**The finding the run exposed — the ranking picks the most
disruptive cut.** All three single-cut alternatives tie on
findings closed (2), advisories closed (2), cuts (1), and cost
(all None). The final tie-break is the lexicographically smallest
sorted cut-id list — and `remove-component:local://…` sorts
before `remove-component:pkg:…`, which sorts before
`upgrade-component:…`. So the **closest (top) proposal is the
undeploy** — the control that removes the release from the
workload — while the surgical upgrade ranks third, on a
lexicographic accident. Widening the action space without a
cost/kind model makes the recommendation arbitrary among
equally-closing controls, and the arbitrary winner is the most
disruptive one. **Therefore, before any new control kind lands,
one of the following must land with it (open decision §5, D2):**

- (a) a cost for the new kinds (hardening weights for upgrade /
  undeploy / VEX — Q1), so the cost tie-break separates them; or
- (b) a kind-preference tie-break after cost (e.g. upgrade >
  remove-component > undeploy), stated as a named ordering in
  the design and pinned in the module; or
- (c) at minimum, the proposal presents all tied single-cut
  alternatives with their physical meanings side by side, and the
  "closest" is labelled as a tie, not a recommendation.

Option (c) is the minimum. An implementation that lands the
upgrade control while the lexicographic tie-break still picks the
undeploy as "closest" would mislead the operator about what the
system recommends. The ranking code needs no change for (c) — the
alternatives are already returned — but the page that presents
them must show the tie.

## §4 (c) Does the gap block P9 or P10?

**No. It is a later enhancement — with two recorded limits.**

### P9: L5–L7 run on the existing action space

- **L5 (over-contain)** needs an excessive policy: a control that
  denies a repair action the recovery plan needs. Landed controls
  do exactly that (they deny IAM actions, including repair actions
  — the mapping table's `repair_actions` are
  `kms:CancelKeyDeletion`, `kms:EnableKey`, `sts:AssumeRole`,
  `backup:StartRestoreJob`, `iam:PassRole`). L5 does not need an
  edge-naming control at all.
- **L6 (reject)** needs a rejection record. That record lives in
  the proposal table (§2.2, `rejection_reason`) — so L6 waits on
  the **table**, not on the action space. Until the table lands,
  L6 records the rejection in the Job result JSON with the verdict
  + killing set + reason, and the lab notes that the table is the
  follow-up. The gap itself blocks nothing here.
- **L7 (preserve)** needs an alternative policy that closes the
  same finding(s) without denying any repair action in any plan.
  The two mapping-table controls do exactly that on the P7 chain:
  each closes both findings with `touches: []` (§3.4). L7 can run
  today. What the gap limits is **which** alternatives L7 can
  offer: no upgrade alternative, no VEX alternative — the lab's
  L7 evidence will show the remove-component alternatives only,
  and the run record must say so. The P9 prerequisite table
  already records the gating correctly (P5 landed, producer gap
  closed — the "waits on P5's verdict" gate no longer applies);
  this note adds one line to it: "L7 alternatives are
  CONTAINS-edge cuts only until the action space widens."

### P10: dimensions 7 and 9 are not blocked; dimension 9 must name its cost model

- **Dimension 7** (recovery-constrained vs unconstrained
  containment) is measured by the P9 L5/L7 pair. It runs for the
  same reason L5–L7 run (§4, above). The producer gap gated it;
  that gap is closed (Addendum 348, Hold 10). The action-space
  gap does not gate it.
- **Dimension 9** (remediation cost) is measured by "the cheapest
  killing set's cost, with the cost model stated" — and the P10
  design already notes "no cost model exists for P3 cut sets —
  remediation cost is the engine's number, and the report must say
  which cost model it is." The action-space gap is exactly why
  that note exists: a P5 proposal's `cost_total` is `None` with
  `cost_is_lower_bound: True` (§2.2) whenever its cuts are
  mapping-table controls. Dimension 9's report must therefore
  state, per measurement, whether the number is the engine's
  killing-set cost or a P5 proposal lower bound — and must never
  present the lower bound as the cost. The gap does not block D9;
  it constrains what D9 may claim.
- **CSX-SRB** (Beta's benchmark): the `policy_cases` family seeds
  its own controls (`cut-affects`, `cut-contains`, `kill-key`) as
  generated cases with stated limits. The action-space gap does
  not block it; the family's limits already state it measures pure
  functions on generated inputs.

### What the gap does limit (recorded, not hidden)

1. The alternatives any L7 run can offer are CONTAINS-edge cuts
   only. An operator who wants the upgrade alternative cannot get
   it from synthesis today.
2. Every P5 proposal cost today is a lower bound (or NULL), because
   every finding-closing control carries cost None. Any report
   quoting a P5 proposal cost as a cost is wrong until Q1 is
   decided and weights exist.
3. The ranking among equally-closing controls is lexicographic
   (§3.4). Until D2 is decided, the "closest" proposal on a tied
   graph is the lexicographically-first cut, which may be the most
   disruptive one.

## §5 Open decisions (for Mohit / MacBook — not decided here)

- **D1 — Cost weights for new control kinds (§12 Q1, still open).**
  Add hardening weights for upgrade / undeploy / VEX controls, or
  keep reporting cost unknown (lower bound)? The weights are a
  hardening change, out of P5's scope as originally drawn — say
  so before implementation, not during it.
- **D2 — The tie-break (§3.4).** Cost weights (D1), a
  kind-preference ordering, or a tie label on the presentation —
  pick one before any new control kind lands. The minimum is the
  tie label.
- **D3 — Who may assert a VEX statement.** The `vex-not-affected`
  control needs a named asserter (owner-only? the same gate as
  the propose route?) and a VEX document id recorded on the
  control. Until decided, the control kind is designed but not
  built.
- **D4 — Proposal-table retention and the list UI.** How long are
  proposal rows kept, who may list them, and does the list UI land
  with the table or later? The table (§2.2) is designed to support
  the list endpoint; the UI scope is a separate decision.
- **D5 — Landing order.** Does the proposal table land with the
  next migration (0028) on its own, or with the first new control
  kind? The table does not depend on any new control, and the new
  controls do not depend on the table — they can land
  independently. This note recommends the table first (it is the
  L6 record), but does not decide it.

> **Addendum 366 rulings (2026-12-07, design VERIFIED PASS) —
> D1–D5 are decided; this section is now a record, not an open
> question.** D1: cost unknown (lower bound) for v1; no invented
> weights — weights are a hardening decision, not a P5
> implementation detail. D2: (c) the tie label is MANDATORY and
> must land with any new control kind; (b) the kind-preference
> ordering (upgrade > remove-component > undeploy, least
> disruptive first) is RECOMMENDED, subject to Mohit's
> confirmation; (a) cost weights is blocked by D1. D3: VEX
> assertions are owner-only (the same gate as the propose route),
> and the VEX document id is required on the control. D4:
> proposal rows are evidence (kept until superseded/rejected,
> never job-pruned); the list endpoint lands with the table; the
> list UI lands later. D5: the table lands first, as migration
> 0028, on its own — before any new control kind. The migration
> is 0028 (down_revision 0027), not 0027: P9 keeps 0027. The
> implementation is `~/workspace/v4-work/p5-proposals-implementation/`
> (VM only; MacBook verifies before anything lands).

## §6 Verification bar (for MacBook)

- Read this note in full, then re-run `verify/verify-worked-example.py`
  against the mac-mirror modules and confirm the numbers in §3.4
  (2 findings, 5 alternatives, the ranking order, `touches: []`,
  `cost_total: None` with `cost_lower_bound: True`,
  `stage1_only` / `proven_optimum`).
- Check the worked example's plan set against `validate_controls`
  and `_evaluate_subset`: confirm the upgrade control's `touches`
  really is `[]` by the module's rule, not by the note's assertion.
- Check the proposal table (§2.2) against `database.py`:
  every column type and constraint follows an existing pattern
  (`ContainmentPolicy` / `HardeningRecommendation`); the status
  CHECK admits exactly the six states; no column duplicates the
  Job's `params`.
- Check the migration numbering: the chain head is 0027 after P9
  (`0027_p9_lab_runs.py`, down_revision 0026); 0028 is Beta's
  number (`0028_proposals.py`, down_revision 0027), and the
  head-pin assertions (evidence-review, evidence-monitoring,
  step2a) must read 0028 — corrected at implementation time per
  Addendum 366.
- Rule on the refusals (§3.3 iv–vi): HAS_SCAN, PROTECTS, and
  collection-leg cuts must stay refused. A verifier who disagrees
  must say which refusal is wrong and why — a silent disagreement
  is not a verdict.
- Rule on D2 (§3.4): the lexicographic tie-break finding is real
  (the run proves it). Either the tie-break fix or the tie label
  must be decided before a new control kind lands.
- Confirm §4: the gap blocks neither P9 L5–L7 nor P10 dimensions
  7 and 9, and the two recorded limits (L7 alternatives,
  D9 cost model) are stated where the runs and the evaluation
  read them.

## Appendix — verification artifacts (in this dir)

- `verify/verify-worked-example.py` — the verification script
  (runs the landed modules; not a deliverable, not app code).
- `verify/worked-example-run-1.txt` — the run output (exit 0).

YAYAYAY
