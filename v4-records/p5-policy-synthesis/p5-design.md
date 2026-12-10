# P5 — Recovery-aware policy synthesis: design

Status: **DESIGN ONLY.** No implementation in this document, no source
file touched, nothing on the Mac touched. Implementation follows once
Prestige's exposure slice (P3 slice 1) is verified and landed; see §0.3
for the dependency check the implementation must do first.

Base read for this design (all verified by reading, 2026-12-07):

- Mac `backend/app/security_graph.py` (34,710 bytes, 687 lines, schema
  version 6) — copied to `mac-reads/security_graph.py`.
- Mac `backend/app/engine/recoverability.py` (41,159 bytes, 841 lines,
  engine 2.0.0) — copied to `mac-reads/recoverability.py`.
- Mac `backend/validation/recovery_properties.py` (7,957 bytes, 177
  lines) — copied to `mac-reads/recovery_properties.py`.
- P3 slice 1 `~/workspace/v4-work/p3-exposure/backend/app/exposure.py`
  (405 lines) + `backend/tests/test_exposure.py` (381 lines) +
  `p3-plan.md` (264 lines).
- `~/workspace/v4-work/p1-continuation-plan.md` (graph schema, plan
  §2–§3).
- `~/workspace/v4-work/p4-extend/p4-r2-r3-design.md` (R2 refinement
  obligations §A, temporal fragments §B).
- P7 Exposure page `~/workspace/v4-work/p7-exposure-page/` (consumer
  shape: findings table, exposure graph, coverage & assumptions).

## 0. What P5 synthesizes, and what it never does

### 0.1 The problem in one paragraph

The unified graph already answers two questions separately: *what is
exposed* (P3: modeled vulnerability chains over stored evidence) and
*what can still be recovered* (2.0 engine: three-valued verdicts over
AND/OR recovery plans). P5 joins them: given the exposure findings for
one inventory and the recovery plans that protect its resources,
**propose containment policies that minimise exposure subject to
preserving every required recovery plan**. A proposal is a set of
candidate controls (a "cut set") plus the evidence that it closes
exposure and keeps recovery. Proposals are drafts. Nothing in P5
applies a policy, touches a live system, writes an edge, or edits a
contract. Application, if it ever happens, is a separate, human-owned
step outside P5.

### 0.2 Standing rules inherited (not re-decided here)

- **Design §9 of the P3 plan holds for all of P5.** No inferred edges:
  no transitive `DEPENDS_ON`, no `RELEASE → WORKLOAD`, no
  `ADVISORY → CONTRACT / ANALYSIS`, no `COMPROMISED` edge. A missing
  leg is `unknown` with a `would_need`, never a guessed edge.
- **No modeled path is ever an observed compromise.** Every P5 output
  carries the modeled statement (P3's `MODELED_STATEMENT`): a
  correlation over stored evidence states presence over stored edges,
  never that an attack happened, a vulnerability was exploited, or a
  workload is compromised.
- **B6 stale rule.** A stale edge is always reported, labelled stale,
  never silently dropped. Only `superseded` / `invalidated` edges stop
  forming current chains, counted with status and reason.
- **The `assumption` provenance class stays unpopulated.** No P5
  output invents a provenance class for an edge that carries none;
  `unknown` is the query-time answer for that.
- **Workload exposure is always `unknown`.** No stored edge links a
  release to a workload, so no proposal ever claims a workload is
  protected or exposed.
- **No severity or fixed version is ever invented.** When the advisory
  node carries none, the finding — and the proposal built on it —
  carries `None`.
- **Three-valued verdicts stay three-valued.** A proposal whose
  re-verification returns `unknown` is reported `unknown`, never
  rounded up to "preserves recovery" and never rounded down to
  "breaks recovery".

### 0.3 Dependency: P3 slice 1

P5 implementation consumes `correlate_exposure` (P3 slice 1,
`p3-exposure/backend/app/exposure.py:146`). The slice exists in the VM
work dir with its test file and plan, but this design did **not**
verify its landing or verification status on the Mac. Before P5
implementation starts, the implementer must confirm, in order:

1. P3 slice 1 is verified (GPT 2 addendum) and landed on the Mac at
   the commit the implementation builds against; record the commit.
2. `correlate_exposure`'s interface is unchanged from the one read
   here (schema version 6, scope `saved_inventory_evidence`,
   `MAX_FINDINGS` 500, finding shape §2.2). If it changed, this
   design's §2.2 must be re-read and amended before implementation,
   not silently adapted.
3. If P3 slice 1 is not verified when P5 implementation is due, P5
   waits — or the P3 correlator is re-verified first as its own
   increment. P5 never builds on an unverified correlator.

## 1. Inputs — exact shapes

P5 reads stored evidence only. It takes four inputs, each named by the
module and shape it already has. No new collection, no live AWS, no
recomputation of an engine verdict except the re-verification in §4.3,
which calls the existing verifier unchanged.

### 1.1 The inventory security graph (schema 6)

Source: `security_graph.py`, `inventory_security_graph(db, inventory,
*, now)` (:420). Response shape (read from the Mac file):

```json
{
  "schema_version": 6, "scope": "saved_inventory_evidence",
  "inventory": {"id", "origin", "collected_at", "reported_gap_count"},
  "as_of": "<iso>",
  "nodes": [{"type", "id", "kind", "label", "source_record_id"}],
  "edges": [{"id", "type", "source": {"type", "id"},
             "target": {"type", "id"}, "status", "freshness",
             "provenance": {"classification", "producer", "producer_ref",
                            "evidence_kind", "evidence_id",
                            "first_recorded_at", "last_verified_at"}}],
  "coverage": {"declared_relationships", "projected_relationships",
               "out_of_scope_relationships", "unresolved_relationships",
               "unprojectable_nodes", "duplicate_node_records",
               "unpromoted_relationships"},
  "coverage_notes": "<text>", "provenance_notes": "<text>",
  "attribution": {"binding": "current", "prior_binding": "unknown",
                  "projection_sha256": "<hex>"}
}
```

Rules the synthesis relies on (all read from the file, not assumed):

- 13 node types project in this scope (`COVERAGE_NOTES`,
  `security_graph.py:64`). Evidence-monitor legs **are** attributed
  (`evidence_monitor` is in the attributed-evidence list); the
  close-out finding F-D (the old notes text claiming otherwise) is
  fixed in the file as read — the synthesis must never repeat the old
  claim, and must re-check the notes text at implementation.
- Nodes carry `type` (entity type), `kind` (resource type / node
  kind), `label` (redacted), `source_record_id` (raw payload id of
  the surviving record, redacted). A missing backing row leaves the
  edge `unresolved`, never a 500 (`_ensure_node`, :598).
- Edges carry `status` (`active` / `superseded` / `invalidated`) and
  `freshness` (`fresh` / `stale`), and a provenance classification
  from the closed domain `{observed, imported_declaration,
  derived_fact, assumption, unknown}` (`classify_provenance`, :123;
  `assumption` unpopulated; `unknown` is a read-time answer when the
  promoting run/source link is gone).
- Caps: 2,000 nodes / 4,000 edges / 2 MB response, enforced before
  serialization with a build-time byte budget (`GraphLimitError` →
  422, no partial graph). The synthesis inherits these caps: it never
  asks for a graph larger than the projection can emit, and it treats
  a 422 as "input unavailable", never as an empty graph.
- The response is fingerprinted (`with_current_attribution`, :405:
  `projection_sha256` over the redacted payload, `as_of` excluded).
  **Every proposal records the fingerprint of the graph it was
  computed from.** A proposal whose fingerprint no longer matches the
  current graph is stale (see §7.4), not silently still valid.

P5 consumes the **inventory scope only** in its first increment
(scope `saved_inventory_evidence` — the same scope P3 slice 1 takes).
The workspace and entity scopes exist (P1 close-out audit) but are
out of scope for v1; a later increment may extend the synthesis to
them, and must re-read their response shapes first — they are not
assumed identical to the inventory scope.

### 1.2 Exposure findings (P3 slice 1 output)

Source: `exposure.py`, `correlate_exposure(graph)` (:146). A finding
is a modeled correlation over exactly one three-edge chain of stored
single-hop edges:

```
ADVISORY --AFFECTS--> COMPONENT <--CONTAINS-- SBOM_SCAN <--HAS_SCAN-- RESOURCE (release_artifact)
```

Finding shape (read from the module):

```json
{
  "id": "<sha256 of (advisory, component, scan, release)>",
  "affected_resource": {"type": "RESOURCE", "id", "kind", "label"},
  "vulnerability": {"advisory_id", "severity", "fixed_version",
                    "component": {"id", "name", "version", "ecosystem", "purl"}},
  "evidence": {"edge_ids": [affects, contains, has_scan],
               "evidence_ids": [...], "scan_id", "advisory_node_id",
               "component_node_id", "release_node_id"},
  "freshness": "fresh | stale",
  "edge_freshness": {"affects", "contains", "has_scan"},
  "provenance": {"affects", "contains", "has_scan"},
  "assumptions": ["..."], "unknown": [{"missing_link": "release -> workload", ...}],
  "statement": "<modeled statement>"
}
```

Rules the synthesis relies on:

- Only `active` edges form a chain. A `stale` edge forms a finding
  labelled `stale`; a `superseded` / `invalidated` edge breaks the
  chain and is counted in `coverage.excluded_chain_links` with status
  and reason. The synthesis closes a finding by breaking its chain —
  i.e. by cutting at least one of its three edges — and a finding
  whose chain contains a stale edge is still a finding (it is not
  "already handled").
- Findings are deduplicated on `(advisory, component, scan, release)`
  and returned sorted by that tuple: deterministic output. The
  synthesis inherits that determinism (see §5.4).
- `MAX_FINDINGS` 500: above it the correlator raises, returning
  nothing partial. The synthesis treats that as "input unavailable".
- Coverage accounting travels with the findings
  (`advisories_seen`, `components_seen`, `scans_seen`,
  `releases_seen`, `affects/contains/has_scan_edges`, `findings`,
  `excluded_chain_links`, `unresolved_chain_links`,
  `unparsable_items`). A proposal reports the coverage it computed
  from, so a reader can see what was excluded or unresolved.

### 1.3 Recovery plans (2.0 engine output)

Source: `recoverability.py`, `verify_recoverability(snapshot,
contract, bounds, harden=False)` (:584). The plan structure (module
docstring + `_build_plans`, :100):

- **One plan per selected recovery point; the plans are OR
  alternatives.** Inside a plan, every requirement is an AND atom.
- Atom kinds (exact, from `_build_plans`): `recovery_point`,
  `key`, `recovery_authority`, `association`, plus the
  **shared** atoms `destination` and `validation_contract`, which
  belong to every plan — falsifying a shared atom falsifies every
  plan at once.
- A plan's key atoms are the backup's keys UNION the contract's
  `required_key_ids`. An atom is satisfied in a state when it holds,
  or when the trusted team can restore it with its own authorized
  repair actions (key re-enable, cancellation of key deletion, role
  acquisition) without further attacker interference
  (`trusted_closure`, :130; `atom_status`, :154).
- Verdict is three-valued and never collapses: `violation_found`
  (a replay-verified executable sequence falsifies every plan),
  `holds_within_bounds` (exploration exhausted the declared bound,
  no reachable state falsifies every plan, no evidence gap),
  `unknown` (evidence, semantics, or budget ran out first).
- The result carries `plans` (exported AND/OR structure),
  `killing_sets` (minimal hitting sets over falsifiable atoms, cap
  64), `unkillable_plan`, `minimum_killing_set` (with `method`:
  proven optimum or fallback — see §4.2), `witness` (replay-verified
  or absent), `bounds`, `unknown_reasons`, and `claim_scope`
  ("Conditional finite-model recoverability under the declared action
  bound, not unrestricted AWS safety or a live restore guarantee").
- **Bounds** (from the result's `bounds` block): `attack_depth`,
  `recovery_depth`, `max_states`, `timeout_seconds`. The synthesis
  re-verifies under the **same bounds** as the analysis it protects;
  it never silently widens them (widening a bound can flip a
  `holds_within_bounds` into a `violation_found`, and vice versa).

What the synthesis needs from the engine, per protected resource:
the contract(s) protecting it, the exported plans (with atoms and
their kinds), and the baseline verdict. The synthesis never
re-implements plan semantics: it reads `plans` from the verifier's
own output.

### 1.4 Candidate controls (the action space)

Source: the 1.5.0 defender-candidate actions
(`containment.py`, `defender_candidates`) and the hardening
candidates (`hardening.py`, `candidate_controls`,
`synthesize_hardening`, `apply_controls`), as already consumed by
`harden_recoverability` (`recoverability.py:696`). The hardening rule
is inherited verbatim: **a candidate counts only when the hardened
inventory re-verifies as `holds_within_bounds` under the 2.0 property
and every declared legitimate operation still authorizes**
(`harden_recoverability` docstring).

A candidate control is admissible as a synthesis action only if it
names the stored evidence it acts on: each candidate must map to the
graph edge(s) it would remove or invalidate and the exposure
finding(s) it would close. A candidate that cannot name its edges is
not a cut — it is an ungrounded suggestion, and the synthesis
refuses it. (Implementation must confirm the exact
`candidate_controls` / `defender_candidates` signatures against the
Mac code; this design does not re-specify them.)

## 2. The synthesis problem, formalised

### 2.1 Decision variables

One Boolean per candidate control: `cut_c` is true when the proposal
includes control `c`. The proposal is the set `{c : cut_c}`.

### 2.2 Objective — minimise exposure

Exposure is measured **from the findings**, in this order (the
ordering is part of the design, not a default to be tuned silently):

1. **Findings closed** (count): a finding is closed when at least
   one edge of its chain is cut. Primary objective: maximise
   findings closed.
2. **Advisories closed** (count): an advisory is closed when all of
   its findings are closed. First tie-break.
3. **Fewest cuts**, then **lowest estimated remediation cost**
   (§6), then **lexicographically smallest sorted cut-id list**.
   Final tie-breaks, so the output is deterministic.

Severity is **not** part of the objective: it is absent (`None`) on
many findings and must never be invented. Severity, when present, is
reported per finding and per alternative, never optimised on. A
future increment may add an operator-supplied severity-weighted
variant; v1 does not have one.

"Minimise exposure" therefore means: maximise findings closed under
the hard constraints of §2.3. The synthesis never claims to minimise
exposure in any sense beyond the findings it was given (unknown
workload exposure, unparsed items, and excluded chain links are
reported, not optimised away).

### 2.3 Hard constraints — the recovery floor

These are hard constraints in the solver, not preferences. A proposal
that violates any of them is not a proposal; it is rejected before
ranking.

- **C1 — one surviving plan per protected resource.** For every
  protected resource `r` (every resource with at least one contract
  in scope), at least one recovery plan for `r` must survive the cut
  set. "Survive" is defined twice, at two stages (§4): a
  conservative Boolean sufficient condition in the solver, and the
  real re-verification in §4.3. Both must hold.
- **C2 — shared atoms are never cut.** The `destination` and
  `validation_contract` atoms belong to every plan. Any cut that
  would falsify a shared atom falsifies every plan at once, so no
  such cut is admissible in any proposal. The solver forbids them
  outright rather than discovering it per candidate.
- **C3 — repair closure is preserved.** A cut must not remove any
  action the trusted recovery team needs to repair an atom
  (key re-enable, cancellation of key deletion, role acquisition —
  the repair actions of `trusted_closure` / `atom_status`). If the
  mapping from a cut to a repair action is unsure, the cut is
  inadmissible (fail closed). The mapping table is §3.2; it is the
  synthesis's core semantic decision and must be reviewed as such.
- **C4 — legitimate operations still authorize.** After the cuts,
  every declared legitimate operation still authorizes (the hardening
  rule, §1.4). A proposal that blocks legitimate work is rejected,
  even if it closes every finding.
- **C5 — bounds are inherited, never widened.** The solver deadline,
  the engine bounds (§1.3), and the graph caps (§1.1) are inputs.
  A solver or re-verification run that exceeds its deadline returns
  `unknown` for that candidate, and the candidate is not ranked as
  verified (see §4.4).

### 2.4 What a cut is, exactly

A cut is a triple: `(control, edge_ids, findings_closed)` — the
candidate control, the stored graph edge ids it removes or
invalidates, and the findings whose chains those edges break. The
proposal reports all three, so every closed finding traces to a named
edge and a named control. A cut that closes a finding without naming
the edge is not reported as closing it.

## 3. The atom-to-cut mapping (the semantic core)

### 3.1 Why this table exists

The solver reasons over Booleans; the engine reasons over states.
The mapping is the bridge: for each atom kind, which cuts touch it.
It must be **conservative**: a cut touches an atom if it *may*
falsify it or remove its repair path. Over-approximation only ever
rejects a proposal (fail closed); under-approximation would certify
a proposal that breaks recovery. The implementation must build this
table from the engine's own atom evaluation (`atom_status`,
`_point_status`, `_key_status`, `_authority_status`,
`_association_status`, `_destination_status`,
`_validation_status`, `trusted_closure`), not from intuition about
what a control "should" do.

### 3.2 The table (v1)

| Atom kind | What it needs (from `recoverability.py`) | A cut touches it when the cut … |
|---|---|---|
| `recovery_point` | The backup survives and is usable; status COMPLETED/AVAILABLE; EBS/EC2; RPO met (`_point_status`, :170) | Deletes, disables, or makes unrestorable the recovery point or its storage; removes the restore path for its resource type |
| `key` | The KMS key is usable or repairable: Enabled, or Disabled/PendingDeletion with the trusted team's repair (cancel deletion / re-enable) available (`_key_status`, :196) | Disables the key's repair actions; removes the trusted team's cancel-deletion or re-enable authorization; deletes the key |
| `recovery_authority` | A trusted principal can start the restore and pass the service role (`_authority_status`, :245) | Removes the trusted principal's assume-role path or the service-role trust the restore needs |
| `association` | The recovery point is associated with the declared workload (`_association_status`, :287) | Removes the workload association (the association is a stored fact; a cut that deletes it kills the plan) |
| `destination` (shared) | The destination is usable and its restore role trusts the Backup service (`_destination_status`, :301) | **Never admissible** (C2). Any cut touching the destination is refused before solving |
| `validation_contract` (shared) | Declared validation and required restore actions remain authorized (`_validation_status`, :322) | **Never admissible** (C2). Any cut touching validation authorization is refused before solving |

### 3.3 Open mapping questions (decided at implementation, recorded here)

- The exact capability each candidate control removes must be read
  from `candidate_controls` / `defender_candidates`, not assumed
  from control names. If a control's effect cannot be mapped to
  specific atoms, it is excluded from the action space with its id
  recorded in the proposal's `excluded_controls` list and the reason
  (`unmappable_effect`), not silently dropped.
- Repair actions are the trusted team's *own authorized* actions.
  A cut that removes an attacker action the repair path happens to
  share must be evaluated on the repair path, not on the attacker
  path: if the repair needs it, the cut touches the atom.
- The mapping table is a pinned artifact: it is part of the
  refinement fingerprint extension (§8.2). Changing the table is a
  T1 trigger (requalification required).

## 4. The engine — two stages, solver then verifier

### 4.1 Stage 1 — Z3 Optimize over the Boolean encoding

Variables: one Boolean per admissible candidate control (§1.4,
§3.3). Constraints:

- For each protected resource `r`, for each plan `p` of `r`:
  `survives(p) = AND over atoms a in p of NOT touches(cut_set, a)`.
  Constraint: `OR over p of survives(p)` (C1, Boolean form).
- `cut_c = False` for every control touching a shared atom (C2)
  and every control touching a repair action (C3) — these are
  pre-solved out, not left to the optimizer.
- Objective: maximise findings closed, then advisories closed, then
  minimise cuts, then cost (§2.2). Encoded as a lexicographic
  objective (sequential `Optimize` calls, or a single weighted sum
  with weights that provably encode the lexicographic order — the
  implementation must state which and why the weights are safe;
  sequential optimisation is the default).

The solver is `z3.Optimize`, the same tool the engine already uses
for the cheapest killing set (`_minimum_cost_killing_set`,
`recoverability.py:474`). The synthesis reuses that pattern,
including its honesty rule (see §4.2).

### 4.2 Timeouts and the optimality tag (R1 lesson)

The P4 semantic audit flags R1: the cheapest-killing-set solver call
has no timeout of its own (audit §5; `p4-semantic-audit.md`). Whether
or not the Mac code has since bounded it, P5's rule is absolute:

- **Every solver call carries an explicit timeout**, derived from a
  stated deadline: `timeout_ms = min(remaining_deadline_ms,
  per_call_cap_ms)`, with the per-call cap a named constant in the
  module (default proposed: 30,000 ms; the implementation records
  the value it uses). A call that exceeds it returns the fallback,
  never a partial optimum presented as optimal.
- **Every result carries a `method` tag**, exactly as
  `_minimum_cost_killing_set` does: `"proven_optimum"` only when the
  solver returned `sat` AND the objective's lower bound equals its
  upper bound within the deadline; otherwise `"fallback_estimate"`
  (bounded enumeration over the candidates found) with the fallback
  named. A proposal built from a fallback estimate is labelled as
  such in the what-if workspace and in the proposal record — it is
  never presented as optimal.
- **"Optimal" without solver evidence is never claimed.** Optimality
  is conditional on the enumerated candidate set (the hardening
  docstring's rule) and on the method tag. The design states this in
  §7 as an UNKNOWN-by-design item.

### 4.3 Stage 2 — re-verification with the real engine (the verdict)

The solver's top candidates (up to a named cap, default proposed:
5) are re-verified, in rank order, by applying each candidate's
controls to a **copy** of the snapshot (never the stored snapshot,
never a live system) and running `verify_recoverability` under the
same bounds (§1.3) for every contract in scope, plus the legitimate-
operation check (C4). A candidate is **verified** only when every
contract re-verifies `holds_within_bounds` and C4 passes. Outcomes:

- Verified → the candidate is a proposal, ranked as in §5.
- Any contract `violation_found` → the candidate is rejected, with
  the witness and the falsified plans recorded in the proposal's
  `rejected` list (evidence that the solver's sufficient condition
  was too weak — see §4.5).
- Any contract `unknown` → the candidate is `unknown`, reported with
  its `unknown_reasons`, never ranked as verified and never ranked as
  rejected. The workspace shows it separately (§7.2).

The re-verification is the verdict. The solver is a filter. No
proposal is ever certified on the solver's word alone.

### 4.4 Deadlines and unknown propagation

- The synthesis has an overall deadline (named constant, default
  proposed: the engine's `timeout_seconds` bound, capped at 300 s
  as in `harden_recoverability`). Stage 1 and Stage 2 share it;
  Stage 2 stops starting new re-verifications when the deadline is
  near, and reports the un-attempted candidates as `not_attempted`
  with reason `deadline`, not as failures.
- `unknown` propagates: an `unknown` from the graph (422 / limit),
  the correlator (limit), the solver (timeout / inconclusive), or
  the verifier is reported as `unknown` with its reason at the exact
  stage it arose. Nothing downstream of an `unknown` is presented as
  settled.

### 4.5 When the two stages disagree

If Stage 1 admits a candidate that Stage 2 rejects, the Boolean
sufficient condition was too weak for that candidate. That is
expected occasionally and is not a defect in either stage — but it
must be recorded: the rejected candidate, the falsified plan(s), and
the witness go into the proposal record, and the mapping table (§3.2)
gains a review note. If Stage 2 rejects *every* Stage 1 candidate,
the synthesis returns "no verified proposal" with the closest
candidate's failure (§5.3), not an empty success.

## 5. Conflict explanations and alternatives

### 5.1 When no policy satisfies both (UNSAT)

When Stage 1 finds no assignment (UNSAT), the synthesis must say
**exactly which recovery requirement blocks which cut**. Method:

- Solve with assumption literals: one assumption per plan-survival
  constraint (C1 per resource) and per cut-admissibility rule
  (C2/C3). On UNSAT, read the solver's unsat core and map each core
  literal back to its constraint.
- Report each core element in plain words: the cut, the plan, and
  the atom — e.g. "Cut `deny-kms-disable-key-x` would falsify the
  `key` atom of every surviving plan for resource `r` (plans P1, P2
  both need key-x usable or repairable; no plan survives without
  it)". The core is minimal by construction (assumption-based core),
  so the explanation names the blocking set, not every constraint.
- If the solver returns `unknown` instead of UNSAT (timeout), there
  is no core: report `unknown` with reason `solver inconclusive`,
  and fall back to bisection — re-verify with each cut removed in
  turn — only if the deadline allows; otherwise report the
  inconclusive result plainly.

### 5.2 Ranked alternatives

Every verified proposal is an alternative. Ranking (§2.2, applied
after Stage 2): findings closed (desc), advisories closed (desc),
cuts (asc), estimated cost (asc), sorted cut-id list (lexicographic).
Each alternative states, in its own record:

- `cuts`: the control ids, each with its edge ids and findings
  closed (§2.4).
- `removes`: the findings closed (ids + advisory + component +
  release), and the advisories fully closed.
- `preserves`: per protected resource, the surviving plan(s) with
  their re-verified verdicts (`holds_within_bounds`) and bounds.
- `method`: `proven_optimum` or `fallback_estimate` (§4.2).
- `cost`: estimated remediation cost (§6).
- `verification`: per-contract verdicts, witness status, unknown
  reasons (empty when fully verified).

Determinism: same inputs (same graph fingerprint, same findings,
same contracts, same bounds) produce the same ranked list. The
ranking tie-breaks (§2.2) exist to guarantee this; a test pins it
(§10).

### 5.3 No verified proposal

When Stage 1 is UNSAT (§5.1) or Stage 2 rejects every candidate
(§4.5), the synthesis returns a `no_verified_proposal` result with:
the conflict explanation (§5.1) or the closest candidate's failure
(the highest-ranked Stage 1 candidate, its falsified plans, and its
witness), plus the `unknown` candidates if any. An empty alternatives
list with a full explanation is a successful synthesis run, not an
error — "no safe cut exists" is an answer.

### 5.4 Determinism and bounds (summary table)

| Bound | Value (v1) | Source |
|---|---|---|
| Graph nodes / edges / response | 2,000 / 4,000 / 2 MB | `security_graph.py` caps |
| Exposure findings | 500 | `exposure.py` `MAX_FINDINGS` |
| Killing sets enumerated | 64 | `recoverability.py` `MAX_KILLING_SETS` |
| Checker states / transitions | 4,096 / 32,768 | `recovery_properties.py` caps |
| Symbolic failure bound `k` | 0–32 steps | `bounded_failure_check` |
| Solver per-call timeout | 30,000 ms (proposed default) | §4.2, named constant |
| Synthesis overall deadline | engine `timeout_seconds`, ≤ 300 s | §4.4, cf. `harden_recoverability` |
| Alternatives re-verified | 5 (proposed default) | §4.3, named constant |
| Alternatives returned | 5 (proposed default) | §5.2, named constant |

A bound breach returns `unknown` (or the stage's documented
fallback), never a partial result presented as complete.

## 6. Estimated remediation cost

Cost is an **estimate in control-weight units, never money, never a
quote**. Source: the hardening weights (`harden_recoverability`
takes `weights`; `candidate_controls` carry the weights). Each
alternative reports:

- `total_weight`: sum of its controls' weights.
- `breakdown`: per-control weight and effort class (the class comes
  from the control definition; the implementation must not invent
  classes — if a control carries no weight, it contributes `None`
  and the total is reported as a lower bound with that stated).
- A fixed note: "Estimated remediation cost in control-weight units.
  Not a monetary quote, not a time estimate, not a commitment. The
  weights are the hardening weights; changing them changes the
  ranking's last tie-break only, never the hard constraints."

Cost never overrides a hard constraint and never enters the primary
objective (§2.2). If weights are absent for every control, cost is
reported as `unknown` and the ranking falls through to the cut-id
tie-break.

## 7. The interactive what-if workspace

### 7.1 Shape

The workspace is a **draft**: a proposed configuration held against
the original, re-verified on demand, never applied. v1 holds the
draft client-side (in the page state, following the P7 Exposure page's
pattern); the server holds no draft table and no migration is needed
for v1. If a later increment persists drafts, that is a new design
decision (new table = migration 0024+, with its own ownership and
retention rules), not a silent extension of this one.

### 7.2 One workspace record

```json
{
  "original_config": {"controls": ["..."], "policy_document": "<as stored>",
                      "graph_fingerprint": "<projection_sha256>", "as_of": "<iso>"},
  "proposed_config": {"controls": ["..."],
                      "diff": {"added": [...], "removed": [...]}},
  "removed_exposures": {"findings_closed": ["<finding ids>"],
                        "advisories_closed": ["<advisory ids>"]},
  "reduced_exposures": {"advisories_partly_closed":
                        [{"advisory_id": "...", "findings_closed": n,
                          "findings_remaining": m}]},
  "affected_dependencies": {"edges_removed": ["<edge ids>"],
                            "edges_invalidated": ["<edge ids>"],
                            "nodes_affected": ["<node ids>"],
                            "contracts_with_changed_evidence": ["<contract ids>"]},
  "surviving_recovery_alternatives": {"<resource id>":
                        [{"plan": "<backup id>", "verdict": "holds_within_bounds",
                          "bounds": {...}}]},
  "formal_verification_results": {"<contract id>":
                        {"verdict": "holds_within_bounds | violation_found | unknown",
                         "method": "proven_optimum | fallback_estimate",
                         "witness": "<replay-verified witness or null>",
                         "unknown_reasons": ["..."]}},
  "estimated_remediation_cost": {"total_weight": 0, "breakdown": [...],
                                 "note": "<fixed cost note, §6>"},
  "supporting_evidence": {"finding_ids": [...], "edge_ids": [...],
                          "evidence_ids": [...], "provenance": {...},
                          "graph_fingerprint": "<projection_sha256>",
                          "manifest": {"engine_commit": "...", "fingerprint": "..."}},
  "state": "draft | verified | stale | unknown",
  "conflict": "<§5.1 explanation or null>"
}
```

Notes on the fields:

- `removed_exposures` vs `reduced_exposures`: a finding is closed
  when its chain is broken (§2.2). An advisory is *reduced* when
  some of its findings close but others remain; it is *removed*
  (closed) only when all of them close. Both levels are reported;
  neither is rounded.
- `affected_dependencies` names the stored edges the proposal
  removes or invalidates, the nodes they touch, and the contracts
  whose evidence edges change. A proposal that cannot name its
  affected dependencies is not a proposal (§2.4).
- `formal_verification_results` carries the per-contract verdicts
  from Stage 2 (§4.3), including witnesses (replay-verified or
  absent) and `unknown_reasons`. It also records the temporal
  checker results where run (§7.3).
- `state` is `draft` until Stage 2 verifies it (`verified`); it
  becomes `stale` when the graph fingerprint changes (§7.4) and
  `unknown` when any verification leg returns `unknown`.
- The workspace extends the P7 Exposure page's views (Findings,
  Exposure graph, Coverage & assumptions) with a fourth view:
  *Proposed policy* — the diff, the surviving recovery
  alternatives, and the verification results, side by side with the
  original.

### 7.3 The temporal checker in the workspace (what it can and cannot say)

Where the recovery transition system for a contract is available as
an explicit finite system (the `external_recovery_model.py` form:
successor tuples, initial state, `goal` / `failure` label sets),
the workspace may run `check_recovery_properties` and report its
four fields, using the P4 fragment's exact meanings
(`p4-r2-r3-design.md` §B):

- `possible_recovery` (`EF goal`): a goal state is reachable; the
  witness is a shortest path. Existential only — it says nothing
  about any other path.
- `inevitable_recovery` (`AF goal`): the initial state is in the
  least-fixed-point `winning` set — **every** path reaches a goal.
  No fairness assumption: a non-progress cycle or a finite refusal
  refutes it even when another path validates. A `winning` result
  means "every schedule reaches the goal", not "every *fair*
  schedule reaches the goal".
- `avoids_failure` (`AG ¬failure`): no failure state is reachable.
  Read together with `AF goal`: a state can be winning for `AF`
  and refuting for `AG` (a failure reachable *through* a goal
  still refutes `AG`).
- `non_goal_deadlocks`: reachable non-goal states with no successors
  (terminals stutter; a goal state is never a deadlock).
- `bounded_failure_check` (`EF≤k failure`, k ≤ 32, symbolic,
  replay-verified): whether a declared failure is reachable within
  k steps.

Limits, stated in the workspace wherever these results appear:

- The checker is two-valued over the graph it is given; `unknown`
  is a **resource** verdict (state / transition / deadline limit),
  never a third truth value and never a semantic verdict.
- No nested operators, no until/release, no past operators, no
  real-time bounds, no probabilities (§B.3). The checker deadline
  is a compute budget, not a property of the system; the symbolic
  bound `k` is a step count, not a time. Neither is the contract
  RTO.
- **"Guaranteed eventual recovery" is not a liveness guarantee.**
  `AF goal` over the declared fragment means every path in the
  finite model reaches a goal state under stuttering terminals and
  no fairness assumption. It does not mean the real system will
  recover, and the workspace must never phrase it that way. (P4
  audit R3.)
- Symbolic counterexample paths are deterministic run-to-run on one
  machine but **not canonical across machines**; only the status and
  the replay-validity of the path are meaningful (§B.3, §B.4).
- The checker is a second leg, not the verdict: the 2.0 engine's
  re-verification (§4.3) is the verdict on recovery; the temporal
  checker corroborates the shape of the result (possible vs
  inevitable vs avoids-failure) where its input system exists. Where
  no explicit transition system exists for a contract, the temporal
  fields are `unknown` with reason `no transition system`, not
  omitted and not defaulted.

### 7.4 Staleness

A workspace record is bound to the graph fingerprint it was computed
from (§1.1) and to the engine commit and fingerprint in its manifest
(§8.2). It becomes `stale` when any of these change: the graph
fingerprint, a contract in scope, the findings input, or the engine
commit. A stale record is shown with its stale reason and its old
results marked stale; it is never re-presented as current, and it is
never silently re-verified — re-verification is an explicit user
action that produces a new record. (P4 design §A.2 stale rule.)

## 8. What is UNKNOWN by design

This section is part of the design, not a caveat to be trimmed. Each
item names what P5 does not know or does not claim, so no future
reader mistakes a proposal for more than it is.

1. **No automatic application.** P5 proposes; it never applies a
   policy to a live system, a stored contract, or a graph edge.
   Application is a separate human-owned step outside P5.
2. **No optimality without solver evidence.** A proposal is optimal
   only relative to the enumerated candidate set, the stated bounds,
   and a `proven_optimum` method tag (§4.2). A fallback estimate is
   labelled as such. No other optimality is claimed.
3. **Cost estimates are estimates.** §6: control-weight units, never
   money, never time, never a quote.
4. **No live AWS.** Every input is stored evidence; every verdict is
   over a finite model under declared bounds. The engine's
   `claim_scope` travels with every proposal.
5. **Workload exposure is unknown.** No release→workload edge exists;
   no proposal claims a workload is protected or exposed.
6. **No transitive exposure.** No transitive `DEPENDS_ON`, no
   release→workload, no advisory→contract/analysis, no compromised
   edge (P3 §9). A missing leg is `unknown` with a `would_need`.
7. **No invented severity, fixed version, or provenance.** Absent
   values stay absent; `assumption` stays unpopulated.
8. **"Guaranteed eventual recovery" is not a liveness guarantee.**
   §7.3: `AF goal` over the declared fragment, no fairness, finite
   model, stuttering terminals.
9. **Unknowns propagate as unknown.** An `unknown` at any stage is
   reported with its reason; nothing downstream is presented as
   settled (§4.4).
10. **The fingerprint does not cover P5 yet.** The R2 obligations
    (§8.2) are open until the implementation extends the table and
    the manifest checker passes. A P5 proposal cites the fingerprint
    state at the time it was computed; a `conditional_review` state
    is reported, not hidden.
11. **The mapping table (§3.2) is a premise, not a proof.** Its
    conservativeness is reviewed, not verified by the solver. A wrong
    mapping can only reject proposals (fail closed) — it cannot
    certify a breaking one — *provided* Stage 2 re-verification runs.
    If Stage 2 is ever skipped, no proposal is certified at all.
12. **No second independent implementation.** The 2.0 layer's
    independent leg is still missing (P4 audit §3, row 1; P4 design
    §A.4). The temporal checker corroborates shape, not verdicts.

## 9. Refinement and requalification (R2)

P5 implementation must do the following, in this order, before it
files for verification (P4 design §A):

### 9.1 Extend the fingerprint table

Add to the `SEMANTICS` table (`refinement_scope.py`), each named by
file and qualified name exactly as the table expects:

- `policy_synthesis.py` (new module): every public function the
  synthesis adds — at minimum the encoding, the solver driver, the
  conflict explainer, the ranking function, and the workspace
  builder. The implementation lists the exact names when the module
  exists; this design does not invent them.
- `recoverability.py` (already required by P4 §A.1, still open):
  `VERSION`, `MAX_KILLING_SETS`, `_point_status`, `_key_status`,
  `trusted_closure`, `plan_status`, `recovery_status`, `_explore`,
  `_replay`, `_minimal_hitting_sets`, `_killing_sets`,
  `_minimum_cost_killing_set`, `_compose_witness`,
  `verify_recoverability`, `harden_recoverability`.
- `validation/recovery_properties.py` (already required by P4
  §A.1): `check_recovery_properties`, `bounded_failure_check`,
  `replay_liveness_counterexample`, `replay_failure`.
- The mapping table (§3.2) as a pinned artifact: its content is
  hashed with the module, so a mapping change is a fingerprint
  change.

Compute a **new pin only after** the extended table is in place. The
current pin `a8e60c15…` is the pin of the five-file table and must
not be quoted as evidence about any file outside that table —
including the new synthesis module.

### 9.2 Close the call-closure test

A test must fail if any function called by a pinned declaration is
itself unpinned and not on an explicit exclusion list with a recorded
reason (P4 §A.1). Until that test exists, the fingerprint's claim is
"these named declarations did not change", never "the semantics did
not change". P5's new module enters that test on arrival.

### 9.3 Manifests for every new evidence record

Each evidence record the synthesis produces (proposal records,
crosscheck runs, re-verification logs) carries a manifest entry
(P4 §A.2): record name, engine commit, engine fingerprint,
per-dependency SHA-256, state `current | stale`. The generator file
is a listed dependency of its own record (the P4 §A.2 observed gap:
`external_recovery_model.py` was not pinned). A change to any
dependency makes the dependent record **stale**, not "needing
review"; a stale record must not be cited as evidence until it is
re-run and re-recorded.

### 9.4 Triggers T1–T7 apply to P5

Any pinned-declaration change (T1), transitive-callee change (T2),
bounds/cap change (T3 — including every bound in §5.4),
Z3-version / solver-timeout / new-solver-call-site change (T4), any
change to `backend/validation/` checkers or model files (T5), any
change to a case generator (T6), or any engine-commit advance (T7)
fires **requalification_required** for the affected scope, and the
affected records go stale until the stated re-run completes. A
trigger never discharges an obligation (P4 §A.3).

## 10. File list (implementation increment)

| File | Change |
|---|---|
| `backend/app/policy_synthesis.py` | **New.** Pure synthesis: input validation (graph schema 6 + scope, findings shape, plans shape), atom-to-cut mapping (§3.2), Z3 encoding + solver driver with explicit timeouts and method tags (§4.1–4.2), conflict explainer (§5.1), ranking (§5.2), cost (§6), workspace builder (§7.2). No DB access, no I/O, no live AWS. Bounded (§5.4). |
| `backend/app/main.py` | **One route addition** (propose + poll, see §11.1). No other route touched. Gate to be pinned at implementation to match the recoverability-job route (see §11.1). |
| `backend/app/engine/recoverability.py` | **No change.** Consumed unchanged through `verify_recoverability` / `harden_recoverability`. |
| `backend/app/exposure.py` | **No change.** Consumed unchanged through `correlate_exposure`. (Location: the landed P3 module path, once confirmed per §0.3.) |
| `backend/app/security_graph.py` | **No change.** Consumed unchanged. |
| `backend/validation/recovery_properties.py` | **No change.** Consumed unchanged through `check_recovery_properties` / `bounded_failure_check` where a transition system exists. |
| `backend/tests/test_p5_policy_synthesis.py` | **New.** Unit + integration tests (§11.2). |
| `backend/tests/test_p5_policy_synthesis_conflicts.py` | **New.** Conflict-explanation tests (§5.1, §11.2). |
| `backend/tests/test_p5_policy_synthesis_ranking.py` | **New.** Ranking + determinism tests (§5.2, §11.2). |
| `next-increments/refinement/` (`refinement_scope.py`, manifests) | **Extend.** SEMANTICS table (§9.1), call-closure test (§9.2), manifest entries (§9.3). |
| `docs/` (design record) | This document. No other doc touched. |

No migration in v1 (the workspace draft is client-side, §7.1). No
frontend file in v1 except the P7 page extension, which is a
separate increment with its own design note (it consumes the proposal
API; it does not change the synthesis).

## 11. Test list and acceptance bar

### 11.1 API shape (to be pinned at implementation)

- **Propose:** `POST /api/v4/policy-synthesis/proposals` with
  `{inventory_id, contract_ids, bounds}`. The synthesis runs as a
  job (202 + poll, the app's existing job pattern — the engine runs
  can take up to `timeout_seconds`), **not** as a synchronous call.
  The what-if preview (§7.1) is a separate synchronous endpoint
  with a small deadline (proposed: 10 s) that returns Z3-only
  ranked candidates **labelled `not re-verified`**; it never
  presents a candidate as verified.
- **Poll:** `GET /api/v4/policy-synthesis/proposals/{id}` returns
  the ranked alternatives + workspace payload (§7.2) or the
  `no_verified_proposal` result (§5.3).
- **Gate:** to be pinned at implementation to match the
  recoverability-job route (`POST /api/jobs/recoverability`): the
  implementation reads that route's gate from `main.py` and uses the
  same rule, and the verification checks it. This design does not
  guess the gate.
- **No apply endpoint.** There is no route that applies a proposal.
  If one is ever added, it is a separate design with its own hold
  and its own verification.

### 11.2 Tests

**Unit (pure, hand-built inputs, no DB, no engine):**

- Encoding: each hard constraint (C1–C5) admits/rejects exactly the
  intended assignments on hand-built plan/cut structures, including
  the shared-atom refusal (C2) and the repair-closure refusal (C3).
- Conflict explanation: a hand-built UNSAT instance yields the
  minimal core and the exact plain-words mapping (§5.1); a
  solver-`unknown` instance yields `unknown`, not a fabricated core.
- Ranking: the §2.2 order on hand-built alternatives, including all
  tie-breaks; determinism — same inputs produce byte-identical
  ranked lists (pinned test).
- Cost: weights present / partially absent / absent (§6); total
  reported as a lower bound when a weight is `None`.
- Bounds: every bound in §5.4 trips to `unknown` / fallback as
  specified, never to a partial result presented as complete.
- Input validation: wrong graph schema version, wrong scope, a graph
  over the caps, findings over `MAX_FINDINGS` — all rejected, not
  truncated or coerced.

**Integration (real paths, no writer mocks, no hand-seeded edge rows):**

- Real inventory graph → real `correlate_exposure` findings → real
  contracts → synthesis → Stage 2 re-verification with the real
  2.0 engine: at least one verified proposal on a seeded chain with
  a genuine exposure and a genuine surviving plan (the E06 phase-2
  pattern: trap/safe/shared contracts; the safe contract's plans
  must survive).
- Conflict case: a seeded chain where every cut breaks every plan —
  synthesis returns `no_verified_proposal` with the exact blocking
  explanation (§5.1), and Stage 2 agrees (no candidate verified).
- Unknown propagation: a seeded chain with an `unknown` baseline
  verdict (or a forced solver timeout) — synthesis reports
  `unknown` with the reason, never a ranked proposal.
- Staleness: a proposal computed from graph fingerprint F, then the
  graph re-projected (a rescan changes the fingerprint) — the old
  record reports `stale` with its reason.
- Temporal leg (where a transition system exists): the workspace's
  `AF` / `AG` / `EF≤k` fields match the checker's own outputs on the
  same system (read together, §7.3); the `no transition system`
  case reports `unknown` with that reason.

**Regression (must keep passing unchanged):**

- The graph suite (`test_v4_security_graph.py`), the exposure suite
  (`test_exposure.py`), the recoverability suite, and the
  `recovery_properties` crosscheck suites (42 + 33 cases) — all
  green, no test suppressed or skipped to make P5 pass.

### 11.3 Acceptance bar (for GPT 2 verification)

- Diff is exactly the files in §10, nothing else.
- Every proposed cut traces to a stored edge id and a named control
  (§2.4); every closed finding traces to a broken chain edge.
- No partial output on any limit breach (§5.4); every `unknown`
  carries its reason and stage.
- No invented severity, fixed version, provenance class, or cost;
  `assumption` never returned; unknown legs explicit with
  `would_need`.
- No proposal certified on the solver's word alone: every ranked
  alternative carries its Stage 2 re-verification (§4.3) and its
  `method` tag (§4.2).
- The mapping table (§3.2) is reviewed line by line against the
  engine's atom evaluation; unmappable controls are listed in
  `excluded_controls`, never silently dropped.
- The fingerprint extension (§9.1) and manifests (§9.3) are in
  place; the pin is recomputed after the extension, never quoted
  from the five-file table.
- The what-if preview endpoint is labelled `not re-verified` in
  both its response and its tests; no test asserts a preview
  candidate is verified.

## 12. Open questions (for the main chat — not decided here)

1. **Cost weights:** the hardening weights are the cost source (§6).
   If the weights do not exist yet for some controls, is the
   implementation to add them (a hardening change, out of P5's
   scope) or to report cost `unknown` for those controls? Decide
   before implementation.
2. **Re-verification cap:** §4.3 proposes 5 candidates re-verified,
   §5.2 proposes 5 alternatives returned. Confirm or change the
   numbers; they are named constants either way.
3. **Solver per-call cap:** §4.2 proposes 30,000 ms. Confirm or
   change; it is a named constant either way.
4. **What-if preview deadline:** §11.1 proposes 10 s synchronous.
   Confirm or change; the `not re-verified` labelling is not
   negotiable.
5. **Draft persistence:** v1 holds drafts client-side (§7.1). If the
   main chat wants persisted drafts, that is a new design decision
   (migration, retention, ownership) — say so before implementation,
   not during it.
6. **R1 status:** the P4 audit says the killing-set optimizer has no
   timeout of its own; the Mac code as read sets a deadline-derived
   timeout (`_minimum_cost_killing_set`). The implementation must
   re-check R1 against the Mac code it builds against and record
   which is true. P5's own solver calls carry explicit timeouts
   regardless (§4.2).
7. **Route gate:** §11.1 leaves the propose gate to be pinned to the
   recoverability-job route at implementation. If the main chat
   wants a different gate (e.g. owner-only), say so before
   implementation.
8. **P3 landing check:** §0.3 — confirm P3 slice 1's verification
   and landing commit before P5 implementation starts.

## 13. Sources (exact, for the implementer and the verifier)

- Graph: `backend/app/security_graph.py` (Mac, schema 6) —
  `SCHEMA_VERSION` :33, caps :34–39, `COVERAGE_NOTES` :64,
  `PROVENANCE_NOTES` :108, `classify_provenance` :123,
  `_edge_record` :374, `begin_projection_read` :396,
  `with_current_attribution` :405, `inventory_security_graph` :420.
- Engine: `backend/app/engine/recoverability.py` (Mac, 2.0.0) —
  module docstring (plan AND/OR, three-valued verdict),
  `_build_plans` :100, `trusted_closure` :130, `atom_status` :154,
  `_killing_sets` :464, `_minimum_cost_killing_set` :474,
  `verify_recoverability` :584, `harden_recoverability` :696,
  `MAX_KILLING_SETS` 64 (:66).
- Checker: `backend/validation/recovery_properties.py` (Mac) —
  `check_recovery_properties` :18, `replay_liveness_counterexample`
  :102, `bounded_failure_check` :123, `replay_failure` :168;
  `MAX_STATES` 4096, `MAX_TRANSITIONS` 32768.
- Exposure: `~/workspace/v4-work/p3-exposure/backend/app/exposure.py`
  — `correlate_exposure` :146, `SUPPORTED_SCHEMA_VERSION` 6,
  `SUPPORTED_SCOPE` `saved_inventory_evidence`, `MAX_FINDINGS` 500,
  `MODELED_STATEMENT`, `ASSUMPTIONS`, `_WORKLOAD_UNKNOWN`.
- Plan: `~/workspace/v4-work/p1-continuation-plan.md` §2 (schema,
  provenance §2.3), §3 (increments), limits 2000/4000/2 MB.
- Semantics: `~/workspace/v4-work/p4-extend/p4-r2-r3-design.md` §A
  (R2: fingerprint §A.0–A.1, manifest + stale rule §A.2, triggers
  T1–T7 §A.3, open items §A.4), §B (fragment §B.1, semantics §B.2,
  unsupported §B.3, extension path §B.4).
- P3 plan: `~/workspace/v4-work/p3-exposure/p3-plan.md` (§9 design
  rules, B6 stale rule).
- Consumer: `~/workspace/v4-work/p7-exposure-page/` (P7 Exposure
  page: Findings, Exposure graph, Coverage & assumptions views;
  derivation from stored edges only).
