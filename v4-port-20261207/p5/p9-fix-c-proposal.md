# Fix C — P9 lab L5/L7 produce Proposal rows (proposal for MacBook)

Status: **DESIGN ONLY. NOTHING IS APPLIED.** No code in the VM
work tree or on the Mac was changed to write this; every line
number below was read from the files as they stand, 2026-12-07.
MacBook rules on Fix C alongside Fix A/B
(`p9-operational-lab/fix-designs.md`). Red Panda owns the P9
lab and its rebase plan — this is a proposal for MacBook, not
an edit to the lab. Beta wrote it because Beta owns the
proposals table and the worker writer (`persist_proposal`) the
lab needs to call.

## §1 The gap (Green Peas, `d9-beta-compat-check.md` §2)

The D9 policy-pair comparison (`harness/
measure_d09_policy_pair.py`) assumes the lab's L5 and L7
syntheses are persisted proposals, identified by synthesis
job_ids: the second-run plan (§4.1) says "the L5 row is the
one whose `job_id` is the lab run's L5 synthesis job", and
step 3.3 pulls the two rows by those job_ids from
`run.json`. The current lab does not do that:

- `operational_lab.py` has **no `synthesize(` call at all**
  in L5/L7. `_l5_over_contain` (line 774) hand-builds the
  excessive control (`"lab-excessive-deny-restore"`, line
  810) and calls only `_p5.validate_controls` /
  `_p5.classify_control`. `_l7_preserve` (line 883)
  hand-builds the alternative (`"lab-remove-pyyaml"`,
  line 915) the same way.
- Neither step creates a policy_synthesis Job, and neither
  calls `persist_proposal` (the writer lives in the worker's
  `run_once` policy_synthesis branch, which the lab never
  enters).
- The dry-run export proves it: `run.json` carries exactly
  **one** `job_id` — the lab run's own — no step carries a
  `job_id`, and the file contains zero mentions of
  "synthesis".

Consequence: the pull (plan step 3.3) finds **no rows**, and
the script fails loudly ("proposals file is missing the
'excessive'/'alternative' role"). The comparison cannot run
against the current lab as designed. This is not a Beta
field mismatch and not a script bug — it is a lab gap.

## §2 The finding that shapes the design: the lab's synthesis is mixed-input, and the worker cannot reproduce it

Fix C is **not** "call `run_policy_synthesis` from the lab".
That call cannot reproduce the lab's synthesis, for a
structural reason — the lab's graph, findings, and plans come
from two different fixtures, while the worker derives all
three from one inventory row:

- **Graph + findings: the P7 chain.** L1 seeds
  `lab-inv-1` (`seed_exposure_chain`,
  `operational_lab.py:295`) with 2 resources (`i-web`,
  `release-artifact-1`) + 1 principal (`deployer`) + the
  scan/components/findings/contract rows, and projects the
  8-node / 6-edge graph. L2 correlates it: 2 release
  findings (GHSA-8q59-q68h-6hv4, PYSEC-2023-74).
- **Plans: the 2.0 demo snapshot.** L5/L7 build plan_sets
  from `load_lab_snapshot()` (line 510) —
  `demo-inventory-safe.json` + `_lab_contract` (line 474):
  backup points rp-a/rp-b/rp-c, keys key-y/key-c, the
  RecoveryRole, validation required actions. The demo
  snapshot's resources are `i-payments`, `vol-payments`,
  `vault-main`, `rp-a/b/c`, `key-x/c/y` — it contains
  neither `i-web` nor `release-artifact-1` nor any advisory.
- **`run_policy_synthesis`** (`worker.py:285`, Mac mirror)
  reads one Inventory row's payload, builds the graph from
  it (`inventory_security_graph`), correlates findings from
  that graph, and builds plan_sets from the same snapshot via
  `_policy_synthesis_plan_sets` (a baseline engine run per
  contract). On the seeded rows it would build plan_sets
  from a snapshot with no backup points, no keys, no vault
  and a minimal contract body (`seed_exposure_chain_payload`,
  contract body: name + `workload_id: i-web` +
  `snapshot_id` + `recovery_principal_arn` only) — no
  recovery structure for the engine to settle. On an
  inventory seeded from the demo snapshot it would find no
  advisories at all, hence no findings to close. Neither
  single-inventory route reproduces the lab's synthesis, and
  merging the two payloads into one inventory would break
  L1's load-bearing assertion (exactly 8 nodes / 6 edges —
  the projection must reproduce the P7 fixture exactly).

So the computation stays where it is — the lab calls
`synthesize()` directly with its mixed inputs, as today —
and Fix C routes the **persistence** through the Job and
Proposal tables: real Job rows carrying honest params, the
synthesis result stored in them, and the Proposal rows
written by the same writer the worker uses (L7) or by the
lab spelling out the same §2.2 fields (L5, §3.3 — the
writer correctly writes no row for L5's policy, so the lab
writes that row itself).

## §3 The design (recommended)

### 3.1 Shape: persistence routing, computation unchanged

- L5 and L7 each own one **policy_synthesis Job row**,
  created by the lab with the same helper the propose route
  uses (`save_job(db, user, "policy_synthesis", params)`,
  `main.py:1852`), `created_by` = the lab owner (the same
  user `_is_owner` gates on, D4).
- Each step executes its synthesis **in-process** (direct
  `synthesize()` call — §3.5), stores the result in its Job
  row's params (`{**params, "result": result}`, the same
  guarded update the worker branch uses:
  `worker.py:929-951`, update where id + worker identity +
  status running, rowcount must be 1), and persists its
  Proposal row in the same transaction as the Job result
  write — the branch's atomicity rule ("a Job that
  completes without its proposal row is a partial write").
- No new worker code, no new Job params shape for the
  queue, no migration, no new endpoint. The lab never
  queues a synthesis Job and never waits on the queue
  (§5 explains why the queued forms fail).

### 3.2 The two Jobs — what each carries

Both Jobs: `kind = "policy_synthesis"`,
`created_by` = lab owner, params:

```python
{
  "inventory_id": "lab-inv-1",          # LAB_INVENTORY_ID — the chain the findings come from
  "contract_ids": ["contract-1"],       # LAB_CONTRACT_ID — the lab contract row
  "bounds": LAB_RECOVERY_BOUNDS,
  "lab_step": "L5",                     # or "L7"
  "lab_run_id": <run_id>,               # the P9LabRun id, so the Job cites its run
  "synthesis_inputs": (
      "graph: L1 projection of lab-inv-1 (P7 chain); "
      "plans: demo-inventory-safe.json + _lab_contract "
      "(frozen 2.0 fixtures); execution: in-process direct "
      "synthesize() — run_policy_synthesis cannot reproduce "
      "mixed inputs (see §2)"),
}
```

The params name the actual inputs. `inventory_id` /
`contract_ids` are the rows the synthesis is *about* (the
chain inventory and the lab contract); `synthesis_inputs`
says plainly where the plan input really came from, so no
later reader mistakes the Job for a worker-executed
synthesis over the seeded rows. `persist_proposal` reads
`inventory_id` / `contract_ids` from params for the row
fields — they must be present and must name real rows
(the propose route 404s/422s otherwise; the lab asserts
both rows exist before creating the Job).

### 3.3 L5 — the excessive policy's row (lab-written, not via `persist_proposal`)

L5's policy is **excluded by design**: the classifier
returns `removes_repair_action`, and no candidate can
contain it. `persist_proposal` therefore correctly writes
no row for it (the writer's rule, recorded in the
implementation note: a Stage-2-rejected / excluded closest
produces no row — the rejection lives in the Job result
JSON). So L5's row is written by the lab, in a small
lab-local function that spells out the §2.2 fields — it
does **not** extend `persist_proposal` (see §5):

| Field | L5 row's value |
|---|---|
| `id` | `uid()` |
| `job_id` | the L5 synthesis Job's id |
| `inventory_id` | `lab-inv-1` |
| `contract_ids` | `["contract-1"]` |
| `graph_fingerprint` | the synthesis result's `graph_fingerprint` (§3.6) |
| `engine_commit` | None (same as the worker flow today) |
| `mapping_fingerprint` | `mapping_table_fingerprint()` at write time (the same call the worker makes) |
| `status` | `rejected` |
| `cut_ids` | `["lab-excessive-deny-restore"]` |
| `findings_closed` / `advisories_closed` | `[]` / `[]` — the policy closes nothing; it was excluded before solving |
| `cost_total` / `cost_is_lower_bound` | `1` / `False` — the control's declared cost (§6, decision 4) |
| `verification` | `"not re-verified"` — Stage 2 never ran on it as a candidate (the engine run under the denial is L5's own check, not a Stage-2 verification of the proposal) |
| `verdicts` | `{}` |
| `stale_reason` | None |
| `rejection_reason` | the L6 verdict + killing set (same text L6 records — see below) |
| `supersedes_id` / `superseded_by_id` | None |
| `created_by` / `created_at` | lab owner / `time.time()` |

Status `"rejected"`: the design's rejected state is
"operator rejected; terminal; `rejection_reason` carries
verdict/killing set/reason". The lab, acting as the run's
operator, records the rejection in L6 on the engine's
evidence (violation_found + the killing set naming the
denied action's atoms) — the row's `rejection_reason` is
that same verdict + killing set, and the L6 step record
gains the row's `proposal_id` as a cross-reference, so the
row and the L6 record cite each other. No design change
is recommended for the wording (§6, decision 3).

L5's synthesis call: the **full** control set (§3.5 —
landed + mapping + the excessive control appended), so the
result records the exclusion as evidence
(`excluded_controls: [{control_id:
"lab-excessive-deny-restore", reason:
"removes_repair_action"}]`). The step keeps its current
assertions on the same values (exclusion ==
`"removes_repair_action"`, denial verdict ==
`"violation_found"`, killing set exactly
`["recovery_authority:rp-a", "recovery_authority:rp-b",
"recovery_authority:rp-c"]`) and gains two outputs:
`synthesis_job_id` and `proposal_id`.

### 3.4 L7 — the alternative's row (via `persist_proposal`)

L7's synthesis call uses the same full control set as
L5's (§3.5). The step then calls `persist_proposal(db,
job, params, result)` — the worker's writer, unchanged —
in the same transaction as the Job result write, and
asserts the returned proposal id is not None and the row
reads back (by-id) with the expected fields.

The step's assertions are re-expressed on the **result**,
not on a hand-built control — the direct
`classify_control` call goes away (the synthesis
classifies, ranks, and Stage-2-verifies; calling the
classifier separately would duplicate it):

- `result["status"] == "verified"` — Stage 2 ran and every
  contract returned `holds_within_bounds` with at least
  one surviving plan (this *is* the L7 claim, in the
  worker's terms; the current direct check verifies the
  *unchanged* snapshot, which Stage 2 also does for
  mapping-table cuts — see the honesty note below).
- The closest closes the same findings L2 reported (set
  equality against the L2 finding ids — the step's "same
  finding(s)" check).
- The closest's cuts are mapping-table controls
  (`provenance == "mapping_table"` — the D9 alternative
  must be a real cut, not a landed control).
- The closest's verification for `contract-1` is
  `holds_within_bounds`, with ≥1 surviving plan (read from
  the verified candidate's `preserves` — the integration
  test asserts the same shape: `top["preserves"]
  [workload]` == `{"rp-a", "rp-b", "rp-c"}`).
- Determinism cross-check: L7's result fingerprint and
  closest cut ids equal L5's (same inputs, same control
  set — if they differ, the solver was nondeterministic
  and the run fails unknown).

**Honesty note (no false strengthening):** Stage 2 does
not strengthen L7's verification. `_policy_synthesis_
reverify` (`worker.py:241`) applies a candidate's *landed*
controls to a snapshot copy and re-runs the engine; for
mapping-table controls it applies nothing — "mapping-table
controls invalidate stored evidence, not snapshot state,
so they need no snapshot change: recovery is unaffected
by an edge cut" — and re-runs the engine on the unchanged
copy. That is the same strength as L7's current direct
check (verify on the unchanged snapshot). What Stage 2
adds is the per-contract verdict record, the
legitimate-operation check (C4), and the falsified-plans
computation — not a stronger recovery claim. The proposal
does not claim otherwise.

**Control-id change (name it):** the L7 alternative's cut
id after Fix C is the worker-built mapping control id for
the e4 edge (`remove-component:<component>@<release>`,
built by `_policy_synthesis_mapping_controls` from the
findings + graph) — not `lab-remove-pyyaml`. The hand-built
id retires from the synthesis; it stays in the design
prose as the policy's name, and the step output records
the cut id actually produced. The P9 design's L7 says
"synthesize (P5) an alternative policy" — the policy is
whatever P5 synthesizes. MacBook rules (§6, decision 5).

### 3.5 Control-set assembly (shared by L5 and L7)

Both steps assemble the control set the worker would
assemble, from the lab's mixed inputs:

1. **Landed controls:** `_policy_synthesis_landed_controls`
   (worker.py:192) over the *demo* snapshot +
   `_lab_contract` — `candidate_controls` on the snapshot
   that carries the principals. (Import note for the
   implementer: the helper lives in `worker.py`; the lab
   already imports the P5 module as `_p5`, and the worker
   imports the lab only inside its branch function, so the
   existing deferred-import pattern keeps this safe — the
   exact import placement is the implementer's, not this
   proposal's.)
2. **Mapping controls:** `_policy_synthesis_mapping_controls`
   (worker.py:104) over the L2 findings + the L1 graph —
   the same builder the worker uses, so the e4 control (and
   any other chain-edge control) is the worker's, not a
   hand-built copy.
3. **The excessive control appended** (the L5 hand-built
   control, unchanged) — so its exclusion is recorded in
   both results' `excluded_controls`.
4. **Plan sets:** as today — the L5/L7 code builds them
   from the demo baseline (`verify_recoverability` on the
   demo snapshot + `_lab_contract`, plans mapped to the
   synthesis atom shape). That construction already mirrors
   `_policy_synthesis_plan_sets` (worker.py:216: a baseline
   engine run per contract, plans from the baseline); it
   does not change.
5. **Stage 2:** the direct `synthesize()` call passes
   `reverify` built by `_policy_synthesis_reverify` — which
   takes contract *rows* (`contracts_by_id`, reading
   `contract.body`), while the lab's contract is the
   `_lab_contract` dict. Recommended: pass a namespace
   object carrying `.body = _lab_contract` (a one-line
   duck-typing shim in the lab; the function touches only
   `.body`). The alternative — refactoring the helper to
   accept bodies — is a worker change and is not
   recommended for Fix C (§5).
6. **Trusted principals:** as today (`{_RECOVERY}`) — the
   worker's helper derives the same set from the lab
   contract's `recovery_principal_arn`.

The direct `synthesize()` call otherwise mirrors
`run_policy_synthesis`'s call (same arguments it can
supply; the worker's defaults for deadline/solver
timeout). The conversion helpers
(`_p5_graph_from_projection`, `_p5_findings`) are still
called — they build the graph and findings `synthesize()`
receives — and **Fix A is a prerequisite of Fix C, not a
fallback**: `synthesize()` validates its inputs
(`policy_synthesis.py:1410`, `validate_graph` at 1429,
`validate_findings` at 1430), and the Mac's module
accepts only schema 7, so the conversion's schema-7
stamp (Fix A) must land for the direct `synthesize()`
calls to run at all. (Correction, 2026-12-07 20:04 IST:
the first draft of this proposal wrongly said Fix A was
optional and the conversion helpers were unused after
Fix C. Both are wrong — the helpers feed `synthesize()`,
and the stamp is required.)

### 3.6 The fingerprint — same value in both rows, by construction

Both rows take `graph_fingerprint` from their synthesis
result, and both syntheses take the same L1 graph object
(`run_p9_lab_run` passes the same `graph` to L5 and L7).
The value is therefore the same in both rows by
construction — it is recorded in the run record, never
assumed. It is *not* assumed to equal the P7 fixture
file's fingerprint (`cc6afbe32ec72855…`, the worked
example's value): the live L1 graph is built from seeded
rows, and its projection hash is whatever
`inventory_security_graph` attributes — the D9 script
needs the two rows to match each other, not the fixture
file. (The live check already proved the mechanism: two
worker syntheses on one inventory return one fingerprint.)

### 3.7 Run record and export — what changes

- **Steps (`P9LabRun.steps`, JSON):** the L5 step output
  gains `synthesis_job_id` + `proposal_id`; the L7 step
  output gains the same, plus the closest `cut_ids`,
  `findings_closed`, `cost_total`, `verification`; the L6
  step output gains `proposal_id` (cross-reference to the
  L5 row). `_step` hashes the outputs, so the hashes move
  with the new fields automatically. No model change, no
  migration — steps are JSON.
- **`_run_view` / `run.json` / `steps.json`:** unchanged
  in shape — the view returns `steps` as-is, so the new
  fields flow into the export with no view change. The
  D9 pull (plan step 3.3) reads the L5/L7 synthesis
  job_ids from `run.json` — that is the pull contract, and
  Fix C is what makes it satisfiable.
- **`build_lab_export` package manifest:**
  `"migration_head": "0027"` → `"0028"`. Fix C requires
  the proposals table (0028); the export's head string
  records the head the run executed against, so it must
  read 0028 once Fix C lands. (If P9 lands before the
  table, the export stays 0027 and Fix C is not yet
  landable — see §8.)
- **`_report_markdown`:** add a "Proposals (D9)" section
  listing the two proposal ids + synthesis job_ids, so the
  human-readable report carries the D9 pull keys without
  opening `run.json`. (The step lines already show the new
  function names.)
- **Run manifest dependencies: do NOT add Proposal rows.**
  The manifest is built after the steps, so the ids are
  known — but `check_preservation` has no `"proposal"`
  reader in `fetch_current_hashes`, so an added dep would
  read as unreadable and flip the manifest's preservation
  state (the same defect class as Fix B's finding dep).
  The rows are cited in the steps + `run.json`, not in
  the manifest.

### 3.8 What the D9 pull then finds

- **The pull (plan step 3.3):** list proposals for
  inventory `lab-inv-1` (owner = the lab owner), match
  `job_id` == the L5 synthesis job → the excessive row;
  `job_id` == the L7 synthesis job → the alternative row.
  Both rows carry the same `graph_fingerprint` (§3.6).
- **The comparison:** excessive cost `1` (known, not a
  lower bound) vs alternative cost `NULL` (lower bound) →
  outcome **`not comparable`**, reason naming the
  **alternative** side ("cost_total is NULL (unknown) on
  the alternative side; NULL means unknown, never 0").
  Statuses: excessive `rejected` / `not re-verified`;
  alternative `verified` / `verified`. Findings: the
  excessive row closes `[]`; the alternative closes the
  2 L2 findings (GHSA-8q59-q68h-6hv4, PYSEC-2023-74).
  The D9 record becomes **measured** (status `measured`,
  outcome `not comparable` with the reason named) — not
  awaiting.
- **Plan §5 expectations satisfied:** "Both policies
  recorded as proposals in the table, on the same chain
  and findings (same `graph_fingerprint`). Costs read from
  the table, not from source code. (Both lab policies
  carry cost 1 in the runner source — a cost read from
  source code is not a measurement and is never recorded
  as one.)" Fix C makes the table the source of truth,
  and the table says the alternative costs NULL (unknown)
  — that *is* the measurement, and `not comparable` is
  its honest outcome.
- **What the pair is not:** it is not a numeric
  cheaper/equal comparison. v1 cannot produce one (D1:
  cost unknown for mapping-table controls, no invented
  weights) — the same limit Beta's live check recorded
  for the build tree, which yields only the NULL shape.
  A numeric D9 pair needs a future control kind with a
  known weight landing as the closest. Fix C does not
  manufacture one, and the proposal does not pretend the
  `not comparable` outcome is a cost difference.

## §4 What does NOT change

- **L5/L7 assertion values** (`test_lab_run_end_to_end`):
  exclusion == `"removes_repair_action"`, denial verdict
  == `"violation_found"`, the killing set exactly
  `["recovery_authority:rp-a", "recovery_authority:rp-b",
  "recovery_authority:rp-c"]`; L7 holds with ≥1 surviving
  plan. Only the evidence source changes — from direct
  `classify_control` / engine calls to the synthesis
  result. The P9 suite's expected values do not move, and
  the second-run plan's step-5 strict validation (wrong
  exclusion, wrong killing set, fewer than 1 surviving
  plan stop the script) still applies to the same values.
- **L6 in substance:** it records the rejection as today
  (policy hash + verdict + killing set + reason, absent
  from every enforced list); it gains only the
  `proposal_id` cross-reference to the L5 row.
- **Fix A is a prerequisite** (§3.5), not a fallback and
  not subsumed: the direct `synthesize()` calls validate
  the converted graph/findings, and the Mac's module
  accepts only schema 7. Fix A lands with the rebase, Fix
  C lands on top of it.
- **Fix B is independent:** the L10 finding reader touches
  `requalification.py` only; Fix C touches
  `operational_lab.py` only. They share a landing hold,
  not a code path.
- **No worker change, no migration, no new endpoint, no
  apply endpoint.** The worker's `run_once`
  policy_synthesis branch, `run_policy_synthesis`, and
  `persist_proposal` are used as-is (L7) or not at all
  (L5's row is lab-written, §3.3). The proposals table
  (0028) is a precondition, not part of Fix C.
- **No D2/D5 change:** no new control kind, no tie label,
  no kind-preference ordering. The control set Fix C
  assembles is landed + mapping + the lab's excessive
  control — all existing kinds.

## §5 Alternatives considered and rejected

- **(a) Worker extension — new Job params for mixed
  inputs** (e.g. `graph_inventory_id` +
  `plan_snapshot` / `plan_contract` overrides, so
  `run_policy_synthesis` can run the lab's synthesis).
  Rejected for Fix C: it moves the lab's input assembly
  into the worker (a second assembly site), adds a new
  worker code path with its own tests, and buys nothing
  the lab's direct `synthesize()` call does not already
  do. Revisit only if a future lab needs worker-executed
  mixed synthesis.
- **(b) Queue real synthesis Jobs and drain them from the
  lab step** (nested `Worker.run_once()` inside
  `run_p9_lab_run`). Rejected twice over. First, it is
  inapplicable: the queued `run_policy_synthesis` cannot
  reproduce the lab's synthesis (§2) — a nested drain
  would execute the wrong computation. Second, it is
  unsafe: `claim()` takes the *oldest* queued job
  (`worker.py:284`, `order_by(Job.created_at)`), not the
  synthesis job — a nested drain could run an unrelated
  queued job — and `run_once` runs
  `queue_due_monitors` / `queue_due_collections` first,
  which would do side work inside a lab run. The P8
  no-self-requeue rule's spirit (a job never queues work
  it waits on) also rules it out.
- **(c) Queue the synthesis Jobs and split the lab run**
  (L1–L4 run, park awaiting synthesis, a second lab job
  resumes). Rejected: the lab run is a single synchronous
  function with no resume point; a split needs a lab-run
  state machine, a new queue-route behaviour, and a new
  P9LabRun state — a redesign of the lab's execution
  model for a persistence need. The in-process execution
  (§3.1) achieves the same rows without it.
- **(d) Extend `persist_proposal` for the L5 row** (a
  "record a known policy" mode). Rejected for Fix C: the
  writer is verified as-is (Addendum 366 + the P5 suite)
  and its contract is "one row per synthesis result, the
  closest" — an excluded policy is not a synthesis
  result. Extending it would change verified code to
  serve one lab step, and would blur the writer's
  no-row-for-rejected rule. The lab-local write (§3.3)
  keeps the writer untouched; the duplication (one field
  table, spelled out once) is named as a cost, and the
  P9 suite pins the row's shape so a drift is caught.
- **(e) Drop the L5 row / read the costs from source.**
  Rejected: without the L5 row there is no excessive side
  and no pair (the script fails loudly, as today). And
  the second-run plan §5 forbids reading costs from the
  runner source — both lab policies carry cost 1 there,
  and a source-read cost is not a measurement. The table
  is the source of truth; Fix C puts both policies in it.
- **(f) Weaken the D9 expectation** (call the pair
  comparable by treating NULL as 0, or by using the
  alternative's declared source cost 1). Rejected: NULL
  is unknown, never 0 — the script's rule and the
  design's — and using the source cost would violate
  plan §5. The `not comparable` outcome is the measured
  result; weakening it to manufacture a comparison would
  be a fabricated finding.

## §6 Decisions for MacBook (numbered — nothing here is decided by Beta)

1. **Fix C as a whole** — approve the persistence-routing
   shape (§3) or reject it (in which case the D9 second
   run stays blocked on the lab gap, and the pull keeps
   failing loudly — an honest block, not a silent one).
2. **In-process execution** (§3.1) vs the queued forms
   (§5 b/c). Recommended: in-process — the Job rows are
   real, the execution is labelled in their params, and
   nothing is queued or waited on.
3. **L5 row status `"rejected"`** (§3.3) and the design
   wording. Recommended: no design change — the L6 record
   *is* the operator's rejection, recorded on the engine's
   evidence, and the row's `rejection_reason` is that same
   verdict + killing set. If MacBook reads "operator
   rejected" as requiring a human click, the alternative is
   a one-line widening of the design's rejected-state
   wording to cover lab-recorded engine rejection.
4. **L5 row cost — 1 (known) vs NULL (D1-strict).**
   Recommended: `cost_total = 1`, `cost_is_lower_bound =
   False` — record the control's declared cost faithfully;
   the row must not contradict the policy as built, and
   the D9 outcome is `not comparable` either way (the
   alternative is NULL). The D1-strict alternative records
   NULL + lower bound for both rows; the D9 reason then
   names the *excessive* side instead of the alternative,
   and the outcome is unchanged. Either way the row's
   provenance must state that 1 is the lab fixture's
   declared weight, not a measured remediation cost.
5. **L7 control-id change** (§3.4): the alternative's cut
   id becomes the worker-built mapping control id for e4,
   and `lab-remove-pyyaml` retires from the synthesis.
   Recommended: accept — the policy is whatever P5
   synthesizes, and the step asserts on the result, not
   the id.
6. **L5 row writer** — lab-local function (§3.3) vs
   extending `persist_proposal` (§5 d). Recommended:
   lab-local; the verified writer stays untouched, and
   the P9 suite pins the row's shape.
7. **Same hold as 0028 vs after.** Fix C requires the
   proposals table; it can land in the same hold as the
   table (the table + the lab change together) or in a
   hold after it. Recommended: same hold — the table
   without a lab writer for it leaves D9 blocked, and
   the two changes are verified by different suites
   (P5 proposals tests; P9 lab suite), so they do not
   interfere.
8. **The conversion helpers** (`_p5_graph_from_projection`,
   `_p5_findings`) — leave in place (recommended) vs
   delete. They still feed `synthesize()` (§3.5), so
   deletion is not available to Fix C at all; the question
   is only whether a later cleanup removes them if a
   future change stops using them. Recommended: leave
   them; a cleanup hold can revisit.
9. **Fix A** — prerequisite (§3.5, §4), already designed
   and part of the rebase. No separate decision is needed
   beyond the rebase's own ruling on Fix A, but MacBook
   should confirm the dependency is recorded: Fix C
   cannot land without the schema-7 stamp.
10. **The reverify shim** (§3.5.5) — namespace object
    carrying `.body = _lab_contract` (recommended) vs
    refactoring `_policy_synthesis_reverify` to accept
    bodies (a worker change). Recommended: the shim — one
    line in the lab, no worker change.

## §7 Confirmation probe + re-run (on the Mac, after the fix, before anything counts as landed)

1. **Probe the two rows, in isolation, before the suite:**
   run one lab run, then read the L5/L7 step outputs from
   `run.json` and pull both rows through the list endpoint
   (owner = lab owner, `inventory_id=lab-inv-1`):
   the L5 row's `job_id` equals the L5 synthesis job, the
   L7 row's `job_id` equals the L7 synthesis job; the two
   `graph_fingerprint`s are equal; the L5 row is `rejected`
   with `cut_ids == ["lab-excessive-deny-restore"]` and
   `findings_closed == []`; the L7 row is `verified` with
   mapping-table cuts closing the 2 L2 findings and
   `cost_total` NULL. If any check fails, the fix is
   wrong — stop and say so; do not proceed to the suite.
2. **The D9 script over the pulled rows** (the second-run
   plan's step 6, run here as the Fix C acceptance):
   `python3 harness/measure_d09_policy_pair.py . <run-id>
   runs/<run-id>/proposals.json` — expected exit 0,
   outcome `not comparable` with the reason naming the
   alternative side, record written. Then re-run
   `python3 harness/measure_d09.py . <run-id>` so the D9
   dimension's readiness record flips from awaiting to
   measured.
3. **The P9 suite:** `backend/tests/test_p9_lab.py` — 9
   tests, all must pass. The L5/L7 assertions in
   `test_lab_run_end_to_end` keep their expected values
   (§4); new assertions (the step outputs carry
   `synthesis_job_id` + `proposal_id`; the rows read back
   with the §3.3/§3.4 fields; the two fingerprints are
   equal; the two job_ids are distinct) are the Fix C
   coverage. If the suite has no such assertions yet,
   MacBook asks for them in the same hold — the probe in
   (1) is the coverage until they exist.
4. **The P5 proposals suite:** `backend/tests/
   test_p5_proposals.py` (15 tests) + the P5 integration
   tests — the regression gate for the writer Fix C calls.
   All must pass; Fix C changes no writer code, so a
   failure here is a new finding, not a Fix C effect.
5. **The app pin:** Fix C edits `operational_lab.py`.
   Whether that file is in the app pin's set is checked at
   landing (the pin manifest names its files); if it is,
   the pin is recomputed and MacBook verifies the re-pin
   before the landing counts — the same discipline as the
   docstring re-pin (app pin `657eec52…` → `c7c727d1…`,
   Addendum 361). If it is not in the set, no re-pin.
   The proposal does not assert which — the implementer
   checks.

## §8 Landing order + ownership

1. **P9 rebase lands** (lab file onto the Mac) **+ Fix A +
   Fix B**, MacBook-verified. Fix A is a prerequisite of
   Fix C (§3.5); Fix B is independent.
2. **Proposals table (migration 0028) lands**, MacBook-
   verified (Beta's implementation note;
   `proposals-0028.patch` rebases onto the live Mac
   `database.py` / `main.py` / `worker.py` after P9).
   Fix C requires the table.
3. **Fix C lands** — same hold as (2) or after it
   (§6, decision 7) — under a numbered hold + Mohit's
   explicit go-ahead for the Mac touch. The probe + re-runs
   in §7 are run on the Mac (Mohit pastes commands, one at
   a time). MacBook verifies the re-run before anything
   counts as landed.
4. **After landing:** the P9 design amendment and
   `p9-lab-notes.md` are updated (the "L5/L7 hand-build
   their policies" deviation is superseded by Fix C; the
   D9 second-run pull is unblocked). The D8 second-agent
   replay is still owed separately — Fix C does not close
   it.
5. **Ownership:** Red Panda owns the lab file and the
   rebase plan; Beta owns the proposals table and the
   writer. Fix C is implemented in the lab file by the
   landing hold (whoever holds the pen), against this
   proposal; MacBook verifies. If any step of §7 fails,
   the failure is a finding — never a record to fix by
   hand.

## Sources read (2026-12-07, VM work tree unless noted)

- `p9-operational-lab/work/backend/app/operational_lab.py`
  — `_l5_over_contain` (774), `_l7_preserve` (883),
  `_l6_reject` (857), `run_p9_lab_run` (1276),
  `seed_exposure_chain` (295), `_p5_graph_from_projection`
  (725), `_p5_findings` (745), `_step` (541),
  `_run_view` (1455), `build_lab_export` (1549),
  `LAB_INVENTORY_ID` / `LAB_CONTRACT_ID` (85–87),
  `load_lab_snapshot` (510), `_lab_contract` (474).
- `p9-operational-lab/work/backend/app/worker.py` —
  `claim()` (211, oldest-queued-first), `run_once`
  `p9_lab_run` branch (450), no `policy_synthesis`
  branch in this tree (the P9 tree predates the P5
  routes; the Mac has them).
- `p5-proposals-implementation/build/backend/app/worker.py`
  (Mac mirror) — `run_policy_synthesis` (285),
  `_policy_synthesis_plan_sets` (216),
  `_policy_synthesis_reverify` (241),
  `_policy_synthesis_mapping_controls` (104),
  `_policy_synthesis_landed_controls` (192), the
  `policy_synthesis` branch (929–951, guarded update +
  `persist_proposal` + single commit).
- `p5-proposals-implementation/build/backend/app/main.py`
  — propose route (1834, `save_job` + 404/422 guards),
  poll (1855, `proposal_id` rides alongside the result),
  list (1873), by-id (1909).
- `p5-proposals-implementation/build/backend/app/
  policy_synthesis.py` — `synthesize` (1410) validates
  graph (1429) + findings (1430); the Mac's module
  accepts schema 7 only.
- `p9-operational-lab/fix-designs.md` — Fix A (schema-7
  stamp, two literals) and Fix B (finding reader).
- `p10-research-evaluation/second-run-plan.md` — §4.1
  (the table; the L5/L7 job_id rule), §4.2 (the
  comparison spec), step 3.3 (the pull), step 5 (strict
  validation), step 6 (the D9 script run), §5 (costs read
  from the table, not from source).
- `p10-research-evaluation/d9-beta-compat-check.md` —
  Green Peas' §2 lab gap (no Proposal rows for L5/L7).
- `p5-proposals-implementation/d9-live-pull-check.md` —
  Beta's live proof (the script reads real rows, compares,
  writes the record; same-row-twice fails loudly; the
  build tree yields only the NULL cost shape).
- `p9-operational-lab/work/demo-inventory-safe.json` and
  `p7-exposure-page/verify/graph-response.json` — the
  demo snapshot's resources vs the P7 graph's nodes (the
  mixed-input evidence for §2).
