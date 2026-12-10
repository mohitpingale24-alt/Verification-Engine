# P4 semantic audit — what the CloudSentinel-X engine actually proves

**Scope.** Read-only audit of the 4.0 working copy at
`~/workspace/v4-work/dev-v4/` (byte-identical to the Mac's ERI-v4 for the
key files). No source file was edited. This audit covers the engine as it
runs today: `backend/app/engine/` (2.0 recoverability + 1.5.0 Mode A/B +
timed belief game + hardening), `backend/app/gaps_recovery.py` (execution),
the Z3 usage across `backend/app`, and the seven theory docs listed in
§6. It answers the §5C starting question — "audit existing formal
verification semantics before extending them" — by stating exactly what
each verdict means, what bounds it, and where the proofs stop.

**Versions pinned.** `backend/app/engine/analysis.py:20` `VERSION = "1.5.0"`;
`backend/app/engine/recoverability.py:60` `VERSION = "2.0.0"`. The docs'
version-dated claims (1.3.2 / 1.4.0 / 1.5.0) match the code.

## 1. The current formal model as it actually runs

### 1.1 The state model

One immutable dataclass, `State` (`analysis.py:39-57`): a tuple of
`(key-id, key-state)` pairs, plus frozensets `deleted`, `unlocked`,
`denied_roles`, `denied_keys`, `attacker_roles`, `changed_trust`,
`removed_boundaries`. Transitions are `dataclasses.replace` copies.
The initial state takes key states from the collected inventory
(canonicalized to `Enabled` / `Disabled` / `PendingDeletion` / `Deleted` /
`Unknown`) and `attacker_roles = {compromised_principal_arn}`.

The attacker transition system is `Model.attacks`
(`analysis.py:304-390`): ten templates, each admitted **only if** the
three-valued authorization evaluator allows it in the current state:

- `kms:DisableKey` (Enabled → Disabled), `kms:ScheduleKeyDeletion`
  (Enabled/Disabled → PendingDeletion, with context
  `kms:ScheduleKeyDeletionPendingWindowInDays="7"`),
  `kms:PutKeyPolicy` (explicit deny for protected principals; both
  safety-check forms — the `BypassPolicyLockoutSafetyCheck=false` form
  only if the attacker still retains `PutKeyPolicy` under the successor
  policy, the `true` form always);
- `backup:DeleteRecoveryPoint` (only if the vault is unlocked or lock
  mode `none`), `backup:DeleteBackupVaultLockConfiguration` (governance /
  compliance-grace only), `ec2:DeleteSnapshot`;
- `sts:AssumeRole` (any role the attacker can assume),
  `iam:PutRolePolicy` (deny-all, protected roles only),
  `iam:UpdateAssumeRolePolicy` (trust additionally allows the compromised
  role), `iam:DeleteRolePermissionsBoundary` (only if a boundary exists).

There is **no clock** in the untimed model. `ScheduleKeyDeletion` puts a
key in `PendingDeletion` and nothing ever moves it to `Deleted` — the
seven-day window is a request-context value, never elapsed. The doc
states this plainly: "Waiting for the key's eventual destruction is
outside this untimed action library" (`verification.md`, "Runnable
analysis"). Sessions never expire, policies never propagate, and no
attacker action exists outside these ten templates.

### 1.2 Authorization is three-valued and conservative

`Decision` (`policy.py:15-21`) has value `allow` / `deny` / `unknown`;
`allowed` is true only for `allow`. `evaluate_document`
(`policy.py:133-183`): an explicit `Deny` returns immediately; an
unknown statement (unsupported operator, `${...}` variable, missing
context key, collection-valued context, malformed document) accumulates
uncertainty; an unknown deny overrides a supported allow. The supported
fragment is enumerated in `verification.md` ("Supported IAM fragment"):
wildcard action/resource patterns, `Action`/`NotAction`,
`Resource`/`NotResource`, `StringEquals`/`StringLike`/`Bool`/`Null` and
numeric comparisons, `IfExists` only when context establishes presence
or absence. SCP/RCP documents, session policies beyond the supported
forms, `NotPrincipal`, policy variables, set/network/date conditions and
unmodeled context all return `unknown` when relevant. **Unknown is never
silently an allow, and unknown reasons propagate into `model.unknown`,
which blocks every `holds` verdict.**

### 1.3 The 2.0 recoverability property

`verify_recoverability` (`recoverability.py:597-680`) checks: *after every
attacker sequence within the declared action bound, can the designated
trusted recovery team still execute at least one complete recovery plan?*

A recovery plan is a typed AND/OR structure, never a backup count: one
plan per selected recovery point (OR alternatives); inside a plan, every
requirement is an AND atom — the recovery point itself, each required
encryption key, the recovery authority, the workload association, plus
two contract-wide shared atoms (destination, validation contract).
**Atom identity is the physical requirement, not the plan**: one KMS key
required by three plans is one atom, so a single attacker action against
it falsifies all three plans at once
(`recoverability.py:88-126`).

Atom statuses are `satisfied` / `falsified` / `unknown`, evaluated with a
trusted-repair closure (`trusted_closure`, bounded by `recovery_depth`):
a `Disabled` key is satisfied if the team can re-enable it; a
`PendingDeletion` key if it can cancel the deletion and then re-enable it.
Anything the evidence cannot settle — uncollected key, unsupported key
type, missing restore metadata, missing vault policy coverage, EC2
recovery points ("AMI activation and backing-volume dependency semantics
are not yet covered"), cross-region/account restore — is `unknown`, and
`unknown` in any atom makes its plan `unknown`, never satisfied.

Verification runs **backwards and forwards at once**:

- **Forward:** `_explore` (`recoverability.py:381-441`) is an
  explicit-state BFS over `Model.attacks`, depth ≤ `attack_depth`,
  collecting the shortest trace that falsifies every plan and the
  shortest trace falsifying each individual atom. `exhausted` is true
  only if the queue drains without `LimitReached`.
- **Backward:** `_killing_sets` / `_minimum_cost_killing_set`
  (`recoverability.py:444-500`) computes minimal hitting sets over the
  AND/OR graph (recursive enumeration, capped at `MAX_KILLING_SETS = 64`)
  and the cheapest one via `z3.Optimize` (one Boolean per atom, one
  clause per plan, minimize summed BFS falsification cost). Without Z3
  the fallback is bounded enumeration, explicitly "only a candidate
  estimate".
- **Witness:** `_compose_witness` (`recoverability.py:520-545`)
  concatenates per-atom traces (deduped, then by-depth ordered) and
  **replays each candidate through the real transition system**
  (`_replay`, `:503-518`, matching steps by
  `(actor, action, resource_id)` signature). An unverified composition is
  never reported as a witness. Composition rests on the stated
  monotonicity assumption: "Attacker capabilities in this transition
  system never shrink."

The verdict is three-valued (`recoverability.py:610-617`):

- `violation_found` — a replay-verified witness falsifies every plan
  **and** there are no structural gaps.
- `holds_within_bounds` — exploration exhausted the declared bound **and**
  no unknown anywhere **and** no structural gaps.
- `unknown` — anything else (evidence, semantics, or budget ran out).

Structural gaps (`analysis.py:189-203`): missing compromised/recovery
principal, recovery == compromised, no recovery alternatives, missing
`collected_at`, workload not collected, relevant collection gaps. Note
the asymmetry: a violation witness stands despite *unrelated* unknowns,
but a `holds` claim requires zero unknowns anywhere. The result carries
its own scope label: `"Conditional finite-model recoverability under the
declared action bound, not unrestricted AWS safety or a live restore
guarantee"`, and `"live_cloud_verified": false`.

### 1.4 The 1.0 engine (Mode A) underneath

`analyze_inventory` (`analysis.py:701-810`) runs the same explicit BFS
over attack states; at each state it runs `plan_recovery`, a repair BFS
over `(state, trusted-actors)` with repair actions (`sts:AssumeRole`,
`kms:CancelKeyDeletion`, `kms:EnableKey`). A plan succeeds only when
`restore_checks == "holds"` **and** `len(steps)+3 <= recovery_depth`;
the three appended steps are `backup:StartRestoreJob`,
`backup:WaitForRestoreCompletion`, `application:Validate` — and the
completion step is an assumption, not a model: "Require actual COMPLETED
job evidence; model assumes completion under declared dependencies"
(`analysis.py:592`). Plan feasibility is three-valued (`True` / `False` /
`None`): freshness exceeding RPO or a deleted backup is `False`; unknown
freshness, unknown RTO, or any uncertain reason is `None`; an RTO that
`observed_exceeds` is `None` because "faster unobserved execution is not
ruled out". `plan_recovery(complete=False)` is an **existential** query
that stops at the first feasible plan, cached separately from full
queries — "a witness never satisfies a full query". Attack sequences are
capped at 24. Mode A **assumes containment completed externally** and
"does not prove that the response team can establish containment while an
attacker acts" (`verification.md`).

RTO is observed-only (`analysis.py:532-550`): it requires measured
restore minutes plus an artifact reference, returns
`observed_meets` / `observed_exceeds` with `"guaranteed": False`, and
"never promote[s] an empirical duration into a cloud-provider guaranteed
upper bound".

### 1.5 The containment games (Mode B)

**Atomic game** (`containment.py:105-292`): fully observable,
defender-first, alternating, atomic. Policy writes are *completed
effective* writes — "AWS observation, session enumeration, and
propagation conformance remain separate obligations". At every node the
invariant is the repair-aware oracle
`plan_recovery(state, complete=False) == "holds"`, checked immediately
after the defender action and before any attacker response. The attacker
may always wait (consuming a response round, no attack action). Terminal
winning states: every acquired attacker role effectively denied, **or**
no moves plus no unknown plus complete policy coverage for every attacker
role. Statuses: `winning_within_model` / `no_winning_strategy` /
`unknown`. The exported graph is truncated at 500 nodes / 5,000 edges
(`graph_complete` is false when anything was omitted) — truncation "does
not imply incomplete synthesis, but prevents independently replaying the
whole policy from that truncated export". `actual_aws_mode_b_verified`
is always false, `automatically_executable` false.

**Timed belief game** (`timed.py:87-566`): a `World` is
`(state, pending effects, attacks_remaining, history)`; a belief is a
frozenset of worlds; the responder chooses **one action for an entire
belief**, never using a hidden actual state. The environment chooses
propagation times within declared `[earliest, latest]` intervals and
stale observations within the declared lag. The guard at every state is
again the pointwise repair oracle. The game runs only when a
`ContainmentTiming` profile is supplied (`schemas.py:234-246`); without
one the result is `not_configured` / `unknown`. "This is a local
abstraction, not a provider latency or recovery guarantee"
(`timed.py:1-6`).

**Common recovery game** (`common_recovery.py`): serialized requests,
one pending recovery event, accepted restores complete asynchronously.
Winning requires job `COMPLETED` **and** validation `passed` **in every
possible world and in the observation**, within `deadline_ticks` and
within `sessions_valid_through_tick`. Any world with a `FAILED` /
`ABORTED` job or failed validation is `losing` — "A known physical
losing branch refutes a universal guarantee". Restore/validation
outcomes are taken from the profile's declared outcome sets; an unsafe
recovery prefix raises `UnsafeRecoveryEffect` and refutes the action.
No retries, no session renewal, no new attacker operations after
effective containment. `application:Validate` is a contract abstraction,
not an IAM action.

### 1.6 Hardening, certificates, and execution

**Hardening** (`hardening.py:126-223` for 1.5.0;
`recoverability.py:686-831` for 2.0): an **enumerated** control set —
`protect-backup` (3), `preserve-vault-lock` (2), `protect-snapshot`
(3), `protect-key` (4), `preserve-recovery-authority` (5),
`restrict-role-assumption` (6) — proposed as permissions-boundary
denies, never installed. Weighted MaxSMT + CEGIS with exact candidate
exclusion; every candidate is re-verified by the same verifier, and
every declared `required_operations` request must stay authorized. An
`unknown` re-verification **breaks** the loop rather than being skipped:
"Unknown candidates cannot be used in the optimality proof: one could be
a cheaper successful configuration." Optimality is conditional on the
enumerated set; `global_cloud_optimum: False`, `applied_to_aws: False`.
Candidate cap 24; iteration cap
`min(4096, max(16, max_hardening_iterations default 512))`.

**Certificates** (`engine/certificates.py`): capture only. "This module
records the synthesis witness. It does not verify it. A separate numeric
interpreter must check every submitted branch against pinned inputs."
Caps: 20,000 nodes / 100,000 edges / 16 MB / 1.0 s; a partial graph is
never returned as a verifiable certificate. The independent verifier is
`backend/validation/certificates.py` (`_prove_node`,
`_verify_strategy_certificate`, called from `worker.py:60-63` with
`timeout_seconds=2.0, max_states=20000`); it replays the supplied graph
without synthesis and returns `unknown` on resource exhaustion and
`unsupported` outside its closed fragment.

**Execution** (`gaps_recovery.py`, 1,150 lines): the lab execution
lifecycle `evaluating → approved → running → succeeded/failed/blocked/
unsupported/cancelled`. Binding (A2B + Item 10) ties an approved
selection to the exact `release@point` pair; ineligibility is refused
with 409 **before** any execution row is created (evaluate) or before
marking `running` (restore), with the selection flipped back to
`selected`. The staleness fingerprint covers the assessed snapshot,
contract, containment policies, and lab trust manifest — **not** the
advisory store or release pins for lab selections (the Item 10
restore-time re-check closes exactly that gap). Postgres pair binding
is explicitly **not enforced** ("it has no release@point recovery
points"), and the Postgres path has **no archive fallback by design**.
Cancel is cooperative for a running restore (flag + checkpoint abort,
no lab report). Validate replays the recorded bundle in a fresh
disposable DB and never rewrites the execution's outcome. There is no
silent substitution anywhere in this module.

**Adjacent models, for scope.** `local_recovery.py` is a deliberately
separate 2-bit finite lab model (two validity bits, two allowlisted
destructive actions, depth 2) — not AWS semantics.
`release_selection.py` is a nine-check admission conjunction
(manifest, artifact sha, schema, migration, integrity, authority,
infrastructure, deadline estimate, vulnerability policy): `eligible` /
`inconclusive` / `rejected`. "Eligible" is a conjunction of verified
predicates over pinned manifests and fresh advisory coverage — not a
proof of restorability.

## 2. Every assumption, bound, and timeout, stated exactly

### 2.1 Bounds and what happens at each one

| Bound | Default | Clamp / range | Where | At the bound |
|---|---|---|---|---|
| `attack_depth` | 3 | 0–6 (API `schemas.py:311`, engine `analysis.py:99`) | BFS depth in `_explore` / `analyze_inventory` | Search stops at that depth; if the queue did not drain, `exhausted = False` → verdict `unknown` |
| `recovery_depth` | 8 | 1–16 | Repair BFS depth (`_plan_backup`, `trusted_closure`); defender response budget in both Mode B games | Repair plan deeper than the bound is infeasible (`"Recovery action depth exhausted…"`); game token with `responses <= 0` is `losing` (or `unknown` if containment itself is unverified) |
| `max_states` | 20000 | API 100–200000; engine 1–200000 | `visited` counter, shared across attack BFS, repair BFS, and both games (`check_limit`, `analysis.py:183-187`) | `LimitReached("Analysis exceeded max_states")` → `unknown` (unless a violation witness was already found) |
| `timeout_seconds` | 60 | API 1–300; engine 0.01–300 | Wall clock from `Model` construction (`deadline = monotonic() + timeout`) | `LimitReached("Analysis exceeded timeout_seconds")` → `unknown` (same witness exception). Worker adds a 5 s grace (`worker.py:287`) |
| `MAX_KILLING_SETS` | 64 | hard-coded (`recoverability.py:66`) | Minimal hitting-set enumeration | Enumeration stops; the returned sets are still minimal among those found, but the "minimum-cost" claim is over a truncated family |
| Attack sequences kept | 24 | hard-coded (`analysis.py`, Mode A) | `attack_sequences` list | Later independent failures are not recorded (exploration continues; only the record is capped) |
| Coverage findings kept | 80 | hard-coded (Mode A) | `coverage-{i}` info findings | Truncated; the count is not the gap count |
| Hardening candidates | 24 | hard-coded (both hardening paths) | `choices = choices[:24]` | Excess candidates are dropped with an `invalid_ids` note; the optimum is over the first 24 only |
| Hardening iterations | 512 | `min(4096, max(16, max_hardening_iterations))` | CEGIS loop | Loop breaks; reason recorded (`"Hardening exceeded the shared verification timeout"` or no-feasible-candidate) → status `unknown` or `no_feasible_candidate`, never a claimed optimum |
| Certificate capture | 20000 nodes / 100000 edges / 16 MB / 1.0 s | `certificates.py:14-17`, overridable | `capture_strategy` | `OverflowError` → status `incomplete`; a partial graph is never returned as verifiable |
| Containment export | 500 nodes / 5000 edges | `containment.py` export loop | Policy graph export | `graph_complete: false`, omitted counts recorded; synthesis itself is unaffected |
| Timed export | 250 nodes / 1500 edges / 16 worlds per node | `timed.py` export loop | Policy graph export | `graph_complete: false`, `world_evidence_complete: false`, omitted counts recorded |
| Recovery export | 250 nodes / 1500 edges / 16 worlds per node | `common_recovery.py:export` | Recovery graph export | Same flags as above |
| `max_belief_states` | profile | 1–10000 (`schemas.py:243`) | Belief size in timed / recovery games | `LimitReached("…exceeded max_belief_states")` → `unknown` |
| `horizon_ticks` | profile | 1–32; `observation_lag_ticks` 0–4; `tick_seconds` (0, 86400] | Timed game | Out-of-range profiles are rejected at schema validation; exhaustion inside the horizon → `unknown` / `losing` per the game rules |
| Certificate verification | timeout 10.0 s / max_states 200000 / max_nodes 20000 / max_edges 100000 / max bytes 16,777,216 | `validation/certificates.py:310`; worker calls it with 2.0 s / 20000 (`worker.py:60-63`) | Independent replay | Resource exhaustion → `unknown`; outside the closed fragment → `unsupported`. "Neither condition can become a verified result." |

**The one bound that does not bind.** The cheapest-killing-set
optimizer (`recoverability.py:491-500`) sets **no solver timeout** and
runs after `_explore` returns, outside `check_limit`. Its only
protection is input size (≤ 64 sets, one Boolean per atom). A large
inventory (many recovery points × keys) can make this call run past
`timeout_seconds` with no interruption. See risk R1 (§5). By contrast,
both hardening CEGIS loops set a per-iteration solver timeout from the
remaining shared deadline
(`optimizer.set(timeout=max(1, int(remaining() * 1000)))`), so a solver
timeout there degrades to hardening-`unknown`, never a false optimum.

### 2.2 Assumptions the verdicts rest on

**Model scope (all verdicts).**

- The finite action library is complete for the claim: 14 operations
  (§1.1). Anything outside it — new IAM actions, new key states, new
  resource types, arbitrary policy synthesis, account closure — is
  unmodeled, and unmodeled behavior is never inferred safe.
- Transitions are atomic and untimed: a policy write is completed and
  effective before the next attacker turn; propagation, races, session
  expiration, and API failures are outside the model.
- No key-destruction waiting: `PendingDeletion` never becomes `Deleted`
  inside a run. Disabling a key never means immediate destruction.
- EBS Backup is the supported complete recovery family. EC2 recovery
  points report `unknown`; direct EBS snapshot restore is unmodeled
  (snapshot *deletion* is modeled).
- No cross-region / cross-account copy-before-restore; no AMI
  activation; restore metadata must name a destination Availability
  Zone for EBS.
- The inventory is taken as collected: facts are never fabricated, and
  missing evidence yields `unknown`, never a default allow or a default
  deny. (One deliberate exception: `backup_keys` returns the declared
  `required_ids` when the backup itself is not found — conservative,
  assuming the declared requirement.)

**Mode A adds:** containment is assumed completed externally; the
response team does not have to establish it while the attacker acts.

**Mode B atomic adds:** policy writes are completed-effective for
existing *and future* sessions before the next attacker turn (an
explicit abstraction, not an AWS propagation guarantee); initial role
sessions are exactly the incident contract's declared sessions.

**Timed / recovery adds:** timing intervals, observation fields and lag,
restore/validation outcome sets, and credential-validity horizons are
**supplied assumptions, not AWS evidence** (`timed.py` assumptions list;
`common_recovery.py` docstring). "Timing intervals are supplied model
assumptions, not AWS guarantees." A `ContainmentTiming` profile with
`recovery_containment: "conservative"` (the default) additionally rests
on the projection-closure premise (§3, projection row) — it does **not**
check each actual recovery prefix; `strategy_specific` does.

**2.0 adds:** plan feasibility assumes restore completion
(`WaitForRestoreCompletion` "assumes completion under declared
dependencies"); witness composition assumes attacker capabilities never
shrink; the minimum killing set is minimum only within the
bounded-falsifiable atom set.

**Hardening adds:** optimality is conditional on the six-kind enumerated
control set and on the selected finite model; a verified candidate is a
*proposal* (permissions-boundary deny) that an independently authorized
administrator must merge, after reviewing complete effective policies
and propagation.

**Execution adds:** the lab is not the cloud. SQLite/Postgres lab
restores exercise a payments workload against a local adapter; the
predicted RTO/RPO are predictions (`predicted_rows_lost` is hardcoded
`0` with scope "Fixed quiescent two-order workload; no post-backup
writes"); measured duration/rows-lost come only from an actual lab run.
Postgres execution requires Docker and has no archive fallback by
design.

**What `unknown` means, uniformly.** In every layer, `unknown` blocks a
positive claim and never proves a negative — with two deliberate
asymmetries: a Mode A / 2.0 violation witness stands despite unrelated
unknowns, and in the recovery game a known losing branch refutes a
strategy despite other unknowns. `unknown` conflates evidence gaps and
budget exhaustion in the verdict string; the *reasons* are separated in
the exported `unknown_reasons` / findings, which is the only place the
two can be told apart.

## 3. Gaps against the §5C progression

| §5C item | What exists already | What is genuinely missing | What would have to change |
|---|---|---|---|
| **Explicit-state reference checker** | Several, all independent numeric implementations that import no engine code: `validation/reference.py` (42 cases / 14 families, Mode A + atomic Mode B), `validation/joint_recovery.py` (194 / 17, zero false wins), authority matrix (105 / 11), shared-key matrix (151 / 8), timed belief graph (83 cases), async recovery checker (60 / 12, zero false wins), projection kernel (256 configurations), policy kernel (8 policies / 338 nodes / 538 branches), certificate verifier (`validation/certificates.py`). | Coverage is closed-fragment only; several checkers share machinery (the joint checker's validator/matcher are shared with the reference; authority and shared-key "share the independent graph and validators; neither is a second independent solver implementation"). **There is no independent checker for the 2.0 layer itself** — the AND/OR plan structure, killing-set minimization, and witness composition are checked only by Mode A agreement (`mode_a` field) and by the engine's own replay. | A numeric reference for 2.0: an independent implementation of plan construction, hitting-set computation, and witness replay over the same snapshot/contract, compared case-by-case against `verify_recoverability` (the way `reference.py` compares against `analyze_inventory`). |
| **Bounded SMT verification** | Z3 is used only for **optimization**, never for property checking: cheapest killing set (`recoverability.py:491`) and weighted MaxSMT hardening (both CEGIS loops). The bounded model checking (`_explore`) is explicit-state BFS. | No SMT encoding of the transition system or the property exists. There is no `sat`/`unsat` answer to "is a falsifying state reachable within depth D" — that question is answered by enumeration. | Encode `State` + `Model.attacks` + the plan-falsification predicate as SMT with the depth bound, and decide the encoding of the third truth value: `unknown` authorization must block the check (become a constraint failure), not silently become `false`. The unbounded killing-set optimizer (§2.1) must get a solver timeout first, or the new SMT path inherits the same hole. |
| **Reachability / invariants** | Reachability: yes, bounded BFS in both engines, with exact shortest witnesses. Invariants: yes as **checked predicates** — `G` (pointwise repair oracle), `Q` (no supported attacker action), `V` (observed validated recovery) are evaluated at every reached state and every effect prefix. | No invariant is proved **inductive**. The games check the invariant at reached states only; nothing establishes that it holds at *unreached* states, or that the invariant is preserved by transitions the search did not expand. `G` is additionally only a pointwise oracle, not a common timed policy — different worlds may satisfy `G` with incompatible actions. | Formulate `G`/`Q` as candidate inductive invariants and check the induction step (every transition from an invariant state stays in it) over the transition relation, not just over reached states. That requires the transition relation in a checkable form — which is the same encoding work as bounded SMT above. |
| **Deadlock detection** | Handled implicitly per game, never diagnosed. Containment: no moves + no unknown + complete coverage → terminal winning. Recovery game: no children → the action is rejected ("No authorized observable successor") → `losing`/`unknown`. `_plan_backup`: depth exhausted → unmet reason. | No state is ever reported *as* a deadlock, and "no move" is not distinguished from "no winning move" or "search exhausted". Because the attacker can always **wait**, the games never deadlock in the strict sense; the meaningful notion — no *progress* move for either side before the goal — is never computed. | Define deadlock/progress states explicitly (defender has no candidate, attacker has no non-wait move, goal not reached) and report them as a distinct outcome, so a `losing`/`unknown` caused by stuckness is distinguishable from one caused by a defeating attack or by budget exhaustion. |
| **CTL / LTL fragments** | Nothing. No temporal logic exists anywhere in the engine or the checkers. The closest analogues are game wins: the timed game's winning condition is a bounded "eventually observed completion in all worlds" (an `AF≤D`-shaped property expressed as a game win, not a formula), and `G`/`Q` preservation is a bounded "always safe" (an `AG`-shaped property). | No formula language, no parser, no temporal checker, and no semantics for the third truth value over time (what does `AG safe` mean when some states are `unknown`?). There is also no fairness notion: the least-fixed-point games exclude nonterminal cycles by rank, which is a *bounded* liveness argument, not a fairness assumption. | Define the fragment first (e.g. CTL: `AG(safe)`, `AF≤D(recovered)`, `EF(violation)` within bounds; or LTL over finite traces), then a three-valued temporal semantics (Kleene-style: `unknown` propagates unless a branch decides it — matching the engine's existing asymmetry where a known losing branch refutes but an unknown branch never justifies). The checker would run over the existing explicit transition system, so this is the cheapest §5C item after the reference checker. |
| **Counterexample replay** | Three forms, all real: (a) 2.0 witness replay through `Model.attacks` (`_replay`), never reporting an unverified witness; (b) lab bundle verification (`lab/checker.py verify_bundle` + `_independent_validation` re-running the business contract in a fresh disposable DB); (c) independent numeric certificate replay (`validation/certificates.py`), including 559 + 2,791 corruption rejections across mutation families. | (a) replays against the **same** transition system that produced the witness — it catches composition errors, not modeling errors. (b) is lab-only. (c) is limited to its closed fragment and to the worker's 2.0 s / 20,000-state budget, and returns `unsupported` outside it. No replay covers the 2.0 killing-set/minimum-cost layer independently. | Extend the independent certificate replay to the 2.0 result shape (plans, killing sets, composed witness) with its own budgets, or add the 2.0 layer to the reference checker in row 1 — the two gaps are the same work seen from opposite sides. |
| **Incremental verification** | Exists for **certificate re-verification**: `branch_dependencies` / the dependency-reuse theorem (selective replay of a fixed policy under changed facts, premises A1–A6; 7,196 local obligation comparisons agreed; PRISM comparison 42 verdicts + 30 selective updates for a fixed recovery controller). | Nothing for the **engine's own analyses**. Every `verify_recoverability` / `analyze_inventory` call is a fresh full run; no verdict records which facts it depended on, so a one-fact change re-runs everything. The engine's memoization caches (authorization decisions, restore checks, recovery plans) are justified by code comments ("eviction affects work only"), not by a dependency tracer. | Record per-verdict dependencies the way the branch tracer does for certificate nodes (whole typed attributes read, including negative/collection facts), and re-verify only affected sub-computations on a fact change. The reuse theorem's premises — determinism (A1), trace completeness (A2), purity (A5) — would have to hold for the engine's caches too, and the docs state those three "cannot be established merely by counting passing examples". |

## 4. Safety vs reachability vs possibility-of-recovery vs guaranteed eventual recovery

Four distinct claims live in this engine, and the code keeps them
mostly — but not entirely — apart.

**Safety** — "nothing bad happens". The containment games check it:
`Q` (no supported executable attacker action) must hold at every
recovery state and every effect prefix, within the declared bound. This
is a *bounded* safety claim: it holds for the states the game reached,
under the fixed finite library. The composition theorem's Theorem 1
makes this precise as a least-fixed-point decomposition (`W_J`
restricted to each phase equals the standalone winning sets), and the
projection-refinement doc discharges the closure premise for the current
key-repair library only (Theorem 4).

**Reachability** — "a bad state can be reached". The 2.0
`violation_found` verdict is exactly this: a replay-verified trace
within `attack_depth` reaching a state where every plan is falsified.
Mode A `violation` is the same shape (a reached state with no feasible
plan). Both are bounded reachability witnesses, and the engine is
honest about the bound: a witness is a concrete trace, and the absence
of a witness within the bound is reported as `holds_within_bounds` or
`unknown`, never as "no violation exists".

**Possibility of recovery** — "there exists a plan". Plan feasibility
(`_plan_backup`, `plan_recovery`, the 2.0 atom evaluation) is
existential: one feasible plan in a state is enough. The existential
query (`complete=False`) is deliberately weaker than a full query, and
the code keeps the two caches separate so "a witness never satisfies a
full query". In the timed game, `G` is again pointwise: each world may
satisfy `G` with a *different, incompatible* action — the doc states
this explicitly ("`G` is weaker than one common timed policy for `B`").

**Guaranteed eventual recovery** — "for all attacker moves and all
outcomes, recovery eventually completes". Only the timed / common
recovery game's winning condition approximates this, and it is not a
liveness guarantee: it is a **bounded, universal, observed** win — every
world must reach `COMPLETED` + `passed` and be observed so, within
`deadline_ticks` and within the declared credential-validity horizon.
There is no fairness assumption (nonterminal cycles are excluded by
finite rank, not by fairness), no retries, and no session renewal.

### 4.1 Where the engine conflates them

1. **`holds_within_bounds` is a bounded-exhaustion claim, not safety
   and not a recovery guarantee.** It says: within `attack_depth`, no
   reachable state falsifies every plan (2.0), or every reached state
   has a feasible plan (1.0). It does not say recovery will succeed
   when executed — that is the lab exercise, separately — and it says
   nothing beyond the bound. The name is honest; the risk is a reader
   dropping the qualifier.
2. **Plan feasibility assumes restore completion.** `_plan_backup`
   appends `WaitForRestoreCompletion` with "model assumes completion
   under declared dependencies". So a 2.0 `holds` verdict's plans treat
   completion as given; only the timed game checks completion
   observability — and there, completion is one of the **declared**
   outcome sets. "Completion" means different things in the two layers.
3. **A timed-game win is only as strong as the declared outcome set.**
   A `FAILED` restore outcome in the profile refutes the strategy
   (`losing`). So `winning` proves the workflow wins *if* the cloud's
   outcomes stay inside the declared set; it cannot distinguish "the
   cloud will succeed" from "the profile declares success". This is the
   single most consequential conflation risk for §5C liveness work
   (see R3).
4. **RTO is observed, not guaranteed.** `guaranteed: False` is explicit
   in the code. Any §5C work that turns an observed RTO into a deadline
   guarantee would be inventing semantics the engine deliberately
   refuses.
5. **The killing-set "minimum" is bounded.** Atoms falsifiable only
   beyond `attack_depth` are absent from the optimization, so the
   minimum is minimum-within-the-bounded-falsifiable-set. The composed
   witness's validity additionally rests on the monotonicity assumption
   (attacker capabilities never shrink) — mitigated by replay, but the
   minimum-cost claim itself carries no such mitigation.
6. **"Winning" means three different things.** Mode A `holds`, the
   atomic game's `winning_within_model`, and the timed game's `winning`
   have different quantifiers (for-all-reached-states exists-a-plan;
   exists-a-defender-strategy for-all-attacker-moves; one uniform action
   per belief for-all-worlds-and-outcomes). The result dicts label them
   differently (`status`, `atomic_model_status`, `model_status`), but a
   reader — or a future extension — can conflate them. The composition
   theorem's whole point is that these do *not* compose by themselves:
   "The lemma does not claim that separately winning containment and
   recovery queries compose."
7. **The conservative handoff is a different claim from the
   strategy-specific one, under the same field name.** With
   `recovery_containment: "conservative"` the handoff rests on the
   projection-closure premise (attack availability is empty in the
   projection); with `"strategy_specific"` it rests on checking `Q` at
   every actual recovery prefix. Both produce a handoff into the same
   recovery game, and the doc is explicit that the conservative result
   "concerns this strengthened objective, not every strategy-specific
   repair path" — a conservative `no_winning_strategy` is not a
   strategy-specific loss.

### 4.2 What the engine gets right

The verdict asymmetry is the right one: a violation witness stands
despite unrelated unknowns, while a `holds` claim requires zero
unknowns anywhere — a positive claim is held to a higher standard than
a negative witness. The `unknown` verdict is never a silent downgrade:
every bound hit, every missing fact, and every timeout is recorded in
`unknown_reasons` / findings rather than absorbed into a weaker claim.
And the claim-scope strings in every result (`"Conditional
finite-model recoverability…"`, `"not unrestricted AWS safety, live
restore success, permanent impossibility, or a winning real-cloud
containment strategy"`) state the limits in the output itself, not
only in the docs.

## 5. The three most consequential semantic risks in extending this engine

### R1 — The cheapest-killing-set optimizer has no solver timeout and runs outside the verification deadline

`recoverability.py:491-500`: `optimizer = z3.Optimize()` with no
`optimizer.set(timeout=...)` call, no `check_limit` around it, and it
runs after `_explore` returns. The verifier advertises
`timeout_seconds` (default 60, max 300), but this call can exceed it
unboundedly. Its only protection is input size — one Boolean per atom,
≤ 64 enumerated sets — and atom count grows with recovery points ×
required keys, so a large inventory is exactly the input that makes it
slow. The same file's hardening loop *does* set a per-iteration solver
timeout from the remaining deadline, so this is an inconsistency, not a
design choice. It is also the only place in the engine where a solver
result is presented as exact ("minimum") while its inputs are bounded
(§4.1.5). **Fix direction:** set the optimizer timeout from the
remaining budget; on `unknown`, fall back to the bounded enumeration
and mark the result an estimate, never a minimum.

### R2 — The refinement obligations are premises, not discharged proofs, and the code has no tripwire when the library changes

The composition theorem's transfer (Theorem 3) is conditional on
R1–R7, and the doc states plainly that "a complete refinement proof
must discharge R1–R7 for the entire claimed input fragment rather than
assume them" — with R3 ("coverage for all supported inputs has not
been mechanically proved"), R2 (the oracle-to-predicate implication "is
a separate premise"), and R4 (`RecoveryGame.enter` "is an internal
helper, not a standalone precondition validator") explicitly
undischarged. The projection-closure proof (Lemma 3) is a case analysis
over the **current** ten-template attack library — "Adding an operation
or a context dependent on physical key state requires redoing this case
analysis" — and the dependency-reuse premises A1/A2/A5 "cannot be
established merely by counting passing examples". **None of this is
detectable by the code**: adding an attacker template, a key state, a
condition operator, or a timing feature changes no test failure and
raises no `unknown` — the proofs silently stop applying. The
projection doc already records one live instance of this class of
failure (§5: an unknown second key let the old handoff report
`winning_within_model` despite an unresolved state). **Fix direction:**
pin a library-version fingerprint (operation templates + condition
operators + key-state domain) and make a test fail when it changes
without a re-proof note; re-run the Lemma 3 case analysis and the
composition code map (§8) on every library change. This is the
structural risk for the whole 4.0 extension program: §5C work that
extends the library without re-discharging these premises extends the
engine's *claims* without extending its *proofs*.

### R3 — "Guaranteed eventual recovery" currently means "wins over the declared outcome set", and §5C liveness work could silently re-label it

The timed/common-recovery game's winning condition (§1.5) is
conditional on the profile's declared `restore_outcomes` /
`validation_outcomes`: a declared `FAILED` outcome refutes the
strategy, so a `winning` result proves the workflow wins *given* the
declared outcomes — it establishes nothing about which outcomes the
cloud will actually produce. Separately, plan feasibility in Mode A /
2.0 **assumes** restore completion (`WaitForRestoreCompletion`
"assumes completion under declared dependencies"). A §5C extension
that adds CTL/LTL liveness (`AF≤D recovered`), fairness, or retries on
top of this game would be building a liveness claim on a foundation
whose "eventually" is already conditioned on success-only outcomes —
unless it either (a) keeps the conditional framing explicit, or (b)
adds a genuinely new evidence obligation (provider outcome
observations, or a retry semantics with its own bounds and failure
model). The same caution applies to RTO: observed restore times are
explicitly not guarantees (`guaranteed: False`), and any liveness
deadline derived from them would be a new claim, not a restatement of
an existing one.

## 6. Documents consulted

- `docs/verification.md` — the standing evidence contract (Modes A/B,
  timed model, hardening, supported IAM fragment, dated verifier
  lineage 1.3.2/1.4.0/1.5.0, explicit non-coverage).
- `docs/containment-recovery-composition-theorem.md` (5 Nov 2026) —
  Theorem 1 (LFP decomposition), Lemma 2 (attacker stuttering),
  Theorem 3 (conditional transfer), obligations R1–R7, §8 code map,
  §9 counterfactual tests.
- `docs/joint-composition.md` — historical rationale, superseded in
  rigor by the composition theorem; the 2,064-case algebra comparison
  and 4,096-state authority-transition check.
- `docs/dependency-reuse-theorem.md` (5 Nov 2026) — conditional
  equivalence of selective replay, premises A1–A6.
- `docs/conservative-projection-refinement.md` (5 Nov 2026) —
  Theorems 4 (projection closure) and 5 (key-effect correspondence),
  the §5 unknown-key counterexample and correction, 256-configuration
  finite matrix.
- `docs/branch-recheck-soundness.md` — dependency-based branch
  rechecking; 1,679 node proofs, 7,196 local comparisons; negative
  controls (validation-outcomes dependency, token vs visible
  observation).
- `docs/full-policy-refinement-20261107.md` (7 Nov 2026) — eight
  complete production policies vs the independent kernel (338 nodes /
  538 branches / 78 terminals); conditional lifting statement; five
  omission controls; gate 17 remains open.

Companion docs cited but **not** read for this audit (named in the
theory docs as the next evidence): `delivery-observation-refinement-
20261107.md`, `policy-state-correspondence-20261107.md` (compares all
338 selected hidden beliefs), `recovery-safety.md`,
`strategy-certificates.md`, `delayed-validation.md`,
`shared-key-certificates.md`, `authority-certificates.md`,
`combined-certificates.md`, `evidence-reviews.md`,
`timed-containment.md`, `account-free-validation.md`.

## 7. Bottom line for §5C

The engine's semantics are unusually honest: every verdict is
three-valued, every bound is exported in the result, every
`unknown` is recorded with reasons, and every doc states its own
conditionality. The §5C progression should preserve exactly that
discipline. Concretely, before extending:

1. **Fix R1 first** — put the killing-set optimizer on the shared
   deadline. It is the only unbounded computation in a bounded
   verifier, and it is a one-line-class change.
2. **Pin the library fingerprint** (R2) before adding any operation,
   condition form, or timing feature, so the projection-closure and
   composition arguments fail loudly instead of silently.
3. **Decide the temporal semantics before writing a temporal checker**
   (§3, CTL/LTL row): the three-valued logic needs a stated semantics
   over time, and the "eventual recovery" claim needs to stay
   conditional on declared outcomes (R3) until a new evidence
   obligation is added.
4. **Build the 2.0 reference checker** (§3, row 1) — it is the missing
   independent leg for the newest layer, and it is the same pattern the
   project already has for every older layer.

Gate 17 (implementation refinement / provider correspondence) remains
open across all seven docs, and the historical workflow remains 12/18.
Nothing in this audit changes that; it maps what the current engine
does and does not establish, so the §5C work starts from the actual
semantics rather than the aspiration.

*Audit completed 2026-12-06. Read-only; no source files edited; VM
copy only; nothing touched on the Mac.*
