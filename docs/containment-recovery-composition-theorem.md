# Containment/recovery composition and conditional implementation refinement

5 November 2026. This develops the [earlier composition lemma](joint-composition.md)
into an explicit transition-system argument, a winning-set decomposition proof,
and a conditional transfer theorem connected to implementation functions.
It is separate from the [dependency-reuse theorem](dependency-reuse-theorem.md).

## 1. Supported scope

The claim concerns the finite declared action library and bounded discrete
timing model. Configuration, identities, keys, backup alternatives, policies,
delays and declared outcomes are finite. The selected application success test
is represented by its declared validation outcome. Its actual execution is a
separate evidence obligation.

Containment permits bounded attacker actions between responder requests and
delayed effects. Recovery serializes requests, permits one pending recovery
event with automatic completion cascades, and admits no new attacker action
after a justified handoff. There are no initially accepted attacker operations,
external writers, unmodeled service timers, credential renewal, arbitrary
concurrent restore jobs or time-varying policy context. Recovery does not rewrite
the physical policy/trust/boundary configuration or resurrect deleted keys.
Excluded behavior must not be inferred safe from the theorem.

There are two recovery-containment modes. The main theorem uses
`strategy_specific`, which checks actual selected recovery prefixes. The
conservative mode additionally restricts entry using its all-repairable-keys
projection. Section 6 explains the extra premise required for that mode.

## 2. State, knowledge and observations

A physical world contains

```text
w = (physical resources and authority, held attacker roles,
     remaining attacker actions, available recovery actors,
     pending effects, restore/validation state, observation history)
q = (phase, absolute tick t, remaining response actions b, belief B, observation o)
```

`B` is a nonempty finite set of worlds consistent with the requests and
timestamped observations so far. It contains the actual world. A strategy sees
`q`, not the actual member of `B`, and chooses one actor/action/target tuple or
wait. Beliefs may retain more worlds than necessary provided all actual worlds
remain covered and action and safety checks use the entire belief.

Physical keys are indexed by their resolved resource identity. Two backups
using the same key refer to the same mutable key state. A role acquired by the
attacker stays in its held-role set when the parent role is denied. Removing a
trust path does not itself erase previously held authority. These facts are
part of the state, not independent-alternative or session-revocation assumptions.

Let `Obs_l(h,t)` be every permitted timestamped observation of the configured
fields from the retained history, up to lag `l`. For each chosen action, expand
all permitted physical outcomes and then group successor worlds by each
possible observation. The same world can appear in several observation groups.
This is universal environment choice, not a probability distribution. No policy
may choose separately for two worlds that remain in the same group.

## 3. Predicates and transition obligations

`G(w)` means that the supported pointwise repair oracle establishes a recovery
witness for that physical state under its declared contract. This is the
containment invariant. It is weaker than existence of one common timed policy
for `B`. Different worlds can satisfy `G` using incompatible actions.

`Q(w)` means that every held attacker role is effectively denied or that no
supported executable attacker action exists, with complete relevant authority
and physical-state coverage. The action set includes supported authority
acquisition and mutation. `Q` is independent of the remaining attack-search
counter. Unknown coverage, trusted-identity compromise or unknown key state
cannot establish quiescence through an absent service precondition.

`V(q)` requires all worlds to have completed restoration and passed validation,
no pending recovery effect, an observation confirming the same completed job
and passed validation, and `t <= D` for the original absolute deadline `D`.
Recovery safety `Q` must hold even at a `V` state.

For each phase and common action `a`, let `T_X(q,a)` be its finite successor
information-state set and `Pref_X(q,a)` all physical intermediate prefixes,
where `X` is containment `C` or recovery `R`. An action is *certified* only if
its coverage and effects are fully known, it is uniformly executable across
the belief, its successor set is nonempty, and every required prefix is safe.
Missing coverage makes an action uncertified. One known bad opposing branch
defeats it even when another branch is unknown.

In containment, expand the following declared order

1. Submit the common response request, including immediate or pending effects.
2. Permit attacker wait and each allowed attack within its remaining bound.
3. Deliver effects at the next tick, considering allowed arrival subsets and
   all relevant orderings of simultaneous containment effects.
4. Extend histories and form every permitted observation group.

`G` must hold initially and after request issue, attacker action and each
effect arrival. An ordinary transition increases `t` by one. A request spends
one response action and wait spends none. Submission does not imply success.
Previously accepted effects are not canceled merely because the issuer later
loses authority. Incompatible physical-state guards can make an effect a no-op.

In recovery, check a common available actor and service preconditions, expand
immediate/delayed effects and every declared completion outcome, and form
observations only when polling and credential assumptions permit them. Require
`Q` in every current world and before and after each physical effect, including
zero-delay cascades. Restore execution authority differs from submission and
polling authority. A failed/aborted restore or failed validation is a losing
outcome. Missing delay, observation or credential evidence cannot certify an
action. `G` is not asserted as a separate invariant at every recovery prefix;
the selected continuation must instead establish `Q` and eventually `V`.

## 4. Handoff contract

An eligible containment handoff requires `G` and `Q` in every current world,
drained containment effects, known coverage, and arrival within the containment
horizon. Map it by `H` to a recovery information state with

- The identical absolute tick, remaining response actions and last observation.
- The same physical resource/authority states, held attacker roles and retained
  history, embedded in recovery frames.
- Initially unstarted job and validation state, with no pending recovery effect.
- The declared initially trusted recovery actors, subject to existing effective
  role denies. This initializes the phase's actor representation and grants no
  additional assumed role or exemption from authorization.

The production representation drops the now-irrelevant attacker action counter.
This is justified only by `Q` and preservation of `Q` along recovery. It cannot
be justified by exhaustion of that counter. No fresh observation, operational
deadline, response budget or work budget is granted at handoff.

For an abstract handoff relation with several possible recovery information
states, **all** those successors must be recovery-winning. If uncertainty is
hidden, those worlds must first be grouped into beliefs with common observations.
Separate per-world handoff targets that reveal the actual world would change
the strategy's information and violate this contract.

## 5. Winning-set decomposition theorem

Let `S_C` be the containment information states satisfying `G` in every world,
and `S_R` the recovery states satisfying `Q` in every world. Invalid budgets
and out-of-domain states are excluded. Define the certified predecessor

```text
Pre_X(Z) = { q in S_X |
    there exists a certified common action a,
    with nonempty T_X(q,a) and T_X(q,a) subset of Z }
```

Certification includes the phase horizon, response budget and prefix checks
above. Terminal success is `V_R = {q in S_R | V(q)}`. Define least fixed points

```text
W_R = least Z . (V_R union Pre_R(Z))
K   = {q in S_C | handoff is eligible, H(q) is nonempty,
                  and every successor in H(q) belongs to W_R}
W_C = least Z . (K union Pre_C(Z))
```

Here deterministic `H(q)` is read as its singleton set. The joint game has
disjoint containment and recovery states, the same certified phase edges, and
eligible handoffs as additional containment choices. There are no recovery-to-
containment edges. Its only goals are `V_R`. Let `W_J` be its least winning
fixed point under the same universal successor rule.

**Theorem 1.** `W_J` restricted to recovery is `W_R`, and `W_J` restricted to
containment is `W_C`. Consequently, a state in `W_C` has one
observation-compatible strategy that preserves `G` through containment,
reaches an eligible handoff, preserves `Q` at all recovery states and effect
prefixes, and reaches observed validated recovery by the original deadline
using the original shared response budget.

**Proof of set equality.** Iteration from the empty set gives each winning
state a finite rank, its first inclusion stage. The recovery component has no
edges to containment, so its iterations are exactly the standalone recovery
iterations. Its joint and standalone least fixed points are therefore equal.

For containment, first show `W_C` is contained in the containment component of
`W_J`. Every state of `K` has a finite nonempty set of recovery successors in
`W_R`. Their finite ranks have a maximum, so the handoff qualifies at a later
joint iteration. Induct on the standalone containment rank. A state newly
added by `Pre_C` has a common certified choice whose successors have already
been shown joint-winning, so it is joint-winning too.

Conversely, induct on joint rank for containment states. Their witnessing choice
is either a handoff or a containment action. A winning handoff has all its
successors in the joint recovery set, which equals `W_R`; its source is in `K`.
A winning containment action has only lower-rank containment successors.
The induction hypothesis places all of them in `W_C`, so its source is also
in `W_C`. This proves equality. Empty choices never qualify. A nonterminal
cycle without a path forced to a goal has no finite rank. QED.

**Proof of the strategy property.** Select a witnessing common action from
the predecessor iteration that first admitted each nonterminal winning state.
Every opposing successor has smaller joint rank. The same choice applies to
all worlds consistent with the information state. Prefix certification gives
`G` during containment and `Q` during recovery. Handoff preserves time,
information and budget. Finite strictly decreasing ranks force a goal rather
than an infinite nonterminal path. The goal definition gives observed completed
restoration and validation by `D`. Physical ticks also advance on every
non-handoff edge, with request costs charged exactly once. QED.

This proof permits abstract cycles and does not rely on fairness. The supported
timed implementation has a stronger progress measure: phase decreases at its
single handoff, and remaining phase time decreases on every other edge.
Finite upper effect-delay bounds are assumptions of the environment model,
not measured AWS guarantees.

## 6. Why recovery can omit attacker turns

**Lemma 2.** Suppose initial attacker operations are drained/excluded, the
supported library contains every modeled attacker state-changing operation,
and no omitted timer, writer or evolving request context changes authority.
If `Q` holds in every actual recovery state and effect prefix, inserting
attacker turns at those points adds only stuttering behavior.

**Proof.** At each point `Q` excludes every supported executable attacker
operation, regardless of search budget. Therefore the only admitted attacker
choice is wait. The next recovery effect is checked again before further
choices. Induction over the finite recovery execution gives the same physical
execution with or without those attacker waits. Retained sessions are included
in `Q`, so parent-role denial alone cannot justify this step. QED.

This lemma depends on the declared scheduling boundaries. It makes no claim
about an omitted intra-operation attack or an already accepted attacker request.

For conservative mode, recovery effect calls do not dynamically enforce `Q`.
To apply the theorem, separately require an invariant region containing every
recovery-reachable state on which `Q` holds. The current entry test uses effective
role denial or absence of attacks both currently and with all repairable keys
enabled. Treat its sufficiency for every supported physical mutation as a
separate projection-closure premise, not a consequence of checking two states
in an arbitrary policy language. The strategy-specific theorem avoids that
projection premise by checking each actual recovery prefix.

The subsequent [projection-closure and key-refinement result](conservative-projection-refinement.md)
discharges this closure argument for the current known-key repair library under
fixed authorization/context assumptions, using a case analysis of every
implemented attack template. Its audit also found and corrected an unknown-key
conservative handoff that violated those premises. Extension to other operations
or evolving contexts requires a new closure argument.

## 7. Conditional transfer to implementation executions

The algebraic theorem alone does not prove the Python implementation refines
the transition system. Define a relation `x ~ q` between an implementation
control state and a specification information state. To transfer a chosen
winning policy, establish these obligations for every reachable related pair.

| Obligation | Required property |
| --- | --- |
| R1 Initial state and representation | Source construction covers the actual supported initial worlds. Shared key identity and held roles are preserved. The initial implementation state is related to the specification root. |
| R2 Actions and information | The implemented selected action realizes the specification's same common actor/action/target. Authorization and service preconditions hold in every represented world. No unobserved world selects a different action. |
| R3 Opposing transitions and prefixes | Every admitted implementation effect, attacker action, timing outcome and observation is represented by a specification successor and checked intermediate prefix. Unresolved coverage cannot produce a certified choice. |
| R4 Handoff | Every caller satisfies the handoff precondition, and phase conversion preserves the relation, time, budget, histories and observation without dropping pending effects. |
| R5 Goals and guards | Specification `G`, `Q` and `V` imply their stated implementation meanings. Safety is checked before terminal acceptance. Declared completion is distinguished from a submitted request. |
| R6 Progress | No unmodeled infinite internal execution or cost-free phase cycle is hidden between related transitions. Time and action accounting agree, or any internal stuttering is finite. |
| R7 Selected-policy evidence | A reported success has a certified witness with all opposing children and terminal obligations. Display truncation is not evidence that omitted branches were checked. Cutoffs remain unknown. |

**Theorem 3, conditional transfer.** If R1–R7 hold for a policy witnessing
membership in `W_J`, every supported implementation execution of that policy
satisfies the guarantees in Theorem 1.

**Proof.** R1 supplies the related root. For each selected action, R2 supplies
the same implementable common choice. By R3 every actual outcome and prefix is
covered by a certified abstract transition and guard. R4 maintains the relation
at handoff. Induction therefore relates every implementation execution prefix
to a specification prefix with the same time and remaining action bounds.
Abstract ranks decrease; R6 prevents an infinite execution hidden between rank
decreases. The abstract execution reaches `V`. R5 transfers the safety and goal
claims, and R7 ties the argument to the selected policy rather than an unrelated
candidate. QED.

This is a one-way safety/success transfer. It does not prove that every safe
real-world or implementation strategy is found, or that a refusal establishes
impossibility outside the declared model. Over-approximation may reject a
feasible strategy. A complete refinement proof must discharge R1–R7 for the
entire claimed input fragment rather than assume them.

## 8. Implementation correspondence

| Model obligation | Concrete code | Current evidence and remaining boundary |
| --- | --- | --- |
| Physical identity and held authority, R1 | [`Model.__init__`, `backup_key_ids`, `attacks`](../backend/app/engine/analysis.py) | Shared keys use one state; acquired roles are retained. Existing shared-key and authority suites cover finite cases. Arbitrary policy-language refinement remains open. |
| Containment `G` and uniform actions, R2 | [`synthesize_timed_containment.guard`, `.candidates`](../backend/app/engine/timed.py) | Calls pointwise repair oracle and checks candidates against every world. The implication from that oracle to the declared repair predicate is a separate premise. |
| Containment prefixes, R3 | `synthesize_timed_containment.issue`, `.transition`, `.deliver` | Checks issue, bounded attack and each delayed-effect ordering; groups timestamped histories by observation. Coverage for all supported inputs has not been mechanically proved. |
| Handoff, R4 | `synthesize_timed_containment.solve` and [`RecoveryGame.enter`](../backend/app/engine/common_recovery.py) | Caller requires containment and drained pending effects. `enter` converts worlds/history, retains tick/budget/observation and shares the model's work limits. `enter` is an internal helper, not a standalone precondition validator. |
| Recovery safety, R3/R5 | [`recovery_containment_status`](../backend/app/engine/containment.py), `RecoveryGame.containment`, `.effect`, `.transition` | Uses held authority independently of attack budget. Before/after effect guards include immediate cascades; unsafe branches defeat the choice. Conservative mode instead relies on projection closure. |
| Recovery actors and outcomes, R2/R3 | `RecoveryGame.common_actors`, `.allowed`, `.candidates`, `.dependencies_available`, `.poll`, `._effect`, `.deliver` | Separates credential arrival, submission, execution and observation; serialized pending effects and declared outcomes. External identity behavior remains outside the model. |
| Joint witness and goal, R5–R7 | `synthesize_timed_containment.solve`, `RecoveryGame.solve` | Universally checks chosen children, rejects empty choices, checks safety before observed terminal success, and keeps deadline/action bounds. Strategy-specific search can continue containment after a failed early handoff. Conservative early handoff can refuse without exploring all alternatives, so no implementation-wide completeness equivalence is claimed. |
| Independent replay, R7 | [`_prove_node`, `_verify_strategy_certificate`](../backend/validation/certificates.py) | Reconstructs branches, exact tokens, merged beliefs and terminals from external facts in its supported fragment. Passing finite comparisons does not discharge transition refinement. |

## 9. Counterexamples and executed checks

The [new composition contract tests](../backend/tests/test_composition_contract.py)
add ten checks, including four actual handoff observations across both modes
and observation lags zero/one. They assert preserved physical worlds, histories,
tick, action budget, observation and shared work limits. A selected recovery
policy is traversed again to check its actual delayed effects and immediate
cascades. This is implementation evidence, not an independent transition oracle.

The counterfactual tests demonstrate failures when an obligation is removed

| Removed obligation | Counterexample |
| --- | --- |
| Safety at each actual effect | Bypassing the effect guard admits a key-enable successor that reopens attacker authority, with both immediate and delayed arrival. |
| Shared response budget | An exhausted handoff loses; resetting it to two actions permits restore and validation and creates a false win for the original budget. |
| Common observation-compatible choice | Both hidden worlds have their own winning action, but no single action wins for their combined belief. |
| Safety before goal | A completed, observed validation is still unsafe when a retained child role can attack. Bypassing the safety check accepts it. |

Existing [joint edge tests](../backend/tests/test_joint_recovery_edges.py),
[recovery closure tests](../backend/tests/test_recovery_closure_edges.py),
[common recovery tests](../backend/tests/test_common_recovery.py),
[authority tests](../backend/tests/test_authority_recovery_edges.py) and
[shared-key comparisons](../backend/tests/test_shared_key_recovery_validation.py)
cover deadline consumption, no fresh observation at entry, unsafe intermediate
repair, stale safe observations, unknown coverage, delayed credentials and
physical sharing. The [finite composition tests](../backend/tests/test_finite_composition.py)
cover universal handoff, unsafe destination, deadline reset, empty choices and
nonterminal cycles. The earlier 2,064-case algebra comparison remains finite
evidence for the fixed-point identity, not a proof of Python refinement.

On 5 November, all 1,282 focused tests across the nine suites below passed,
including the ten new composition contract checks. The tests use generated
local inputs and introduce no cloud resources or normal application records.

```sh
.venv/bin/python -m pytest -q \
  backend/tests/test_composition_contract.py \
  backend/tests/test_finite_composition.py \
  backend/tests/test_common_recovery.py \
  backend/tests/test_joint_recovery_edges.py \
  backend/tests/test_recovery_closure_edges.py \
  backend/tests/test_recovery_closure_validation.py \
  backend/tests/test_joint_recovery_validation.py \
  backend/tests/test_authority_recovery_edges.py \
  backend/tests/test_shared_key_recovery_validation.py
```

## 10. Established and unresolved

The [7 November delivery/observation correspondence](delivery-observation-refinement-20261107.md)
adds an independent committed-schedule model for one-tick serialized recovery.
All 540 supported comparisons agree on complete mapped hidden-world groups and
refusal flags. This supplies bounded evidence for part of R3; it does not
discharge initial-state, active-containment or full policy refinement.

The subsequent [complete-policy experiment](full-policy-refinement-20261107.md)
checks eight production policies with a separate committed-time interpreter and
the existing numeric replay. All agree across 338 nodes and 538 observation
branches. It supplies a state relation, implementation map and conditional
policy-lifting argument for its generated active-containment family. Five
deliberately unsound abstractions are detected by the new interpreter; four
are also rejected by the existing checker and one is outside that checker's
scope. This extends evidence for R1–R7 on selected policies without proving the
general source abstraction or all transition correspondence premises.

The [source/state correspondence follow-up](policy-state-correspondence-20261107.md)
independently decodes that closed source grammar and compares every selected
production belief with the kernel's reconstruction. All 338 agree, with 27
source-boundary refusals and five detected faulty projections. This adds direct
evidence for the mapped initial and selected successor states; general source
abstraction and unselected-transition refinement remain open.

The mathematical decomposition, strategy guarantee, attacker-stuttering lemma
and conditional transfer argument are established under the stated premises.
Implementation functions and finite checks are mapped to each obligation.
No production transition semantics were changed for this deliverable.

The remaining work is to discharge the implementation obligations throughout
the claimed fragment, preserve the scoped projection-closure conditions when
extending the operation library, broaden independent coverage, and complete
the closest-work novelty assessment.
The scoped PRISM recovery comparison does not independently verify active
containment, shared keys or stale observations. Provider timing/session behavior,
real restores and hosted qualification require their own evidence. Gate 17 and
the historical 12-of-18 count remain unchanged.
