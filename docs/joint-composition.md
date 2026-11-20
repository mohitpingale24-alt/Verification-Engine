# Conditional composition of containment and recovery

The [5 November composition and refinement theorem](containment-recovery-composition-theorem.md)
develops the transition-system definitions, least-fixed-point decomposition,
strategy guarantee and conditional implementation transfer, with a code mapping
and counterexample tests. This earlier note remains the historical model rationale.

This note states a finite-model composition obligation for CloudSentinel-X.
It is a mathematical argument about a declared transition system, not a proof
of the Python implementation or of correspondence with AWS. The live-provider,
implementation-refinement and research-novelty gates remain open.

## State and information

A physical world contains resource and authority state, available recovery
actors, accepted pending effects, restore/validation status, remaining attacker
actions and the observation history needed for bounded stale observations.
An information state is

`q = (phase, elapsed_tick, response_actions_left, belief, last_observation)`.

`belief` is a nonempty finite set of possible worlds consistent with the
observations and requests so far. A responder strategy maps information states
to one request or wait. It cannot choose a different request according to an
unobserved member of the belief. The information state can be reconstructed
from the prior common choices and observations under the declared model.

Let `G(w)` mean that the supported pointwise recovery oracle has a fully
verified recovery witness in world `w`. A witness may differ across worlds.
This guard alone does not establish a common executable recovery strategy.
Unknown authorization, dependencies or recovery witnesses do not satisfy `G`.

Let `C(q)` mean that every world in the belief is contained, its supported
attacker authority is completely covered, `G` holds, and no containment effect
is pending. Authority must remain absent throughout every admitted physical
recovery effect. Exhausting an attack counter or having no executable attack
only in the current key state is insufficient to satisfy `C`.

Engine 1.3.2 uses a conservative durability test at the joint handoff: attacker
roles are effectively denied, or no supported attack exists in either the
current state or the projection with every Disabled/PendingDeletion key
Enabled. Deleted and unknown keys are not resurrected. The recovery fragment
does not change physical role policies, trust, boundaries, backup deletion,
vault locks or key policies. Its credential acquisition affects the available
recovery actors, not the attacker's held sessions. Under this fragment's
operation preconditions, the projection covers authority that could reopen
during key repair. It is deliberately stronger than checking only the backup
or repair sequence ultimately selected; refusal does not prove impossibility
in a broader workflow.

Let `V(q)` mean that, in every possible world, restoration completed and
application validation passed, no recovery effect is pending, the current
observation confirms the same completed job and passed validation, and elapsed
time is at most the supplied absolute deadline `D`.

## Transition obligations

For each common choice `a`, define a finite set `T(q,a)` of possible successor
information states and a set of intermediate physical prefixes. This set
must include every allowed attacker action or wait, immediate and delayed
effect choice, simultaneous effect order, declared restore/validation outcome,
and admissible timestamped observation. Worlds producing the same observation
are merged before the next responder choice.

A containment choice is admissible only if the same request is authorized and
has compatible service preconditions in every world. Every intermediate
prefix must satisfy `G`, including the state after issue, after the attacker
move and between effect arrivals. A known violating prefix defeats the choice;
an unresolved prefix makes that choice unknown unless another known losing
branch already defeats it.

A recovery choice must be authorized and executable for a common available
actor in every world. Delayed assumed credentials cannot be used early. The
job's execution authority and dependencies are distinct from submission
authority. An accepted restore may continue after its submitter loses access;
the modeled execution role and dependencies must still satisfy runtime checks.
Observing a job separately requires a common polling actor. Failed or aborted
restoration, or failed application validation, defeats a universal guarantee.

The handoff map `H` changes the phase and adds initially unstarted job and
validation fields. It preserves elapsed time, remaining response actions,
possible physical worlds and the last actual observation. The handoff grants
no fresh observation, credential, action, state budget or wall-clock budget.
No new attacker operation is admitted after containment in this fragment.

## Winning recurrence

Let `W_R` be the recovery winning set. An information state belongs to `W_R`
if `V(q)` holds, or if an admissible common choice has a nonempty, fully known
successor set contained in `W_R` and elapsed time is strictly less than `D`.
Every nonterminal tick advances absolute
time. A wait consumes time but no response action. A request consumes one
response action. Missing required observations, timing, credentials or
authorization cannot produce a known winning edge.

Let `W_C` be the joint containment winning set. Its terminal condition is
`C(q)` together with `H(q) in W_R`. In every case, `G` must hold for every
current world, including the initial, zero-length prefix. Otherwise, membership
requires elapsed time strictly below the containment horizon `H_C`, an
admissible common containment choice whose prefixes satisfy `G`, and a
nonempty, fully known successor set contained in `W_C`.

These recurrences are finite because the horizons, action bounds, physical
state sets and delay intervals are finite. The phase change is acyclic, and
every other edge advances time. A reachable belief graph can therefore be
evaluated backwards. Search truncation or exhausted state/time/belief limits
produce unknown; they are not substitutes for a completed winning recurrence.

## Conditional composition lemma

Assume the authorization, physical-prefix guard, event enumeration and
observation functions satisfy the obligations above. If the initial
information state belongs to `W_C`, there exists one observation-compatible
strategy such that every declared modeled execution preserves `G` throughout
containment, reaches durable containment for the recovery fragment, and reaches `V` by absolute tick
`D` using the original shared response bound.

Proof: choose a witnessing common action at each winning nonterminal state.
In recovery, backwards induction on remaining deadline ticks shows that all
successors of that action reach `V`; the base case is exactly `V`. The action
depends on the information state, so indistinguishable worlds receive the
same choice. At a containment leaf, the handoff preserves the actual belief,
time, response bound and observation, and its image is recovery-winning.
Backwards induction over containment ticks then shows that every chosen edge
preserves `G` at every physical prefix and reaches such a leaf. Concatenating
the containment strategy with the recovery strategy proves the claim.
The durability obligation in `C` justifies excluding new attacker operations
after handoff; temporary absence of a service-executable action cannot do so.
Because `H` does not reset time or actions, the recovery induction concerns
the original absolute deadline and remaining response bound. QED.

The lemma does not claim that separately winning containment and recovery
queries compose. Recovery must win for each selected containment leaf's actual
belief and remaining budget. Pointwise plans, fresh phase-entry observations
or reset deadlines would invalidate that inference.

## Obligations before stronger claims

### Strategy-specific guarded recovery (engine 1.4.0)

Let `Q(w)` mean no held attacker role has a supported executable request in the
current physical state, with complete relevant authority coverage. Effective
denial of every held role also establishes this absence. Unknown physical key
states cannot establish it through suppressed operation preconditions. Compromise
of a declared trusted recovery/restore identity remains outside this claim.
`Q` is independent of the remaining attack counter.

Define `W_R^Q` by the recovery recurrence above with the additional requirement
that `Q` holds in every current world and at every actual intermediate effect
prefix of a selected action. A known unsafe prefix defeats the action and an
unresolved one cannot justify a win. The validated terminal predicate is checked
only after `Q`. Let `C0(q)` require `G`, current `Q` for every world, and no pending
containment effects. Strategy-specific entry is then `C0(q)` and
`H(q) in W_R^Q`, rather than requiring the all-repairable-keys projection. A failed
handoff can leave another admissible containment action in the search.

Conditional corollary: assuming the same transition/observation completeness
obligations, fixed recovery-phase policy/trust/boundary/request-context facts,
complete sessions, and no external writer or omitted service/attacker timer,
the original induction also preserves `Q` through every selected recovery
effect and reaches `V` by `D`. The recovery induction now has `Q` as both its
current-state guard and edge-prefix guard. No new attacker move can occur in
the supported library at an admitted prefix, so that transition component has
only stuttering behavior there. This does not cover an attacker operation
outside the library, initial accepted attacker requests, or changing time-based
IAM context. It does not prove Python refinement or AWS correspondence.

The default conservative implementation preserves its earlier first qualifying
handoff behavior. The new option can search further containment after a failed
handoff. The experiment compares those implementations as supplied; it does not
establish a general dominance theorem between solver variants. All 13 retained
safe admissions have an immediate winning recovery handoff, isolating the
projection relaxation for those particular cases. See [recovery safety](recovery-safety.md).

The implementation must refine this recurrence: it must enumerate every
declared branch, carry handoff state exactly, maintain conservative unknowns
and preserve chosen-policy evidence. Independent finite comparisons and edge
regressions test these obligations for declared fragments; agreement on a
finite case set is not a proof for all supported inputs. A known losing branch
can refute a candidate despite another unknown branch, while an unknown branch
can never justify a universal win.

Provider correspondence additionally requires real evidence for session
coverage, operation preconditions, timing intervals, observation guarantees,
runtime dependencies and outcomes. Initial in-flight operations, retries,
credential renewal and concurrent restore jobs are excluded here. Actual AWS
execution and operational RTO flags must remain false until their separate
evidence gates are met.

See [the timing model](timed-containment.md), [account-free validation](account-free-validation.md)
and [the workflow](../workflow.md) for current implementation and evidence.

## Executable finite algebra check — 20 October 2026

`scripts/validate_composition.py` materializes two finite reachability games and
an explicit handoff relation. For each recovery state, a least fixed point
computes a winning set using nonempty universally winning successor choices.
Containment targets are exactly handoffs with a nonempty successor set wholly
inside that recovery winning set. This composed result is compared with a single
combined game where the same handoff is an ordinary choice. Unsafe states are
excluded, including unsafe terminals. Cycles without a reachable terminal and
empty successor lists do not create wins.

All 64 one-world combinations of transitions, safety, goal and handoff presence
agree, as do 2,000 seeded two-to-eight-world generated games. Inputs and verdicts
are retained in [the finite composition record](../artifacts/validation/finite-composition-20261020.json).
Two negative controls show false wins when universal handoff or destination
safety is removed. Four semantic regression tests pass, including an expired
clock state that only a counterfactual deadline reset makes winning.

Both comparisons use the same attractor routine; this is a check of graph
composition and its assumptions, not two independent solvers. The script imports
no application engine. The mathematical reason for equality is that no recovery
edge returns to containment: restriction of the joint fixed point to recovery
is its standalone fixed point, and substitution of that set into the remaining
containment recurrence yields exactly the composed fixed point. Least fixed
points exclude nonterminal circular justification.

This does not prove implementation refinement, observation completeness or AWS
correspondence. Time, beliefs and resource budgets must already be represented
in states and preserved by handoff; the generic checker cannot infer those facts
from a real inventory. The full workflow gate remains open.

## Independent algorithm and transition mapping — 23 October 2026

The combined graph is now evaluated by a reverse-edge worklist with per-action
outstanding successor sets. The composed graph retains the original scanning
least-fixed-point algorithm. All 2,064 cases agree; empty choices and circular
justification remain nonwinning. This supersedes the shared-algorithm limitation
of the 20 October experiment, but not its graph-to-implementation obligations.

A separate numeric authority-transition reference checks all 128 state-bit
combinations for each of 32 configurations against Model.attacks. The explicit
mapping preserves trust additions, boundary removal, held derived sessions,
parent/derived/recovery role denial and key availability. All 4,096 states agree,
including parent denial with a surviving derived session and an explicit trust
deny despite an added allow. These generated facts are a strict fragment, not an
arbitrary-policy parser. No claim of full timed refinement follows from them.

Records: ../artifacts/validation/finite-composition-20261023.json and
../artifacts/validation/authority-mutations-20261023.json.
