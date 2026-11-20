# Conditional equivalence of dependency-based replay

5 November 2026. This deliverable proves a substitution theorem for a fixed
finite selected-policy verifier under explicit premises. It concerns
`branch_dependencies` in requalification version 0.2.0. It is separate from
the [containment/recovery composition lemma](joint-composition.md).

## 1. Objects and observable result

Let `I` be source facts and `C(I) = M` the fresh validated reference model.
Let `P` be a finite certificate graph with fixed node records and root. Source
hashes are rebound to `I` before verification. Rebinding changes no node,
selected action, observation or edge.

A replay token is the exact tuple

```text
t = (elapsed_ticks, remaining_response_actions, phase, belief, observation)
```

The belief contains complete hidden worlds, including physical and authority
state, pending effects, history and remaining attacker counters as represented
by the reference. Equal visible observations alone do not imply equal tokens.
The intentional attack-counter quotient at recovery entry is part of the fresh
local verifier semantics, not an additional quotient performed by the cache.

Write `L(M,n,t)` for a terminating local evaluation of node `n`. A successful
evaluation returns `(S,b)`, where `S` is the ordered sequence of target-node and
complete-successor-token pairs, and `b` marks a validated terminal. Otherwise
it raises a semantic refusal, such as invalid or unsupported. Order is retained
here because the implementation queues the returned sequence and reports the
first encountered refusal. Equality of sets alone is insufficient to guarantee
the same first diagnostic for a graph with several distinct failures.

A baseline cache entry is `E[n] = (t0,D,S0,b0)`. It records a successful local
evaluation under baseline model `M0`, its exact input token, and a set `D` of
semantic dependency locations. An entry is committed to the usable session only
after complete baseline verification succeeds.

Let `v(M,d)` be the semantic value of location `d`, with a distinguished absent
value. Dependency locations include control-flow inputs and negative facts.
For a whole collection, membership, values and the absence of entries are part
of its semantic value. Any observable ordering, identity or aliasing must also
be preserved if the evaluator uses it.

The full verifier `F(P,M)` constructs the root token, validates graph structure,
and repeatedly evaluates reachable obligations. It rejects incompatible tokens
merged at one node, unreachable supplied nodes, or absence of a validated
terminal. The selective verifier `R(P,M,E)` uses the same constructor, graph
checks, queue and final checks, substituting an eligible cached result only
at the local evaluation call.

“Same verification result” below means the same semantic status and policy
verification flags for the same rebound certificate. It does not mean identical
JSON reports. Duration, examined-state counts and reuse counters measure
different work. No theorem equates actual-cloud validity with model validity.

## 2. Premises

**A1 — Stable evaluator and semantic state.** Local evaluation is deterministic
given `(n,t)` and all its semantic reads. The code and relevant ambient constants
are identical between capture and reuse. Evaluation cannot distinguish the
tracing subtype. There are no concurrent changes to semantic inputs. Unrecorded
randomness, clock-dependent semantic choices and mutable external state are
excluded. Enumeration order is deterministic under those same inputs.

**A2 — Complete dependency trace.** Every semantic read in the successful
baseline evaluation is recorded, including reads controlling subsequent
branches, missing attributes and negative collection facts. Equality of
`v(M0,d)` and `v(M1,d)` for a recorded location preserves every observation the
evaluator can make through that read. Dependency comparison must not discard
an order or alias distinction that the evaluator can observe.

**A3 — Valid, stable evidence.** Every eligible entry is the actual successful
result of baseline local evaluation. Neither the entry nor `P` can be changed
through external aliases. The baseline has passed complete verification.
No caller-supplied claims, serialized cache or unverified partial baseline
can establish eligibility.

**A4 — Exact eligibility and complete invalidation.** Reuse of `E[n]` requires
the same node record, the same complete incoming token, the same evaluator,
and equality of every dependency in `D`. Missing evidence, failed comparisons
or changed dependencies invoke fresh `L`; they never manufacture a successful
local result. Equality is to the original baseline, even after several updates.

**A5 — Local substitution has no omitted semantic side effects.** Skipping a
local call does not change the semantic result of subsequent calls. Predicate
caches are pure memoization. Other excluded state is diagnostic, work accounting,
or scratch state reset before semantic use. Fresh calls in selective replay
therefore have the same meaning as fresh calls in full replay. The constructor
and all global graph checks are identical in the two executions.

**A6 — Admitted, completed comparison.** The session has a verified baseline
and the update preserves its clock anchor. Both executions use the same new
source facts, supported model, fixed graph and semantic bounds, and both finish
without a work cutoff. Local calls terminate in this finite supported model.
Malformed sources still undergo fresh validation. Baseline and clock admission
refusals are outside the theorem's comparison domain.

These premises concern the verifier, not AWS. Assumptions A1, A2 and A5 cannot
be established merely by counting passing examples.

## 3. Lemma — equal dependencies preserve a local proof

Suppose a baseline entry satisfies A1–A3 and the eligibility conditions of A4
hold under `M1`. Then

```text
L(M1,n,t0) = L(M0,n,t0) = (S0,b0).
```

**Proof.** Consider the finite instruction trace of the successful baseline
call. At entry, node, token and local program state are equal. Induct on its
execution steps. A deterministic local step with equal operands produces equal
local state. A semantic read visits a location in `D` by A2. Eligibility gives
equal semantic values there, so the read returns indistinguishable data. An
equality test, collection lookup or control-flow decision consequently has the
same result. In particular, the updated run cannot first take a different
branch and then discover an unrecorded dependency. The decision causing that
first divergence would itself have required a different operand or read,
contradicting the induction hypothesis.

By A1 and A5, excluded runtime state and pure memoization do not invalidate
this induction. The new call follows the same terminating computation, yielding
the same ordered successor sequence and terminal flag. It cannot instead raise
a semantic refusal. This proves the lemma. QED.

Dynamic tracing is sufficient for this lemma without recording every possible
path through the program. It must record all semantic inputs on the path
actually taken, including those selecting that path. Ordinary attribute names
alone are insufficient if the implementation bypasses that access discipline.

## 4. Theorem — selective replay preserves the full verdict

Under A1–A6, `R(P,M1,E)` and `F(P,M1)` return the same semantic verification
result. When verified, they validate the same rebound certificate and account
for the same reachable nodes, edges and terminals.

**Proof.** Their input binding, structure checks, model construction and root
token agree by A5 and A6. Couple the traversals at each queue-pop boundary.
The invariant is equality of the ordered pending queues, the visited mapping
from node IDs to complete tokens, and accumulated terminal and edge counts.
It holds initially with the single root obligation and empty visited maps.

If the next node is already visited, both runs compare the same incoming token
with the same stored token. They either reject the same incompatible merge or
continue with the invariant intact. Otherwise both mark the same node/token
visited. If no cache entry is eligible, selective replay calls fresh `L` just
as full replay does. A1 and A5 give the same result or semantic refusal. If an
entry is eligible, the local lemma makes its substituted result exactly equal
to the fresh result. Thus both runs add the same terminal count, edge count
and ordered successor obligations. The invariant is preserved.

The number of first visits is bounded by the finite number of supplied nodes.
Each successful first visit appends finitely many successors; repeated visits
append none. Thus the traversal terminates, subject to the local termination
premise. At termination both runs have identical visited sets and terminal
counts, and apply identical reachability and nonempty-terminal checks. They
therefore accept together or return the same first semantic refusal. QED.

This proof does not assert that an arbitrary cyclic graph is a winning policy.
Local tick, phase, terminal and branch checks still determine whether it can
be accepted. The argument establishes preservation of the existing verifier's
decision, not correctness of every underlying transition rule.

**Repeated-update corollary.** For any finite sequence of admitted updates,
apply the theorem separately to each new model using the unchanged verified
baseline cache. A failed intermediate update cannot justify subsequent reuse.
No equality between consecutive updates is required. This matches the current
session, which never promotes update results into its baseline.

**Resource-limit boundary.** Equal numeric limits do not imply equal work.
Full replay can exhaust a state or time budget that selective replay avoids;
bookkeeping can also make selective replay time out first. If either execution
cuts off, exact status equivalence is not claimed. A selective success concerns
the same verdict as sufficiently provisioned full replay under these premises.
The original operational deadline remains semantic and is never reset.

## 5. Implementation correspondence and remaining premises

Paths refer to the current source. These are enforcement points and review
obligations, not a mechanically checked Python refinement.

| Premise | Exact implementation points | Enforcement or limitation |
| --- | --- | --- |
| A1, evaluator identity | [`_implementation_fingerprint`, `_code_signature`, `_code_digest`](../backend/validation/requalification.py) and `_BranchCapture.changed_facts` | Compares source bytes, loaded function identities/code and representable module constants, plus exact reference class. It is not an authentication boundary against arbitrary same-process mutation or proof of closure/global-state completeness. |
| A2, reads | `_BranchCapture.__init__` installs `read`/`write`; `_BranchCapture.prove` | Records compiled attribute access and missing attributes, clears all three physical caches before capture, and discards dictionary access or compiled-attribute assignment. In-place nested mutation, direct `object.__getattribute__`, class-state reads and external state remain outside the supported recording discipline. |
| A2, value equality | `_freeze`, `_compiled_facts`, `_BranchCapture.changed_facts` | Compares whole typed attribute values, including added/deleted names and collection entries. Unsupported kinds disable reuse. Dictionary/set sorting abstracts iteration order and does not encode object aliasing. Their irrelevance to semantic evaluation is a premise to preserve in code review. |
| A3, baseline and ownership | `ModelRequalificationSession.__init__`, its `ready`/`verified` callbacks, `baseline_result` | Copies inputs and certificate, creates proofs only after successful local calls, and retains them only after successful whole-graph replay. The final callback checks for changes to compiled facts during capture. Returned baseline and candidate data do not expose proof objects. Private Python attributes remain accessible to trusted in-process code. |
| A4, reuse or fallback | `ModelRequalificationSession.requalify`, nested `ready` and `prove` | Reuses only when changed facts are known, dependencies are disjoint from changes and `proof.token == token`. Otherwise calls `_prove_node`. The fixed private graph provides node equality. No update replaces the original cache. |
| A5, global checks | [`_verify_strategy_certificate`](../backend/validation/certificates.py) | Always checks schema, bindings, source construction, merged tokens, reachability and terminal existence. Only the local evaluation call is replaceable. The public `verify_strategy_certificate` exposes no callback. |
| A5, excluded state | `_RUNTIME`, `_CACHES`; [`_RecoveryClosureReference.transition`](../backend/validation/recovery_closure.py) | Pure predicate caches may change work only. `_unsafe_effect` is reset at transition entry before semantic use. Other counters and diagnostic structures must remain nonsemantic. Adding a new use requires revisiting the premise. |
| A6, admission and limits | `_clock_anchor`, `requalify`, `_construct_reference`, `_verify_strategy_certificate` | Invalid baselines return `baseline_unverified`; changed anchors return `reanalysis_required`. Updated sources are freshly constructed. Work-limit exhaustion remains `unknown`. These wrapper statuses are not claims of equality to an unrestricted fresh query. |

Fingerprint equality uses SHA-256 and assumes no collision or malicious
same-process substitution. Typed freezing is a conservative representation of
supported value data, not a general observational equivalence for Python
objects. The theorem therefore remains conditional on the semantic access and
purity premises even though the current enforcement points are tested.

## 6. Assumption-focused validation

The [new guard tests](../backend/tests/test_branch_reuse_assumptions.py) exercise
full hidden-token mismatch, external alias isolation, incompatible graph merges,
unreachable nodes, changed reference class, unrepresentable facts, changed
control inputs, whole-collection mutation, added absent attributes, deleted
attributes, dictionary escape, compiled assignment and failed local evaluation.
They verify fresh fallback, discarded local evidence or refusal to commit the
baseline, as appropriate.

One deliberate defective evaluator bypasses attribute recording. The test
shows that a changed outcome then remains eligible despite a different fresh
result. This is an expected counterexample to omitting A2, not a claim that
the production guard can detect every violation of A2. General determinism,
purity and trace completeness cannot be validated by making the same guard
assert them. Arbitrary tampering with private cached results is likewise
outside A3 and outside the public API's trust boundary.

The [existing branch tests](../backend/tests/test_branch_requalification.py)
also cover implementation replacement, changed relevant delays/outcomes,
authority loss, missing/invalid input, corrupted baseline and clock refusal.
The [existing session tests](../backend/tests/test_requalification.py) cover
rejected caller-supplied cache arguments and baseline limit failures.

The 480 paired benchmark attempts, 30 three-way external updates and 7,196
local obligation comparisons remain finite supporting evidence. They do not
replace either proof above or discharge the general implementation premises.

On 5 November, the three suites below passed 62 tests, including 14 new
assumption tests. Adding `test_certificate_verifier.py` and
`test_external_recovery_model.py` passed 219 tests in the focused validation.
Production verifier source was unchanged. The earlier full backend result of
4,140 passed and 11 skipped remains historical; no new full-suite total is
inferred from this focused run.

```sh
.venv/bin/python -m pytest -q \
  backend/tests/test_branch_reuse_assumptions.py \
  backend/tests/test_branch_requalification.py \
  backend/tests/test_requalification.py
```

## 7. Separate deliverables

This note supplies an explicit mathematical local-substitution lemma and
finite-worklist theorem, their code correspondence, and tests of enforceable
boundaries. A machine-checked proof and complete source refinement are not
claimed. It supports historical gate 17 without completing it.

The next proof deliverable concerns containment/recovery composition and the
implementation's refinement of that model, including information, time,
authority and safety preservation at handoff. It must not be replaced by this
cache-equivalence theorem. Provider correspondence, actual restores and hosted
qualification remain independent evidence tracks and have no guaranteed
entirely offline or zero-cost completion route.
