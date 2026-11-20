# Finite timed-transition refinement — 23 October 2026

The local checker compares every reachable action in 79 complete generated cases:
499 production states, 284 action choices, and 79 agreeing case graphs. Four
explicit unknown/refusal cases are excluded and remain covered by the existing
verdict validator. This is executable evidence for a closed fragment, not a
proof for arbitrary inventories, AWS, or the combined recovery game.

## State relation

A production token is `(elapsed, responses, belief, observation)`. Each world
contains an immutable physical state, accepted pending effects, remaining attacker
actions, and a bounded physical history. The independent token is
`(elapsed, set of numeric worlds)`.

The abstraction in `scripts/validate_timed_refinement.py` maps:

| Production component | Independent component |
| --- | --- |
| Key service state | Enabled=0, Disabled=1, PendingDeletion=2, Deleted=3 |
| Backup identifier in deleted set | Deleted bit |
| Initially unlocked vault or explicit unlock | Unlocked bit |
| Denied attacker/responder/restore identity | Three-bit identity mask |
| Remaining response budget | Copied into every numeric world |
| Pending effect absolute times | Age=elapsed-issued, minimum=earliest-issued, maximum=latest-issued |
| Pending expected key state | Corresponding numeric key state, or -1 for role denial |
| Retained physical history | Timestamped numeric history ending at elapsed |
| Current observation label | Quotiented out after observation grouping |

The fragment has one initially enabled key, one EBS backup, one initially held
attacker identity, no mutable trust/boundary/lock transitions, and at most one
supported attacker operation kind. Omitted authority fields cannot change under
these inputs. The reference constructor rejects unsupported authority.

Dropping the current observation label does not combine distinct beliefs. The
production kernel groups worlds by timestamp and observed fields first; the
checker compares the resulting set of beliefs. Different observation labels that
produce identical beliefs have identical future action availability and physical
successors in this containment fragment. Neither kernel uses the current label
to enable an action. Historical states and timestamps remain in each world.

## Checked obligations

For each generated initial state and every reachable, nonterminal, safe state:

1. The abstract initial state equals the independent initial state.
2. Pointwise recovery and terminal-containment predicates agree.
3. Available common actions, including wait, agree exactly.
4. An action has an invariant-breaking environment branch in production if and
   only if the independent transition has such a branch.
5. For actions without such a branch, the complete sets of abstract successor
   beliefs agree. This includes stale observations, delayed effects, remaining
   budgets, pending operations and history.
6. No compared production transition is unresolved.

Both systems use an absorbing losing-action interpretation. One unsafe environment
branch defeats a responder action. Production short-circuits such an action;
therefore the checker compares its loss flag and does not require production to
retain otherwise-safe sibling branches that cannot make that action winning.
The checker explores all actions of nonterminal states, including actions not
selected by the production strategy search.

The production functions are captured by a temporary Python profiling hook at
entry to the nested solver, before search. Their transition code is unchanged.
The previous profiling hook is restored in a `finally` block. The independent
numeric implementation imports no production engine. The harness necessarily
imports both implementations and performs the state mapping.

## Why these obligations preserve the finite verdict

For these finite graphs, let `Win(s)` be true at a safe contained terminal, false
at an unsafe state or unresolved containment at the horizon, and otherwise true
exactly when some available action has no losing environment branch and all its
successor beliefs are winning. Elapsed time increases by one on every edge.

At the horizon the checked predicates give identical values. Assuming equal
values at the next tick, equality of available actions, losing flags and successor
belief sets gives equal values at the current tick by the same existential-action,
universal-successor recurrence. Backward induction reaches the initial states.
Duplicating an observation label with an identical belief does not alter a
universal quantification. Discarding safe siblings of an already-losing action
does not alter the existential choice of winning actions.

This argument is conditional on the checked relation and fragment assumptions.
The executable enumeration establishes those obligations only for the retained
79 generated cases, not for every possible instance of that fragment. Independent
final-verdict comparison remains a separate check on search behavior.

## Reproduction and negative controls

Run from the repository root:

```sh
.venv/bin/python scripts/validate_timed_refinement.py --output artifacts/validation/timed-refinement-20261023.json
.venv/bin/python -m pytest backend/tests/test_timed_refinement.py -q
```

Four regression tests pass. Three deliberately corrupt evidence: removing
successor branches, inventing a losing branch, and removing available actions.
All are rejected. The positive test also checks profiling-hook restoration.
The report fingerprints the engine, references and checker before and after the
run; input hashes bind cases to the deterministic generator.

## Remaining proof boundary

This result does not establish arbitrary policy-parser refinement, general
trust/boundary updates, common-recovery handoff refinement, strategy-certificate
completeness for every input, real provider timing, application restore success,
or a general mechanized proof. Separate authority and composition experiments
remain complementary evidence, not a theorem connecting all fragments.
