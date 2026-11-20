# Dependency-based branch rechecking

The `branch_dependencies` mode rechecks a fixed selected policy in the supported
finite reference model. It can reuse the independent proof of a control node,
including the complete set of opposing successors or its validated terminal.
The earlier predicate mode caches individual physical-state calculations while
reconstructing the local proof at every node.

## What a cached proof covers

Let `M` be the model built from the supplied facts, `n` a node in the private
copy of the certificate, and `t` its incoming replay token. The token includes
the phase, elapsed ticks, remaining action budget, every possible hidden world,
pending effects, observation history, and current observation. The proof for
`(n, t)` checks the node against that token, establishes the safety and action
preconditions, and validates a terminal or reconstructs every opposing
successor. For a nonterminal node it checks that the certificate specifies
exactly the reconstructed observations and records each target with its full
successor token. Node IDs and visible observations alone cannot identify that
proof.

The session records the compiled model attributes read by the local proof.
The dependency unit is a whole typed attribute. Reading a collection of
policies, delays, or outcomes depends on the whole collection, including
which entries are absent. This can invalidate more nodes than a finer index
would. It avoids relying on a guessed correspondence between individual raw
input paths and the effects of authority, timing, or observation changes.
The baseline starts each recorded proof with empty physical predicate caches
so an earlier cache hit cannot conceal its dependencies. Only a successful
complete baseline replay can establish reusable proofs. A session owns those
proofs in memory and accepts no caller-supplied dependency manifest. The
tracer discards a local proof that accesses the whole instance dictionary or
assigns a compiled attribute, since ordinary attribute reads are insufficient
to describe those operations.

An update preserves the original clock anchor, rebinds the unchanged certificate
graph to the updated facts, and runs the full reference constructor on those
facts. The constructor checks the supported fragment even when an edit would
otherwise appear irrelevant to a saved proof. Reuse requires matching reference
class and implementation fingerprint, the same complete incoming token, and
unchanged values for every recorded model dependency. An update replays a
local proof when these checks give insufficient evidence for reuse. The
original baseline remains the source of cached proofs for each update.

## Conditional equivalence to full replay

The [dependency-reuse theorem](dependency-reuse-theorem.md) gives the explicit
premises, local substitution proof, coupled worklist proof, code correspondence
and assumption-focused tests. It distinguishes semantic verdict equality from
work counters and cutoff outcomes, and identifies completeness/purity premises
that the recorder cannot enforce by itself. The argument below is a summary.

Assume the reference implementation is fixed and deterministic for the
semantic inputs of each local proof. Assume its model reads are captured
completely, including dependencies controlling whether later reads occur,
and that runtime state excluded from comparison only affects work accounting
or is initialized within each proof. Physical caches used during fresh replay
must compute their normal pure predicate values for the current model. This
argument treats the verifier's state and wall-clock cutoffs as work limits.
The current reference replay uses ordinary instance attribute access and
does not dispatch on the exact runtime type of `self`, so it can run under
the temporary tracing subtype. Changes to those conventions require review.

For a reused proof, the same node and token give the same starting state. At
the first read of a semantic input, the captured dependency has the same value.
Inductively, equal prior values lead to the same control flow and the same
value at each subsequent read. This yields the same terminal or exact set of
observation-to-child-token pairs as a fresh proof. A node whose inputs differ
is evaluated by the original local replay routine, including the full successor
enumeration and branch comparison. For example, a newly possible failure from
a pending validation must be checked wherever that proof reads the validation
outcomes, even if the selected action is to wait.

The traversal starts at the freshly constructed root. Each local result feeds
the same successor worklist as full replay. Induction over that worklist shows
that each reachable node and incoming token is accounted for. The verifier
retains the check that two paths entering one node agree on the complete token,
the reachability check for all supplied nodes, and the requirement for a
validated terminal. It also retains certificate structure, binding, and limit
checks. Under the stated premises, a completed selective verification has the
same acceptance condition as full replay with sufficient work budget. Either
method may report a work-limit `unknown` at a budget where the other completes.

The traversal still accounts for the selected graph and its edges, and the
updated source is still validated in full. Reuse saves local proof computation,
so speed depends on the relative cost of reconstruction, proof lookups, input
validation, and processing the certificate. Baseline preparation incurs the
cost of complete replay plus dependency recording. Treat preparation and warm
updates separately in timing comparisons.

The result is a conditional argument about the current implementation. A
mechanically checked refinement from the source input and transition semantics,
a proof of trace completeness for future reference code, and provider behavior
remain separate obligations. The standard offline verifier can independently
replay the rebound certificate against the updated facts.

## Finite local-obligation audit

The audit read the actual cached proofs from verified branch sessions and
compared every locally eligible proof against fresh computation under the
revised model and the exact baseline incoming token. It cleared physical
predicate caches between comparisons. It checked the terminal result and the
entire mapping from branch targets to incoming tokens, including hidden worlds,
pending effects, and history. It also checked locally eligible proofs beyond
the point where a full replay rejected a certificate. That matters because an
earlier failure can conceal an incorrect cached result elsewhere in the graph.

The 12 baseline policies retained 1,679 node proofs. Across the 96 frozen rows
and 36 targeted cases that add a restore or validation failure or remove the
restore completion delay, all 7,196 locally eligible comparisons agreed.
The source checker refused missing encryption relationships and malformed
policy evidence. Every damaged baseline certificate was rejected.

Two negative controls showed where weaker reuse checks can fail. Removing the
`validation_outcomes` dependency from a wait node would have permitted a stale
proof despite a newly possible failing completion. Substituting another
incoming belief with the same visible observation and control metadata made the
selected action unavailable in a possible world. These checks exercise the
dependency and token premises on the retained finite cases. Both comparisons
use the same reference transition semantics as complete replay.

```sh
.venv/bin/python scripts/audit_branch_dependencies.py \
  --manifest artifacts/validation/branch-recheck-case-manifest-20261104.json \
  --baseline-report artifacts/validation/branch-recheck-benchmark-20261104.json \
  --output artifacts/validation/branch-dependency-audit-new.json
```

[Retained audit results](../artifacts/validation/branch-dependency-audit-20261104.json)

## Comparison with prior work

| Approach | Reuse unit and comparison |
| --- | --- |
| Incremental model checking, Sokolsky and Smolka (CAV 1994) | MCI accepts inserted or deleted transitions of an explicit labeled transition system and updates a modal μ-calculus fixed point. Here a changed inventory or timing fact comes before any explicit transition change. The checker establishes whether each selected-policy node still has exactly the required opposing successors. [Institutional record and abstract](https://researchconnect.suny.edu/en/publications/incremental-model-checking-in-the-modal-mu-calculus/) |
| Incremental state-space exploration, Lauterburg et al. (ICSE 2008) | The checker saves an exploration graph and skips reexecuting transitions judged reusable after code edits. It distinguishes cache hit rates from the cost of lookups and transition execution. Here the policy is fixed, and the reuse test compares the full incoming belief and the model facts read by each verified local obligation. [Author paper](https://mir.cs.uiuc.edu/marinov/publications/LauterburgETAL08IncrementalChecking.pdf) |
| Adapton, Hammer et al. (PLDI 2014) | Its general incremental semantics tracks reads and demand, with a from-scratch consistency argument. Here the reuse unit is a verified local obligation, and the root requires accounting for every adversarial branch. [Author paper, sections 3–4](https://matthewhammer.org/adapton/adapton-pldi2014.pdf) |
| UpProver, Asadi et al. (Formal Methods in System Design 2023) | UpProver uses SMT to validate and repair bounded over-approximating summaries of functions after program changes. The branch checker instead reuses exact numeric belief successors and terminal results for the same fixed policy under equal dependencies. [Open-access paper, sections 4–5](https://pmc.ncbi.nlm.nih.gov/articles/PMC10564826/) |
| PANACEA | The paper evaluates timed attack-defense games with an expected response cost objective. The local reproduction translated six supplied timed and untimed models. A matched solver comparison needs the same authority, opposing outcomes, observations, recovery condition, and deadline. [Paper](https://doi.org/10.1016/j.cose.2026.104834), [local artifact report](closest-work-artifact-20261023.md) |

These works establish prior approaches to incremental computation,
incremental verification, and timed adversarial models. This comparison
describes the different proof obligations. The matched local empirical
comparison is the same policy and revised facts checked with and without
branch proof reuse. The [matched PRISM experiment](external-recovery-prism-20261104.md)
now adds 42 agreeing external verdicts and 30 agreeing selective update checks
for a fixed recovery controller with bounded delays and opposing outcomes.
Its independent graph is constructed from scenario parameters and observation
histories, without importing verifier transitions or reading a certificate.
Active attackers, stale observations and shared dependencies remain outside
that comparison. Broader external validation and general formal refinement
remain open.
