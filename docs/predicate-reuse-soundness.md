# Conditional argument for physical-predicate reuse

This argument concerns the current closed reference fragment and same-process
cache, not a general proof-update algorithm or cloud semantics.

## Claim and assumptions

Let P be one of repairable, safe, or durable_containment, M the compiled model,
and f its normalized physical-frame cache key. Reusing P(M,f) is valid if its
complete semantic dependencies and implementation are unchanged. The session
must have obtained that value during successful independent baseline replay;
caller-provided cache entries or verified flags do not satisfy this assumption.

The implementation assumes its reference routines behave deterministically for
the supplied model and frame. Resource limits can prevent an answer, but cannot
make an unfinished predicate a valid cached answer. Arbitrary modification of
private in-process state is outside the trust boundary.

## Dependency argument

The complete mode retains all compiled attributes except explicitly enumerated
runtime caches, counters, scratch state and the wall-clock work deadline. The
selective mode additionally excludes only containment_delays, recovery_delays,
restore_outcomes and validation_outcomes. Current repair search consults
physical state, authority, resource relationships, restore prerequisites and the
response-action budget; it does not enumerate timed effects or job outcomes.
Safety enumerates executable attacker actions from physical state. Durable
containment additionally projects repairable keys to enabled states. These
calculations do not consult the four excluded transition tables.

The tables are still used by transition/effect enumeration during every updated
policy replay. Thus a new failure outcome cannot be hidden merely because a
physical predicate was reused. Changed policy, trust, role, resource, observation
configuration, frame type or repair budget remains a dependency and invalidates
reuse. Unknown/new compiled attributes are included; unrepresentable values
disable reuse. Clock-origin and window changes require reanalysis separately.

## Replay argument

For matching dependencies, each reused predicate answer equals recomputation
under the deterministic predicate assumption. Replacing only those calls leaves
the updated replay's selected-action executability checks, successor generation,
observation grouping, branch equality, reachability and terminal checks intact.
Therefore a completed cached replay has the same semantic acceptance conditions
as a completed uncached replay. Different work expenditure may cause different
resource-limit outcomes; this argument does not equate timeout behavior.

Successful baseline replay is necessary but not sufficient: updated inputs are
validated through full reference construction before cache seeding. A new input
hash only binds the candidate document and never transfers a verified verdict.

## Evidence and limits

Unit tests exercise authority drift, outcome/delay changes, malformed inputs,
clock changes, modified code, damaged certificates and caller mutation. Fixed
comparisons retain both methods' verdicts and independently replay emitted
candidates. These finite checks support the argument; they are not a mechanically
checked proof of every dependency. Future reference changes require renewed
source review and regression evaluation. Source fingerprints detect changes
within sessions but cannot establish that a future release's exclusion list is
semantically correct.

The method still replays every graph branch. It does not establish incremental
proof-node reuse, a speed advantage, external provider correspondence or novelty.

## Executed dependency-access checks

Five structural families are instantiated through the actual independent
reference constructor. Tests instrument attribute access to fail immediately if
repairable, safe or durable_containment reads any excluded transition table.
Each family is checked with all keys in each of the four modeled states. These
20 physical configurations exercise the three predicates while the guard is
active. Two additional tests demonstrate invalidation for a newly introduced
compiled field and safe full-replay fallback for an unrepresentable field.
The focused predicate/session/evaluation suite passes 67 tests. This finite
instrumentation is a regression guard, not exhaustive dependency proof.
