# Source validation and selected-policy state correspondence

7 November 2026. The previous complete-policy experiment compared verdicts
using a fixture-supplied reference specification. This follow-up independently
decodes the source documents and compares every selected production belief
with the independent interpreter's reconstructed belief.

All **338/338 selected beliefs** agree across the same eight policies:
60 containment nodes and 278 recovery nodes, with 430 committed-world
memberships in total. Of these nodes, 28 contain pending events and 60 contain
multiple current frames behind the same observation. These counts describe
the eight existing cases; they are not additional independent workloads.
All **1,453 focused tests pass**, including 67 new tests. Production code,
the prior semantic kernel and previous frozen reports are unchanged.

## Independent, closed source grammar

[policy_source.py](../backend/validation/policy_source.py) imports only JSON
support and the independent `Spec` type. It does not import the fixture builder,
production authorization code or an earlier reference. `decode` first extracts
identities, actual encryption edges, initial held sessions, delay/lag and declared
restore outcomes. It then constructs the entire expected document from an
explicit grammar and requires exact JSON equality, modulo ordering of the
resource, principal and relationship collections.

The comparison includes every supplied field. Extra keys, unknown policy
conditions, permissions boundaries, incomplete coverage, missing polling,
unsupported outcome declarations and undeclared mutable facts are refused.
Duplicate identities and relationships cannot disappear through set/dictionary
conversion. JSON comparison distinguishes boolean evidence from integer one.
Unknown input is `UnsupportedSource`, never an inferred permission or default
successful outcome. Source objects are not modified.

The grammar admits the previously documented two-attacker-role, two-backup
family. Identity names can change consistently; they are not a hash allowlist.
It also admits a physical key unused by the backups, allowing the earlier
shared-key omission control to be mapped correctly. Key state, policy
documents, key grants, trusted service execution, backup age, destination
conditions, validation requirements, budgets and observation credentials are
otherwise explicitly fixed. Delays are uniformly `[0,0]` or `[0,1]`, lag is
zero or one, and restore outcomes are either completed-only or completed/failed.
Even irrelevant descriptive strings and dates currently have fixed spellings.
This deliberate restriction is a research input grammar, not a general-purpose
AWS inventory importer or IAM evaluator.

For the five prior omission controls, the independently decoded specification
equals the actual source specification and differs from the weakened one.
Twenty-seven boundary mutations are refused, covering authority, trust, grants,
evidence, physical dependencies, backup age, recovery requirements, budgets,
delays, sessions, observations and unknown context fields. The decoder is called
before production analysis in `audit` and again before state comparison.
The old kernel API still accepts an explicit `Spec`; this work does not silently
change that API or its earlier trust boundary.

**Scoped source argument.** For a document accepted by `decode`, full-document
equality establishes that it is an instance of the declared grammar. Every
variable fact affecting the kernel is carried into `Spec`: physical key IDs,
backup-to-key slots, role identities, held-session bits, delay/lag and outcomes.
Remaining semantic facts equal the stated fixed premises. Therefore a change
outside those premises is either represented in the decoded specification or
rejected. This is a structural argument about this grammar. Correct interpretation
of the fixed authorization/restore premises and correctness of the decoder's
Python implementation still require review and evidence; it is not a general
proof of AWS policy semantics.

## Observation of real solver states

[policy_correspondence.py](../backend/validation/policy_correspondence.py) uses
Python's per-thread profiling hook to record immutable arguments actually passed
to containment `solve` and `RecoveryGame.solve` during production synthesis.
It does not replace transitions, candidates, delivery or search. The callback
uses the production node identifiers to associate tokens with certificate nodes,
and refuses an identity collision with different tokens. Only selected nodes
are retained after synthesis. The profiler is restored even after an exception;
an existing profiler causes refusal rather than replacement. Instrumentation
affects runtime, so this experiment is not a performance measurement.

The adapter reads the raw production objects, not the certificate's claimed
states. It maps key states, held/denied authority, job/validation state, histories,
observations, budgets and phase into the reference representation. It explicitly
refuses extra mutable state, unfamiliar key values, extra held authority and
changed recovery actors. Pending event operation, target, actor and expected
key-state precondition must match the fragment. Issuer authorization is fixed
by the validated source; already accepted requests remain committed.

At tick `t`, a still-pending interval `[e,l]` expands into the hidden choices

```text
{ committed delivery d | max(t+1,e) <= d <= l }
```

An empty choice is a mapping error. The Cartesian product supplies all joint
commitments. Frames and full retained histories remain attached to each world.
The production attack counter is mapped exactly in containment and to zero
only after the safe handoff, matching the kernel's phase quotient. Observation
timestamps remain unchanged; a stale observation never replaces current state.

Independently, the unchanged kernel checks the full certificate and reconstructs
each belief from its own root and transition rules. At every selected node the
audit compares these complete tokens:

```text
kernel token = concretization of captured production token
```

This includes equality of the complete set of committed worlds and their
histories, not just cardinality, visible fields or a digest. Every selected node
must be present; extra/missing capture entries cannot qualify. Revisited graph
nodes must have identical reconstructed incoming tokens. The retained report
contains both full mapped tokens at each node so differences are reviewable.

Together with the earlier exact observation-branch checks, this supplies direct
evidence for the initial-state and selected successor-state premises of the
[conditional policy-lifting argument](full-policy-refinement-20261107.md).
It does not exhaust all reachable states, all alternative actions considered
by synthesis, or every intermediate microstep inside an immediate effect chain.
Those are distinct from the selected observation nodes measured here.

## Counterexamples, reproducibility and limits

Five deliberately faulty projections are detected on the distinct-key,
retained-child, delayed/stale case:

| Fault injected into the comparison adapter | Mismatching nodes |
| --- | ---: |
| Reset the remaining response budget | 90 |
| Erase the retained child session from current state | 91 |
| Discard all but the newest history frame | 90 |
| Drop pending delivery commitments | 8 |
| Treat every current physical key as enabled | 25 |

These controls corrupt the adapter deliberately and establish that the equality
check notices the corresponding lost information. They are not newly discovered
production defects and do not independently prove the adapter complete.
The report retains the first differing pair for each control. Additional tests
exercise input collection reordering, consistent identity renaming, malformed
documents, duplicate facts, unmapped production fields and profiler cleanup.

The [frozen manifest](../artifacts/validation/policy-correspondence-cases-20261107.json)
has digest `674e54bb7e9359d6005db7b1e7ba83ef2cff72ed8d67d0037597a9c323e9a881`.
The [retained report](../artifacts/validation/policy-correspondence-20261107.json)
contains certificates, all expected/actual mapped states, source digests,
counterexamples, refusal results and source-code fingerprints. Source inputs
are reproducible from the frozen generator and are retained in the prior
[full-policy experiment](../artifacts/validation/policy-refinement-final-20261107/report.json).
The renamed-identity regression is additional test coverage, not part of the
338-node frozen denominator. These remain development fixtures, not held-out
research workloads.

```sh
.venv/bin/python scripts/validate_policy_correspondence.py \
  --manifest artifacts/validation/policy-correspondence-cases-20261107.json \
  --output artifacts/validation/policy-correspondence-new.json

.venv/bin/python -m pytest -q \
  backend/tests/test_policy_correspondence.py \
  backend/tests/test_policy_refinement.py \
  backend/tests/test_delivery_refinement.py \
  backend/tests/test_common_recovery.py \
  backend/tests/test_composition_contract.py \
  backend/tests/test_joint_recovery_edges.py \
  backend/tests/test_external_recovery_model.py \
  backend/tests/test_certificate_authority.py \
  backend/tests/test_certificate_shared_keys.py \
  backend/tests/test_certificate_delayed_validation.py
```

The previous full-backend result remains 4,427 passed with 11 optional PostgreSQL
checks skipped. No new full-suite total is inferred. This follow-up narrows the
trusted input-mapping gap for one closed grammar and strengthens selected-state
correspondence evidence. It does not prove general refinement, dynamic policy/
trust composition, provider behavior, novelty or representative capacity.
**Gate 17 remains open; the original workflow remains 12/18.**
