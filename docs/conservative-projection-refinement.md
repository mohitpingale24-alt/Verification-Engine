# Conservative projection closure and key-transition refinement

5 November 2026. This deliverable discharges the conservative projection
closure argument for the current declared key-repair and attacker-operation
library under the assumptions below. It also defines and checks a finite
implementation-to-numeric transition mapping. It does not prove refinement of
the entire application, parser, timed belief game or AWS.

## 1. Two mappings with different purposes

The conservative projection is an upper bound on **attacker action
availability**. It is not a substitute state in which to execute recovery.
Enabling a disabled key in the projection can make restoration appear possible
without paying for an actual repair. Consequently, the projection must not be
used as a recovery transition model or as evidence that a deadline is met.

For concrete `State s`, write

```text
s = (k, F)
F = (deleted, unlocked, denied_roles, denied_keys,
     attacker_roles, changed_trust, removed_boundaries)
```

`k` maps canonical physical key IDs to known states Enabled, Disabled,
PendingDeletion or Deleted. Shared backup dependencies point to one physical
key entry. `F` includes held attacker roles independently of their source role.

The projection `P` keeps `F` and key identities unchanged, replacing Disabled
and PendingDeletion with Enabled. Enabled and Deleted remain unchanged.
Unknown key state is outside this projection theorem. The separate all-held-
roles-denied case is discussed in section 5.

For exact transition correspondence, a different mapping `beta` replaces each
physical key ID with a fixed unique slot and its state with

| Concrete state | Numeric value |
| --- | --- |
| Enabled | 0 |
| Disabled | 1 |
| PendingDeletion | 2 |
| Deleted | 3 |

`beta` retains `F` without information loss. A fixed map from each backup ID to
its physical key slots preserves sharing. Recovery frame fields, actors, pending
effects and histories can be carried alongside `beta` unchanged for the local
key-effect result below. This exact encoding is distinct from the lossy upper
projection `P`.

## 2. Assumptions and repair region

Fix inventory, contract, principal identities, role/key policies, request
contexts, lock metadata and the finite attacker library for the duration of
recovery. Authorization must be deterministic over these facts and `F`.
Physical key availability is checked separately from permission. There are no
external writers, time-varying request contexts, initial attacker requests,
key-destruction timers or recovery operations that rewrite `F`.

Available recovery credentials and job/validation status can change. They are
not additional held attacker roles, and the attacker action evaluator does not
read them. Declared trusted actors are not compromised. Source and session
coverage must be sufficient to establish that modeled held roles and actions
cover the claimed finite scenario. Unknown authorization never establishes a
known absence of attack.

Define `R(s)` by preserving `F` and taking the product of these per-key sets

| Key state at handoff | Allowed states in `R(s)` |
| --- | --- |
| Enabled | Enabled |
| Disabled | Disabled, Enabled |
| PendingDeletion | PendingDeletion, Disabled, Enabled |
| Deleted | Deleted |

This region over-approximates recovery because it includes repairs that might
not be authorized or selected. That is safe for proving absence of attacks.
It is not a claim that every state in the region is operationally reachable.

**Lemma 1, region closure.** Every physical state reached by the declared
recovery effects from `s` belongs to `R(s)`, and for every `r` in `R(s)`,
`P(r) = P(s)`.

**Proof.** Initially `s` belongs to its region. A valid CancelKeyDeletion effect
changes PendingDeletion to Disabled. A valid EnableKey effect changes Disabled
to Enabled. A delayed effect whose expected state no longer matches leaves
the physical state unchanged. Each case stays in the corresponding row of the
table. AssumeRole changes available recovery actors only; restore and validation
effects change job state only. They leave `k` and `F` unchanged. Induction over
each effect, including immediate cascades, establishes closure. Each possible
member of a repairable key's row projects to Enabled; Deleted remains Deleted.
Thus the projection is constant throughout the region. QED.

## 3. Attack availability coverage

Let `A(s)` be the set of authorized, service-executable attacker request labels
returned by the declared library, without applying the attack exploration
counter. A label retains actor, operation, target and request context. It does
not equate concrete successor states.

**Lemma 2, authorization invariance.** For fixed source facts and equal `F`,
the authorization decisions used by an attack label are unchanged by the
physical key-state projection.

**Proof.** `Model.policy_state` consists of role denies, key-policy denies,
trust changes and removed boundaries. `Model.authorizer` constructs its
policy view from exactly those fields and the fixed inventory. `Model.context`
merges the fixed principal context with the operation's fixed extra context.
`authorize` and `assume` therefore see the same policy view, identity, target
and context at `r` and `P(s)`. The PutKeyPolicy safety check additionally applies
the same trial key-policy-deny field in both states. Under deterministic
authorization, those decisions agree as well. QED.

**Lemma 3, service-guard coverage.** For every `r` in `R(s)`,
`A(r)` is a subset of `A(P(s))`.

**Proof by cases over the current `Model.attacks` library.** Lemma 2 preserves
the permission decisions. The remaining guards are as follows.

| Attack family | Guard affected by physical key state | Why the projected state covers it |
| --- | --- | --- |
| DisableKey | Target is Enabled | An enabled member of a repair region projects to Enabled. |
| ScheduleKeyDeletion | Target is Enabled or Disabled | Either value projects to Enabled, which satisfies the same guard. The seven-day request context stays fixed. |
| PutKeyPolicy, both safety-check forms | None in this library | Key existence/type, existing recovery deny, document and trial authorization facts are fixed. |
| DeleteRecoveryPoint / DeleteSnapshot | None | Backup identity/deletion, vault association and lock state are fixed. |
| DeleteBackupVaultLockConfiguration | None | Lock mode and removed-lock set are fixed. |
| AssumeRole | None | Held-role set, role identities, trust and permission facts are fixed. |
| PutRolePolicy on a protected role | None | Protected identities and effective role-deny set are fixed. |
| UpdateAssumeRolePolicy | None | Role identities and changed-trust set are fixed. |
| DeleteRolePermissionsBoundary | None | Boundary presence and removed-boundary set are fixed. |

The current library has no other attacker request template. Each enabled label
at `r` therefore has the same authorization and a satisfied service guard at
`P(s)`. QED. Adding an operation or a context dependent on physical key state
requires redoing this case analysis.

**Theorem 4, conservative projection closure.** If source/authority coverage is
known, every key at the handoff is in the four-state domain, and `A(P(s))` is
empty, then every recovery-reachable state has no supported executable attacker
request.

**Proof.** Lemma 1 places each reachable state in `R(s)`. Lemma 3 makes its
attack-label set a subset of the empty projected set. This establishes `Q`
independently of the attack budget. Apply the attacker-stuttering lemma from
the [composition theorem](containment-recovery-composition-theorem.md) under
its scheduling and initial-operation exclusions. QED.

The implementation also checks current-state absence. It is a conservative
additional check and does not weaken this theorem. This result establishes
attack-availability closure, not a bisimulation for all attack successors or
all repair choices.

## 4. Local transition correspondence

Define the independent numeric physical transitions

```text
Disable:  0 -> 1, otherwise unavailable
Schedule: 0 -> 2 or 1 -> 2, otherwise unavailable
Cancel:   2 -> 1, otherwise an already accepted mismatched effect is a no-op
Enable:   1 -> 0, otherwise an already accepted mismatched effect is a no-op
```

Unchanged key slots and `F` are preserved. Disable and Schedule additionally
require the fixed declared permission bit for a held, undenied actor and the
declared target scope. Cancellation and enabling here describe **delivery of
an accepted event** with its valid expected state. They do not bypass the
separate authorization and candidate checks required to submit that event.

**Theorem 5, key-effect correspondence.** For an admitted key request or
accepted repair event in this fragment, mapping an implementation successor
through `beta` equals taking the corresponding numeric transition from
`beta(s)`. All other concrete state fields and recovery-world fields are
preserved by these local key effects.

**Proof.** `Model.attacks` uses the Enabled guard for Disable and the
Enabled/Disabled guard for Schedule, then calls `State.key_update` with the
specified result. The unique physical ID selects exactly the corresponding
numeric slot. `RecoveryGame._effect` first compares the actual key state with
the event's recorded expected state. On equality it writes Disabled for Cancel
or Enabled for Enable; otherwise it retains the original state. Its nested
`replace` changes only the frame's physical state. These are exactly the four
numeric cases. `State.key_update` retains every other state field. QED.

This is a local source-level correspondence proof. It does not prove that
arbitrary submitted policies grant the intended permission, that every
candidate is generated, or that every scheduler and observation branch matches
the complete numeric joint reference. Those broader refinement obligations
remain separate.

## 5. Counterexample found and corrected

The audit constructed two alternatives: a known usable first key and an unused
second key with state Unknown. The attacker was permitted to disable the
second key, and had not been effectively denied. The pointwise recovery guard
could use the first alternative. Previously, conservative handoff observed no
executable attack at the unknown key and left it unchanged in its projection.
It could report `winning_within_model` despite the unresolved state.

That result did not satisfy the four-state premise. A possible Enabled
interpretation of the unknown key admits DisableKey. The implementation now
keeps this conservative handoff unknown and can continue searching for a
response that establishes containment. A regression verifies that an available
effective deny can make the later handoff valid while an unavailable deny leaves
the result unknown.

The check is in `synthesize_timed_containment.solve`, inside the branch where
not every held attacker role is denied. If all held roles are effectively
denied, absence of supported requests follows from those denies regardless
of physical key state; the projection theorem is not needed for that branch.
Recovery feasibility still needs its own supported alternative. Provider flags
remain false. No treatment of unknown provider behavior as safe is introduced.

## 6. Reproducible finite evaluation

The [independent numeric kernel](../backend/validation/projection_kernel.py)
imports no engine or policy parser. Permission bits and target scope come from
the generated case definition. The
[comparison runner](../scripts/validate_projection_refinement.py) builds matching
AWS-shaped fixtures and compares labeled key successors and accepted repair
effects. It separately checks all generated attacker labels for projection
coverage using the application evaluator on both sides. That latter check is
an implementation invariant audit, not an independent oracle for every attack.

The final frozen matrix covers shared/distinct physical keys, two held-role
patterns, all four effective-deny masks, eight key permission/target profiles
with complementary child grants, and presence/absence of other mutation
authority. All 256 configurations passed.

| Check | Final result |
| --- | --- |
| Concrete key configurations mapped | 2,560, all key-transition sets agree |
| Mapped key attack edges | 1,008 |
| Repair-region/projection pairs | 7,168, no omitted attack label |
| Pairs whose projected attack set is empty | 3,296 |
| Cancel/Enable effect comparisons | 9,216, all agree |
| Unknown authority cases in the corrected matrix | 0 |

These counts measure different checks and must not be added into a single
accuracy denominator. Distinct backup identities share one physical slot in
the shared topology. The kernel does not independently parse arbitrary IAM
conditions or model every non-key operation.

[Frozen supported cases](../artifacts/validation/projection-refinement-supported-cases-20261105.json)
have digest `ec14801bfa55cda91cdea8d9b566339cebaf29710046b13b480c3edf5ca307ea`.
The [final report](../artifacts/validation/projection-refinement-final-20261105.json)
retains configuration inputs/hashes, state labels, transition hashes, counts
and implementation source hashes, including the handoff correction.

The [first run](../artifacts/validation/projection-refinement-20261105.json) is
retained as failed. Thirty-two fixture configurations, representing 320 states,
had direct trust without an identity AssumeRole grant and were correctly
reported unsupported by the application. They produced no key-transition or
closure mismatch. The corrected manifest explicitly removes that trust where
acquisition is disabled, while still permitting previously held sessions.
The [pilot runner](../artifacts/validation/projection-refinement-pilot-runner-20261105.py)
preserves its original source. The corrected matrix is a development
verification experiment, not an untouched held-out benchmark. A separate test
retains the unsupported-trust refusal. The successful pre-fix run is also
retained; the final report was rerun after the actual handoff correction.

```sh
.venv/bin/python scripts/validate_projection_refinement.py \
  --manifest artifacts/validation/projection-refinement-supported-cases-20261105.json \
  --output artifacts/validation/projection-refinement-new.json
```

Use a new output path. The runner refuses changes to the frozen manifest and
will not overwrite retained evidence.

## 7. Remaining refinement boundary

The [new tests](../backend/tests/test_projection_refinement.py) cover the full
finite matrix, the unknown-key correction, unsupported trust, physical sharing,
repair-region closure, and the cancellation intermediate-state counterexample.
They also show why projected restore executability must not replace actual
repair execution.

The full backend suite passed **4,427 tests** on 5 November, with 11 optional
PostgreSQL checks skipped because no disposable PostgreSQL database was
configured. The command was `.venv/bin/python -m pytest -q backend/tests`.
The new file contributes 263 tests, including its 256-case parameter matrix.
Frontend code was unchanged.

This closes the stated projection-closure proof premise for the fixed known-
state repair library and gives an exact local key-transition correspondence.
The full composition obligations still include initial evidence/representation,
arbitrary authorization semantics, uniform action generation, complete timed
effect and observation enumeration, goal refinement and policy evidence.
Other operations and supported combinations need their own correspondence
arguments and independent checks. The closest-work novelty assessment and
provider validation are also unfinished. Historical gate 17 remains open and
the combined workflow count remains 12 of 18.
