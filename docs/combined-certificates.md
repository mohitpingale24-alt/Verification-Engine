# Certificates with shared keys and acquired attacker roles

Implemented 17 October 2026 in certificate verifier **1.4.0**. Selected-policy
replay now combines a shared physical KMS dependency with independently held,
hidden or chained attacker role sessions. Analysis engine **1.5.0**, certificate
schema, API routes and dashboard behavior are unchanged.

## What is checked together

Two backups can depend on one physical key while the attacker holds several
roles. Denying the original compromised role preserves the other held sessions;
repairing the shared key affects both backup paths. A policy must account for
both facts throughout containment and recovery.

The reference keeps one numeric state slot per physical key and a separate
deletion bit for each backup. Key attacks and repairs enumerate physical keys.
Backup deletion separately enumerates backup alternatives. Consequently a
deleted shared key defeats both alternatives, while deleting the first backup
can leave the second usable. Tests retain a branch that actually chooses the
second backup after observing deletion of the first, and the converse branch.

Held attacker roles use a numeric bit mask. An effective denial changes that
role's authority without clearing the held bit. Denying a source role does not
revoke a session it already obtained. Caller permissions and direct target
trust govern further acquisition, including a chain through another held role.
Hidden observations never reveal a session merely because the model tracks it.

The checker replays the supplied selected policy without synthesis or a call to
`solve`. It reconstructs each observation-consistent belief, requires one common
executable action and checks every opposing successor. Invented observations,
missing branches or reused nodes with incompatible beliefs fail verification.
Completion-only validation observations remain `not_started` until an outcome
arrives; pending events still block another validation request. Declared failures,
stale observations, pending effects, response budgets and absolute deadlines
remain part of the replay.

## Composition and source validation

The combined class composes the existing independent authority, shared-key and
recovery-closure references with the certificate validation-event adapter. Its
cooperative constructor order preserves the following checks:

1. Validate every original principal, identity document, trust policy, coverage
   declaration and initial held-role list before any structural projection.
2. Pass the established authority projection through the shared-key validator.
   Validate each workload/key/vault/backup slice and require their union to equal
   all original resources and relationships. An unreferenced key or ambiguous
   encryption edge cannot disappear during this step.
3. Restore the original roles, policies, trusts and held frame after resource
   construction. Both backups map to the same physical key slot; no key alias or
   independent repair path is invented.

The established shared/helper validator is tried first for an explicit shared
topology. Only `UnsupportedFragment` permits trying the complete combined
validator against the unchanged originals. Both attempts share the remaining
local deadline. A timeout never triggers another attempt, and a partially
validated projection never establishes success.

This reference imports no production transition, permission evaluator or
synthesis routine. It extends the existing independent numeric model; it is
not a second independently implemented transition system. The nine production
engine files and five earlier reference files remain unchanged by this
extension. Source continuity and final verification belong in the
[build record](../artifacts/validation/combined-certificates-build-20261017.json).

## Safety objectives and limits

Both recovery containment objectives remain available. `conservative` checks
containment with every modeled repairable key enabled. `strategy_specific`
checks the actual state at handoff and each selected recovery effect prefix.
Neither treats a spent attacker exploration counter as containment: safety
still checks supported executable attacker actions when that counter is zero.

An actual held recovery or Backup service role violates the protected-authority
assumption. Any such possible branch is unsupported and cannot be pruned to
make the remaining policy verify. Unresolved direct trust without caller
authority is also unsupported when the policy depends on that route being
closed. An immediate effective denial may close acquisition before an attacker
turn; delayed denial cannot retroactively remove an acquired session.

The combined fragment has two same-account EBS backup alternatives sharing one
physical KMS key, three required roles and at most two auxiliary attacker roles.
Supported identity and direct role-trust statements are exact and unconditional,
with complete metadata. It inherits these finite reference bounds:

| Input | Reference range |
| --- | --- |
| Attack depth | 0–6 actions |
| Response/recovery depth | 1–16 actions |
| Containment horizon | 1–12 ticks |
| Observation lag | 0–2 ticks |
| Overall recovery deadline | 1–16 absolute ticks |
| Declared credential validity | 0–64 absolute ticks |
| Operation effect intervals | Integer bounds from 0–4 ticks |
| Belief width | 1–10,000 worlds |

The application accepts some wider profiles that remain outside this checker.
Missing coverage, additional preservation operations, arbitrary policy/trust or
boundary replacement, organization/session-policy semantics and broader cloud
resources remain unsupported. Exhausted state/time/graph limits never verify.
The existing [certificate capture and replay limits](strategy-certificates.md)
remain unchanged.

Successful combined construction reports
`reference_fragment: shared_key_and_acquired_attacker_roles`, one physical key,
two backups, `backup_key_slots: [0,0]`, and tracked, initially held and possible
attacker-role counts. These counts come from validated model inputs. They do
not prove discovery of real active sessions.

## Saved facts, rechecks and evidence reviews

Whole canonical snapshot, frozen contract and bounds hashes bind the supplied
policy. Hashes authenticate neither the observations nor the producer. API
rechecks always use original server-held facts; uploaded certificates cannot
replace them. The offline CLI can instead bind to separately supplied expected
facts, and those facts take precedence over a bundle's own declarations.

A deliberately rebound policy can legitimately remain correct under different
expected facts. Such verification is separate from accepting a corruption of
the original bound evidence. It does not approve reusing a saved assessment.
[Evidence-review rules](evidence-reviews.md) still require reanalysis for every
input change, including role trust, encryption mappings, removed backups or new
gaps. They independently replay the original policy, preserve the original
deadline and never restart its clock. The
[current rules report](../artifacts/validation/evidence-reviews-v1.4-20261017.json)
retains all 48 predeclared agreements.

Existing saved results keep their original verifier version. New worker checks,
explicit rechecks, offline verification and evidence reviews use version 1.4.0.
Neither a certificate nor an evidence review authorizes cloud execution.
Provider-conformance, live-cloud and certificate-authenticity flags remain
false. Correspondence to nonatomic real AWS behavior and actual restores
remains unproved.

## Retained validation

The extension adds **106 verifier tests** and **16 public application tests**.
The application checks include queued workers, persistent results, raw and
bundled downloads, export hashes, pinned CLI replay, observation tampering,
immutable reviews and negative common-dependency/authority/outcome cases.

The [retained experiment](../artifacts/validation/combined-certificates-20261017.json)
keeps all **99 attempted policies**: 60 combined cases, all with branching
observations, plus 25 distinct-key, six shared-key and eight acquired-authority
baselines. All 99 complete certificates verify. All **2,791 corruptions across
34 families** are rejected. Twelve negative inputs retain nine losing and three
unknown conclusions with no winning certificate. Six unsupported source probes
are retained separately.

The **120 external-input rebindings** have a different denominator: 56 verify
and 64 fail. Of these, 116 change raw input facts and four leave them unchanged
because the selected trust list is empty. Legitimate alternate-input results
are not counted as accepted corruptions. Full inputs, policies, source hashes
and reproduction descriptors are retained. These are bounded model experiments,
not real-world error rates or evidence of research originality.

The [isolated API/CLI integration](../artifacts/validation/combined-certificates-integration-20261017.json)
checks a 29-node/44-edge policy with five tracked roles, three initially held
sessions, one pending-deletion physical key and two backup slots `[0,0]`.
It uses delayed denial, observation lag one and validation delays 1–3. Worker,
API and separately pinned offline replay verify it. Coherently erasing held
sessions is rejected without changing the original result. Its elapsed
original window still requires reanalysis despite successful model replay.

The complete suite passes **3,813 backend tests** and **20 frontend checks**.
A separate read-only audit regenerated every corruption and alternate-input
descriptor, checked all input/policy/source hashes and replayed all retained
policies. All eight backup-deletion cases retain both single-backup deletion
possibilities. The normal service is restarted with verifier 1.4.0 and its
existing free-request restrictions. All six normal-workspace collections are
empty, and the temporary test service is stopped. The
[build record](../artifacts/validation/combined-certificates-build-20261017.json)
retains final checks, source fingerprints and runtime evidence.
Frontend source is unchanged. Browser access remained disabled; no new browser
check is claimed, no retry was made and no personal browser was used. Generated
evidence remains isolated; these checks use no cloud request or paid service.

The [workflow](../workflow.md) remains **12/18 gates**. Continuous authenticated
evidence acquisition, broader authority semantics, formal refinement, provider
conformance, real restores and production qualification remain open.
