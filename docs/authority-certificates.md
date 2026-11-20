# Checking recovery policies against acquired attacker roles

Implemented 17 October 2026 in certificate verifier **1.3.0**. Analysis engine
**1.5.0** is unchanged. Independent selected-policy replay now supports the
existing bounded acquired-role model as well as earlier distinct/shared-key
fragments.

## What changes

Blocking the original compromised role does not erase a session that the
attacker already obtained through another role. The numeric reference retains
each held role in a bit mask. A role's effective denial changes its authority;
denying its parent never clears that held bit. Subsequent acquisition and chained
acquisition remain possible when allowed by the modeled caller/trust permissions.
Hidden observations cannot supply knowledge of which sessions exist.

The checker reconstructs every opposing branch of the selected policy and
requires one executable common action for each observation-consistent belief.
Denial effects target the actual role, including auxiliary roles. Recovery
safety checks all remaining supported attacker operations even when the attack
exploration counter is zero. Existing repair, restore, validation, action/time
budget and deadline checks remain in force.

Attacker-held recovery or Backup service authority violates the trusted-role
separation assumption. Any such possible branch is unsupported; it cannot be
discarded to make the remaining policy verify. Direct trust without resolved
caller authority is also unsupported when the policy relies on it being closed.
An immediate effective denial may close that route before an attacker turn;
the checker preserves that modeled distinction. Missing coverage, unsupported
policies and exhausted replay resources cannot produce verification.

## Reference selection and limits

The new class composes the earlier independent acquired-role reference with
recovery-prefix safety and completion-only validation events. No production
transition, policy evaluator or synthesis routine is imported. The numeric
model is an extension of existing independent code, not another independently
implemented transition system.

After strict encryption-topology checks, the existing complete validator is
tried first. Only an explicit unsupported-fragment result can try the complete
authority validator against the same untouched originals. Both validate all
original policy, trust, resource and coverage facts. Timeouts do not trigger a
fallback, and both attempts share the remaining verifier deadline. There is no
success based on a partial validation or a rewritten policy.

The acquired-role fragment has one or two distinct-key, same-account EBS
alternatives, three required roles and at most two auxiliary attacker roles.
Caller and direct role trust permissions are unconditional and supported by
complete metadata. Existing helper/shared-key fragments retain their validators.
Combining shared physical keys with acquired-role authority was unsupported
in version 1.3.0; [version 1.4.0 supports the bounded combination](combined-certificates.md). Arbitrary policy/trust/boundary replacement, wider
session semantics and provider behavior remain outside the fragment.

Successful authority construction reports `reference_fragment: acquired_attacker_roles`, `tracked_role_count`, `initial_attacker_role_count`
and `possible_attacker_role_count`. These are model counts computed from
validated inputs, not proof that real active sessions were discovered.
The initial-session list and timing/outcome profile remain explicit declarations.

## Saved application behavior

The public request and certificate schemas are unchanged. New workers, explicit
API rechecks, offline verification and evidence reviews used verifier 1.3.0 at
this milestone; current runs use 1.4.0 with the combined extension.
Existing saved conclusions retain their original checker version. Rechecks use
original server-held inputs and do not overwrite the original assessment.
An uploaded claimed session history cannot replace independently recomputed
held roles. Separately pinned offline inputs remain binding even if a bundle
is altered and its own hashes recomputed.

Evidence reviews still require reanalysis for changed inventories or contracts
and retain the original deadline. A review or a verified finite policy never
authorizes cloud execution, authenticates observations or establishes AWS
conformance. No real role or policy is changed by these checks.

## Validation and remaining work

The **320 new verifier checks** and **15 new application checks** cover the full generated authority matrix, additional held-role,
hidden/chained acquisition and delayed-validation profiles, handwritten
controllers that never call synthesis, protected-role overlap and uncertain
trust. Public application tests cover worker persistence, downloads/export
hashes, API rechecks, offline pinning, altered observations, evidence drift
and negative outcomes.

The [retained experiment](../artifacts/validation/authority-certificates-20261017.json)
keeps all declared policy attempts, negative cases, structural refusals,
corruptions and alternate-input checks with distinct denominators. Full original
inputs, certificates and source/content hashes permit reproduction. This is
bounded model evidence, not a real-world error rate or an originality claim.

All **155 attempted policies** verify: 112 known authority cases, 12 additional
authority stresses, 25 distinct-key baselines and six shared-key baselines.
All **4,001 corruptions across 29 families** are rejected. Twelve negative
inputs retain eight losing and four unknown results, with no available winning
certificate. All six source/guard refusals are unsupported; earlier false-handoff
probe attempts that fail observation matching are retained separately.

The 124 deliberately rebound trust cases are separate from corruptions: 100
policies remain valid and 24 fail; 102 change raw input facts, while 22 make no
change because the target trust list is empty. A valid policy can still work
under different expected facts. This does not bypass saved API inputs or the
review rule requiring reanalysis for changed facts. All attempts are retained.

The [isolated integration](../artifacts/validation/authority-certificates-integration-20261017.json)
verifies a 27-node/40-edge policy with five tracked roles and three initially
held attacker roles, delayed denial, observation lag one and validation delays
1–3. All sessions remain recorded after source-role denial. Coherently erasing
the derived sessions is rejected by API and CLI without changing the original
saved result. The original elapsed window still requires reanalysis.

The complete backend suite passes **3,691 tests**, and all **20 frontend checks**
pass. The [final build record](../artifacts/validation/authority-certificates-build-20261017.json)
retains exact test/experiment counts, unchanged engine/reference hashes and
the restarted empty normal workspace. Earlier reports keep their dated sources.
The [current evidence rules](../artifacts/validation/evidence-reviews-v1.3-20261017.json)
retain all 48 predeclared agreements.

Dashboard source is unchanged. Browser access remained disabled, so no new
visual validation is claimed and no personal browser was used. No AWS request,
paid API, purchase or normal-workspace fixture was used. Workflow completion
remains **12/18 gates**. Broader authority mutation, general composition proofs,
continuous evidence acquisition, formal refinement, provider/restore evidence
and production qualification remain open.
