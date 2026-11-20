# Certificates with shared physical encryption dependencies

Implemented 17 October 2026 in certificate verifier **1.2.0**. Analysis engine
**1.5.0** is unchanged. Selected-policy replay now supports two EBS recovery
alternatives that explicitly share one physical KMS key, alongside the existing
distinct-key fragment.

## Physical identity and complete replay

Two backups are not two independent copies of their shared key. The independent
model stores that key once and maps both backups to slot zero. Its repairs,
state changes, pending operations and observations therefore affect both paths.
Each backup retains its own deletion bit, restore target and runtime dependency
check. Losing one backup can leave the other usable; losing an irreplaceable
shared key defeats both.

The verifier selects its reference from explicit `encrypted_by` relationships.
Each selected backup needs exactly one unambiguous mapping. Exactly two selected
backups with the same target select the shared-key variant; distinct targets
retain the earlier reference. Missing, duplicate, ambiguous or malformed mappings
are refused. An unsupported source never permits omitted facts; a version 1.4.0 fallback
validates the entire combined authority/shared-key fragment against the same
originals under the remaining deadline. Timeouts never trigger fallback.

The shared constructor validates original resources, policies, coverage and
unmodeled mutation authority before checking original workload/key/vault/backup
slices. Their union must equal the original resources and relationships. Extra
unreferenced keys cannot disappear during projection. Actual identifiers and
policy documents are retained; no aliases or independent repair paths are made up.

The certificate-specific reference composes the existing independent physical-key
model with recovery-prefix safety and completion-only validation events. It
reconstructs the belief, executable common action and every opposing observation
successor without running synthesis. Both conservative and strategy-specific
recovery safety remain supported. Exhausting the attacker action counter still
does not establish containment. Delayed validation and stale observations retain
their [existing checks](delayed-validation.md).

Successful construction reports `reference_fragment`, `physical_key_count`,
`backup_count` and `backup_key_slots`. A shared two-backup model reports one key
and `[0,0]`. This metadata is computed from validated inputs and is not supplied
by the certificate author.

## Limits and evidence binding

This remains a closed reference fragment: one or two same-account EBS alternatives,
one attacker, an optional recovery helper and supported unconditional policies.
The independent profile admits containment horizons 1–12 ticks, observation lag
0–2, recovery deadlines 1–16, credential validity 0–64 and operation delays 0–4.
The application accepts wider profiles, which can remain unsupported by this
checker. Unsupported evidence and exhausted replay resources never verify.

The reference reuses earlier independently encoded numeric transitions, policy
matching and validators. It is independent of the production engine, not another
independently implemented transition system. All nine production engine files
and four earlier numeric reference files retain their previous hashes.

Certificate schema, input hashes and API routes are unchanged. Uploaded API
rechecks always use the assessment's original saved facts. Offline callers may
deliberately provide different expected facts; those facts must match the
certificate hashes and the whole selected policy must then pass replay. A
different topology that still supports the policy can legitimately verify.
Such a result does not authenticate the facts or approve reuse of the old
assessment. [Evidence reviews](evidence-reviews.md) conservatively require a new
assessment for any input change, including a topology-only change.

Existing saved results keep their original checker version. New worker checks,
explicit rechecks, offline verification and evidence reviews used verifier 1.2.0
at this milestone; current runs use [1.4.0](combined-certificates.md).
All live-cloud, provider-conformance and certificate-authenticity flags remain
false. No result executes a cloud operation.

## Retained validation

There are **224 new verifier tests** and **11 new application tests**. They check
physical repairs once for both paths, separate backup deletion, common hidden
recovery choices, source validation, exact branch coverage, supplied-observation
tampering, safe effect prefixes, worker persistence, exports, pinned CLI checks
and immutable evidence reviews. Handwritten controllers verify without invoking
any solver.

The [retained experiment](../artifacts/validation/shared-key-certificates-20261017.json)
attempts 99 complete production policies: 74 shared-key cases and 25 prior
distinct-key baselines. Every attempt is retained, including capture/replay
outcomes. All 99 policies verify and all 2,527 deliberate corruptions across 28 families
are rejected. Eight negative inputs retain seven losing and one unknown result,
with no available winning certificate. All six structural/authority refusals are
unsupported. The 74 deliberately rebound same-state topologies are separate:
72 fail observation/topology checks, while two deletion-only policies remain
valid under their explicitly changed facts. These legitimate results are not
counted as accepted corruptions. This is bounded model evidence,
not a real-world accuracy measure or originality claim.

The [saved integration record](../artifacts/validation/shared-key-certificates-integration-20261017.json)
checks a generated isolated case with a pending-deletion shared key, attacker
denial, repairs, uncertain restore/validation delays and observation lag one.
Its 39-node/66-edge policy verifies in the worker, API and offline CLI against
separately read saved inputs. An invented key is rejected without changing the
original conclusion. The earlier out-of-fragment 18-tick deadline attempt is
retained as unsupported; the independently verified case uses 16 ticks. The
original elapsed deadline still requires reanalysis in an evidence review.

The full backend suite passes **3,356 tests**. The
[build record](../artifacts/validation/shared-key-certificates-build-20261017.json)
retains final source hashes, exact experiment counts, the restarted local app
and empty normal workspace. The
[current evidence-rule report](../artifacts/validation/evidence-reviews-v1.2-20261017.json)
retains all 48 predeclared agreements. Earlier reports keep their dated sources.

Dashboard source and assets are unchanged. Browser access remained disabled, so
no new visual check is claimed and no personal browser was used. No AWS request,
paid API, purchase or normal-workspace fixture was used. Workflow completion
remains **12/18 gates**; broader authority changes, continuous evidence acquisition,
provider/restore correspondence, formal refinement and production qualification
remain open.
