# Independent checking of delayed application validation

Implemented 17 October 2026 in certificate verifier **1.1.0**. Analysis engine
**1.5.0** and its generated strategies are unchanged. Certificates can now be
independently checked when the declared application-validation delay is nonzero
or uncertain, including supported stale observations.

## Observation semantics

The application exposes validation outcomes when the check completes. While
validation is pending, the observed frame remains `not_started`; pending events
are not an observation field. A submitted validation still prevents another
recovery request until its pending event completes. `passed` and `failed` are
actual modeled outcomes, and terminal success requires observed passed validation,
completed restoration and no pending event before the original deadline.

The inherited independent numeric reference labels a submitted check `running`
internally. Verifier 1.0.0 explicitly refused nonzero validation delays because
that label differed from the application. Version 1.1.0 uses a certificate-specific
numeric reference variant: immediately before inherited validation enqueue, it
removes only that transient marker. The pending queue, all delay choices,
completion outcomes, permission checks, time/action counters, safety tests and
stale history remain independently computed. Pending numeric worlds and their
histories therefore use the same completion-only observation semantics as the
application.

The verifier never renames supplied certificate observations, drops opposing
branches or searches for an alternative strategy. A forged `running` observation,
missing completion branch, premature passed terminal, resubmission while pending,
changed deadline or exhausted budget is rejected. Waiting still advances time.
The result declares `validation_observation_semantics: completion_only` and
`verifier_version: 1.1.0`.

This is an explicitly adapted independent numeric model, not another independent
implementation of the inherited transition system. Other reference restrictions
remain, including distinct-key same-account EBS alternatives, unconditional
supported policies and the existing bounded actors/dependencies. Nonempty required
validation-action request contexts remain outside that matcher. Unsupported and
exhausted checks remain unsupported/unknown; no result establishes AWS behavior,
certificate authenticity, an actual application test or a real restoration.

## Saved assessments and compatibility

The worker uses the new verifier for newly saved available certificates. Existing
saved conclusions are historical records and are not rewritten. An authenticated
certificate recheck uses the current verifier against the same original frozen
facts and records its result separately. Evidence reviews also rerun the current
checker while keeping the original age policy, contract and time origin.

Certificate schema, content hashes, capture limits and expected-input binding
are unchanged. A newer verifier cannot make changed facts match an older
certificate or reset the original deadline. No production input, outcome or
timing value is supplied by this extension. [Certificate usage and limits](strategy-certificates.md)
and [evidence review rules](evidence-reviews.md) apply.

## Validation retained

- **132 new verifier tests** include 96 production policies across four validation
  delay intervals, three observation lags, optional helpers, containment denial
  and both recovery-safety objectives. Handwritten controllers verify without
  calling synthesis. Queue/history invariants, altered observations, missing
  branches, failed outcomes and all resource limits are checked separately.
- **Eight new application tests** check queued worker persistence, real downloads,
  export hashes, API rechecks, pinned offline CLI results, tampered observations
  and insufficient deadline/session windows.
- The [retained experiment](../artifacts/validation/delayed-validation-20261017.json)
  checks 77 complete policies: 52 with nonzero validation delays and 25 zero-delay
  baselines. All verify. All 1,747 deliberate corruptions across 23 mutation
  families are rejected. Eight negative inputs retain six losing and two unknown
  outcomes, with no available winning certificate. Rebinding their expected
  inputs does not make a selected policy verify.
- The [current evidence-rule report](../artifacts/validation/evidence-reviews-v1.1-20261017.json)
  preserves 48 agreements: four matching, 35 reanalysis and nine unknown cases.
  Unsupported checks now use nonempty request contexts. Earlier reports retain
  their original source versions and examples.

The final suite passes **3,121 backend tests**. All nine production engine files
and the historical numeric reference sources match the earlier source hashes.
The [saved integration record](../artifacts/validation/delayed-validation-integration-20261017.json)
checks an actual isolated assessment with validation delay 1–3 ticks and
observation lag one: its 18-node/23-edge policy verifies, an invented observation
is rejected and the original result stays unchanged. Its independent input bundle
also passes the offline CLI. The evidence review still requires reanalysis after
the original deadline. [Final build record](../artifacts/validation/delayed-validation-build-20261017.json).

No new visual check was completed: browser access was disabled in Work settings.
No personal browser was used. Dashboard source is unchanged, and prior screenshots
retain their dated scope. This milestone makes no cloud request, uses no paid API
and loads no generated data into the normal workspace. Workflow completion remains
**12/18 gates**; broader authority, provider/restore, formal refinement and
production qualification remain open.
