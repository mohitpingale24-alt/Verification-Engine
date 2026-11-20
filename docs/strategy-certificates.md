# Independently checked selected strategies

Implemented 17 October 2026 in engine **1.5.0**. An optional certificate contains
the complete selected containment and recovery policy, including every opposing
observation branch. A separate numeric model replays that supplied policy without
calling the application engine or searching for a replacement. Successful replay
establishes a conditional finite-model policy in a closed fragment.

## Request and saved evidence

Enable the certificate checkbox in the common recovery assessment form, or send
`bounds.strategy_certificate: true` with `bounds.containment_timing.recovery`.
The option is off by default. Omission preserves earlier bounds serialization
and result fields. Explicit `false` is accepted; coerced booleans and `true`
without joint recovery are rejected.

After synthesis, capture follows actual selected actions, every opposing
observation successor, handoff and recovery to observed validated terminals.
Display graph truncation does not truncate this capture. Unknown, losing or
unfinished synthesis cannot produce an available certificate. Separate limits
are 20,000 nodes, 100,000 edges, 16 MiB of canonical JSON and one second.
Exhaustion reports `incomplete` and exports no partial certificate. Missing
choices and conflicting IDs also fail closed. Capture grants no extra synthesis
time or search states.

`result.strategy.timed_model.strategy_certificate` records status, counts,
limits, SHA-256 and, when available, the certificate and independent check.
The worker checks available certificates with a separate two-second,
20,000-state replay limit. Complete capture can still be unsupported by the
smaller reference. Hardening jobs omit this request because their hypothetical
changed facts are a different evidence subject.

The certificate contains exactly `schema_version`, `kind`, `engine_version`,
`inputs_sha256`, `root_node_id` and `nodes`. Each node declares an opaque ID,
phase, elapsed ticks, remaining response actions, timestamped observation,
selected action and opposing branches. Operations identify actor, API action
and target; special actions identify waiting, handoff and validated termination.
The verifier reconstructs beliefs rather than trusting producer world claims.

Hashes bind the exact supplied snapshot, contract and bounds using sorted JSON
keys, compact separators, ASCII escaping and finite numbers. They authenticate
neither the producer nor infrastructure observations. Engine version is metadata,
not a signature; evidence freshness and real configuration drift are not checked.

## Independent replay and limitations

The checker reconstructs initial worlds, observations, operation preconditions,
effects and opponent successors. It checks uniform action executability, exact
branch coverage, elapsed time, response budgets, containment at handoff and
recovery effects, and observed restoration/validation by the absolute deadline.
Reused IDs must describe the same belief. Unreachable nodes, invented or missing
branches, invalid terminals and changed expected inputs are rejected. Handoff
preserves time, observations and response budget. Recovery discards only its
unused attacker-turn counter; safety still checks executable attacker operations
independently of that counter.

The checker reuses the prior independent recovery-closure reference's numeric
transitions and validators. It is independent of the application engine; it is
not another independently implemented reference model. Its strict fragment
covers one or two same-account/Region EBS alternatives, one attacker and an
optional recovery helper, unconditional supported policy layers and declared
finite timing/outcomes. Verifier **1.2.0** supports shared physical keys as well
as distinct keys, with explicit topology validation and one state per real key.
Verifier **1.3.0** also supports the bounded acquired-attacker-role fragment with
explicit held-session and caller/trust checks. Verifier **1.4.0** combines these
with one physical key shared by two backups, preserving separate deletion
alternatives and every held session. Arbitrary authority replacement,
unsupported conditions and wider extensions remain refused. [Shared-key
semantics](shared-key-certificates.md), [acquired-role scope](authority-certificates.md)
and [combined checking](combined-certificates.md).

Verifier **1.1.0** supports nonzero and uncertain `application:Validate` delays
using a certificate-specific completion-only observation model. The earlier
1.0.0 refusal is retained in historical reports. All pending events, timing
branches, outcomes and deadline checks remain enforced; supplied observations
are never normalized. [Semantics and new evidence](delayed-validation.md).
Delayed restoration, helper/deny effects and supported stale observations are
also checked. An empty `context: {}` on a public required validation
operation is normalized as a no-op only after hashing the original inputs.
Nonempty or malformed contexts retain the reference's refusal behavior. Supplied
inputs are never modified.

| Result | Meaning |
| --- | --- |
| `verified` | Every selected branch passes the supported finite model. |
| `invalid` | Structure, input binding or the selected policy fails a check. |
| `unsupported` | Facts or semantics are outside the reference fragment. |
| `unknown` | Local replay resources were exhausted. |

Only `verified` enables the independent model policy, recovery and deadline
flags. Cloud/provider conformance and certificate authenticity remain false.
Rechecking does not rewrite the original saved conclusion.

## Download and recheck

All routes require an authenticated session:

- `GET /api/analyses/{id}/certificate`: exact available certificate attachment.
- `GET /api/analyses/{id}/certificate/bundle`: certificate and saved inventory,
  frozen contract and bounds as `expected_inputs`, plus `schema_version: 1` and
  `analysis_id`.
- `POST /api/analyses/{id}/certificate/verify`: `{}` rechecks the saved
  certificate; `{"certificate": {...}}` checks a replacement against the same
  server-held facts. CSRF is required. Replacement facts and claimed verification
  results are forbidden; the check is audited separately.

Missing assessments return 404. Downloads or saved rechecks without an available
certificate return 409. API requests retain the 25 MiB body limit; replay uses
two seconds and 20,000 states with default graph/byte caps. Referenced inventories
cannot be deleted. Dashboard downloads appear only for complete certificates;
all evidence comes from the saved assessment.

## Offline verification

Run from the project root:

```sh
.venv/bin/python scripts/verify_strategy_certificate.py \
  --bundle /absolute/path/to/verification-bundle.json \
  --output /absolute/path/to/verification-result.json
```

Add `--expected-inputs /absolute/path/to/expected-inputs.json` for separately
supplied expected facts. That file contains exactly `snapshot`, `contract` and
`bounds` objects; all three replace bundled facts. Without it, the result is
explicitly anchored to `bundled_facts`. An external input pin does not
authenticate its source.

The CLI uses no network or synthesis. It accepts bounded regular JSON files,
rejects duplicate keys/nonfinite numbers, and prevents output from overwriting
either input through a path, existing symlink or hard link. Files are limited to
25 MiB each, certificates to 16 MiB. Defaults are 10 seconds, 200,000 states,
20,000 nodes and 100,000 edges; optional resource arguments are bounded. Exit
codes are 0 verified, 2 invalid, 3 unsupported and 4 unknown.

## Evidence and remaining work

The [retained experiment](../artifacts/validation/strategy-certificates-20261017.json)
verifies 25 production certificates across seven fixture families and rejects
559 corruptions across 23 mutation families. Nine policies branch on observations;
the largest has 49 nodes and 71,092 canonical bytes. Full inputs, certificates,
mutation descriptors and content/source hashes are retained. See
`scripts/validate_strategy_certificates.py --help` for report arguments.

All 256 certificate-focused tests pass, including replay, tampering, capture
limits, frozen inputs, worker persistence, downloads and real CLI subprocesses.
The full backend suite passes 2,875 tests; the frontend's 12 checks and production
build pass. The [browser record](../artifacts/validation/strategy-certificates-ui-20261017.json)
checks an actual downloaded bundle against isolated generated inputs. The
[build record](../artifacts/validation/strategy-certificates-build-20261017.json)
retains final hashes and service checks. No fixture data enters the normal
workspace.

The workflow remains **12/18 gates**. Broader authority mutation,
continuous evidence/drift checks, formal implementation
refinement, provider correspondence, actual restore/validation and production
qualification remain open. These results establish neither originality nor a
general cloud safety theorem. This milestone made no AWS requests, created no
cloud resources and used no purchases or paid APIs.
