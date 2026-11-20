# Matched recovery comparison with PRISM

Report finalized 5 November 2026. Retained experiment files use the original
`20261104` run identifier.

PRISM 4.11 and CloudSentinel-X complete replay agreed on all 42 frozen generated
scenarios. Twelve satisfy the fixed recovery policy and 30 fail it. Thirty
updates also agree between selective rechecking, complete replay and PRISM.
This provides an executed external comparison for the finite recovery fragment
defined below. Broader research acceptance remains open.

## Results and retained evidence

| Check | Observed result |
| --- | --- |
| Independent model and complete replay | 42 of 42 verdicts agree |
| Accepted scenarios | 12 |
| Rejected scenarios | 30, comprising 24 outcome failures and 6 deadline failures |
| Selective update comparisons | 30 of 30 agree, comprising 6 accepted and 24 rejected |
| Removed-branch certificate controls | 10 of 10 rejected for missing opposing branches |
| Independent graph size across scenarios | 1,871 states and 1,829 edges before terminal self-loops |

The [frozen manifest](../artifacts/validation/external-recovery-cases-20261104.json)
records all inputs before execution. Its case digest is
`6c73c91d5af20732295ba08a922a290adea42dbfed984fd07660c51654f63611`.
The [machine-readable report](../artifacts/validation/external-recovery-prism-20261104/report.json)
includes source fingerprints, per-case verdicts, model hashes, update results
and integrity controls. The same directory retains every explicit model,
solver log and input/certificate pair, together with `objective.pctl`.

The full backend suite on 5 November passed 4,140 tests, including 44 tests of
the independent model. Eleven optional PostgreSQL checks were skipped because
no disposable PostgreSQL test database was configured. The command was
`.venv/bin/python -m pytest -q backend/tests`.

## Common model and policy

Both sides receive the same generated scenario parameters. The fragment has
one enabled key, one eligible backup, authorized restore and validation actors,
fresh observations, and an attacker with no modeled mutating operation.
There are no key repairs, role moves, containment attacks or competing backups.
Handoff occurs at tick zero without consuming a tick. Three response actions
are available and the policy uses two.

The fixed observation-based controller starts one restore, waits until restore
completion is observed, starts application validation, and waits for a pass.
All allowed integer delivery delays and all declared completion outcomes are
opposing choices. Restore can complete, fail or abort. Validation can pass or
fail. The deadline is absolute and inclusive. Each action consumes a tick,
including an action whose effect has zero delay.

For all-success outcomes, the latest observable pass is

```text
max(1, maximum_start_delay + maximum_completion_delay)
    + max(1, maximum_validation_delay)
```

The independently computed analytical expectation requires that this tick fit
within the deadline and that no failing outcome be allowed. Six delay profiles
cover synchronous effects, narrow intervals, delayed start, delayed completion,
delayed validation and the widest tested intervals. Each profile has deadlines
before, at and after the latest pass, plus four outcome interventions. The
implementation restricts delay bounds to integers from zero through four and
deadlines to integers from one through sixteen.

## Independence and matching argument

The [independent model](../backend/validation/external_recovery_model.py) imports
no CloudSentinel transition or verifier code. It commits to an absolute delivery
tick when scheduling an effect, hides that tick from the observer, and groups
worlds by each new observation. Distinct observation histories remain distinct.
CloudSentinel reconstructs its own beliefs and transitions from AWS-shaped
generated facts and checks the translated fixed-policy certificate.

For this fixed controller and bounded delivery model, an online delivery choice
determines an absolute tick within the declared interval. Conversely, each
committed tick can be realized by waiting online until that tick. Applying this
correspondence to each scheduled effect preserves observable histories and
outcomes. Because the controller chooses only from those histories, both
representations select the same actions. The absolute deadline and tick-consuming
action convention are preserved by the translation. This is the matching
argument for the stated fragment. It has not been mechanically proved as a
refinement of the full CloudSentinel implementation.

PRISM receives the independently constructed transition graph. Each opposing
successor is a separate deterministic MDP choice with probability one. Goal and
failure terminals have self-loops. A goal is labeled `goal` and `safe`, a failure
is unsafe, and other states are safe. Unclassified dead ends are refused by the
adapter. The property is

```text
A [ "safe" U "goal" ]
```

This requires every path to remain safe until it reaches a goal. PRISM's
[non-probabilistic property documentation](https://www.prismmodelchecker.org/manual/PropertySpecification/Non-probabilisticProperties)
defines universal path quantification. The combined model follows its
[explicit model file format](https://www.prismmodelchecker.org/manual/Appendices/ExplicitModelFiles).
Failure sinks and strong until prevent an endless unsuccessful execution from
being accepted. Safety here is limited to this harmless-attacker fragment.

The runner accepts a losing comparison only when CloudSentinel reports an
outcome defeat or an exceeded deadline. A schema or translation failure cannot
count as agreement. Update checks retain the original successful policy and
clock, then introduce declared outcomes or repeat unchanged inputs. Complete
replay and selective rechecking use that same original policy.

The ten removed-branch controls separately demonstrate that CloudSentinel
rejects incomplete certificates even when the original controller is winning.
PRISM checks the independent model in these controls. It does not validate the
damaged CloudSentinel certificate.

## Reproduction

Use the official [PRISM 4.11 release](https://github.com/prismmodelchecker/prism/releases/tag/v4.11)
and follow its installation instructions for the host. This run used the macOS
ARM64 archive `prism-4.11-mac64-arm.tar.gz` with SHA-256
`973e9bc8fa11708af83dcccac3f400a3e803e257b30811f18a9ffd79bd1b4ec6`
and the existing Oracle Java 25 runtime. PRISM was installed only in temporary
storage. The runner requires the exact reported version `PRISM version 4.11`.

From the repository root, substitute the installed executable path and choose
a new output directory.

```sh
.venv/bin/python scripts/validate_external_recovery.py \
  --manifest artifacts/validation/external-recovery-cases-20261104.json \
  --prism /absolute/path/to/prism/bin/prism \
  --output-dir artifacts/validation/external-recovery-prism-new
```

The runner rejects changed cases, preserves source hashes, invokes the actual
external solver with `-explicit`, and requires exactly one Boolean result.
Per-case CloudSentinel limits are ten seconds and 200,000 states. The external
process has a thirty-second timeout. Retained outputs are never overwritten.

## Claim boundary

The experiment measures verdict agreement for a fixed policy. It does not
measure comparative synthesis quality, PANACEA's cost objective or general
CloudSentinel novelty. PRISM receives an already constructed graph while
CloudSentinel reconstructs transitions from source facts, so recorded elapsed
times do not establish a solver speed advantage.

Active attackers, authority changes, shared dependencies, stale observations,
other policies and real provider behavior need additional matched models.
The separate [dependency audit](branch-recheck-soundness.md) checks 7,196 local
reuse obligations against fresh replay and strengthens finite correctness
evidence. General trace completeness and formal refinement remain open.

The previous warm metadata speedup retains its original scope. Preparation
costs and slower timing-edit results remain part of the
[performance report](branch-recheck-benchmark-20261104.md). Cross-browser
acceptance and AWS qualification remain separate. The historical combined
workflow count remains 12 of 18.
