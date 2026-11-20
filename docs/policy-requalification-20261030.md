# Local policy rechecking — 30 October 2026

## Purpose

A saved recovery policy refers to a particular inventory, contract and set of
model assumptions. When those inputs change, its earlier verified status cannot
be copied forward. This prototype asks whether the same selected policy still
works, and whether any previously verified physical-state calculations can be
reused while answering that question.

The prototype is implemented in `backend/validation/requalification.py`, with
an offline command in `scripts/requalify_strategy.py`. It does not change the
application's evidence-review rules or add a cloud action. No account, paid API
or external service is needed.

## What the method actually does

1. Independently replay the original certificate before creating a session.
2. Keep defensive private copies of its verified repair, containment and
   recovery-safety predicate caches inside that process.
3. Construct and validate the entire updated reference model. Include all its
   static attributes in a typed dependency signature, together with an
   implementation fingerprint. Unknown attribute forms disable reuse.
4. Seed predicate caches only if the complete compiled dependencies and
   implementation match. Otherwise compute them again.
5. Replay every selected node and reconstruct every opposing observation branch
   under the updated inputs. Emit a rebound candidate certificate only on success.

The public independent verifier accepts no cache-loading arguments. A new
session always verifies its baseline again; stored JSON cannot supply trusted
caches, verified flags or successor states. Caller mutations and failed updates
cannot change the frozen baseline. Source and loaded-method changes disable
reuse. This is not a boundary against arbitrary Python code already running in
the same process.

Collection time, incident time, tick size, containment horizon, recovery deadline
and session-validity limit are fixed to the original session. Changing them
requires reanalysis; this command cannot start the old schedule again. Keeping
those values does not establish current evidence freshness. Every result retains
`execution_authorized=false`, `freshness_qualified=false` and
`live_cloud_verified=false`.

## Use with an exported bundle

Use the application's original certificate bundle and a separate JSON document
with exactly `snapshot`, `contract` and `bounds`. Preserve the original files.

```sh
.venv/bin/python scripts/requalify_strategy.py \
  --bundle original-strategy-bundle.json \
  --updated-inputs updated-model-inputs.json \
  --output new-recheck-result.json
```

The output path must be new. Existing files, symbolic links and hard links are
preserved. Inputs use strict bounded JSON parsing, including duplicate-key and
nonfinite-number rejection. The command returns 0 for verified, 2 for invalid,
3 for unsupported, 4 for unresolved/unknown and 5 for changed-clock reanalysis.
An unverified baseline retains its underlying verifier exit category.

The result includes the baseline verification, updated replay, cache reuse
reason, seeded entries, reused lookups and newly computed predicate entries.
`hit_count` counts lookups; `hit_entries` counts distinct reused keys;
`computed_entries` counts distinct keys written during updated replay. These
are calculation counters, not skipped graph nodes or measured peak memory.

Baseline preparation and updated replay each receive their own local time/state
limits. The CLI performs one update, so its total work includes baseline
preparation. Python callers may keep a verified session for multiple updates.
Every update starts from the same original baseline cache.

## Experiment and interpretation

The [fixed evaluation plan](requalification-evaluation-plan-20261030.md) contains
60 generated cases: 36 development cases and 24 structural held-out cases.
Those labels identify construction families, not external observations. The
corrected replication uses already observed cases and makes no newly unseen
generalization claim.

The comparison distinguishes full selected-policy replay, cache-assisted
complete replay and full replacement-policy synthesis. Replacement synthesis
asks whether another policy exists; it is not the oracle for whether the old
policy remains valid. Unsupported or unresolved replacement certificates stay
unverified. An intentionally unsafe identifier-only control demonstrates why
unchanged selected names cannot establish unchanged permissions or outcomes.

The initial retained run completed every case, with zero false approvals,
50 matching comparable verdicts, five original-clock refusals, five damaged
baseline rejections and actual predicate hits in 15 cases. Its failed status is
preserved: the initial reporting rule incorrectly treated five unsupported
replacement certificates as invalid evidence. The plan records the correction.

On these small cases, implementation/dependency checking is more expensive than
fresh replay. Successful reuse is therefore not a demonstrated performance
improvement. The prototype is useful as a conservative correctness baseline;
it does not establish the stronger dependency-scoped research contribution.

## Corrected replication and regression result

`artifacts/validation/research-run-20261030/manifest.json` records all ten suites
passing with unchanged source fingerprints and socket access blocked. Its
`policy-requalification.json` retains every input, original certificate, case
verdict and timing sample. Each comparable pair was measured three times in
alternating order, separately from the regression-test process.

| Result | Count |
| --- | ---: |
| Attempted cases, all retained | 60 |
| Comparable replay verdicts agreeing | 50 / 50 |
| Changed-clock refusals, reported separately | 5 / 5 |
| Damaged original policies conclusively rejected | 5 / 5 |
| False approvals from conservative reuse | 0 |
| Cases with actual reused lookups | 15 |
| False approvals from unsafe identifier-only control | 17 |
| Updated policy verdicts | 17 verified, 17 invalid, 16 unsupported, 5 reanalysis required |
| Replacement certificates | 27 verified, 5 unsupported; 23 cases emitted none |

For the 15 unchanged/descriptive cases, the median of per-case median times was
1.61 ms for full replay, 8.21 ms for the prototype update and 22.44 ms for an
update including its baseline preparation. The median paired update/full ratio
was 5.14. These small generated cases show overhead, not acceleration. A quick
clock refusal answers a different question from complete replay and must not
be advertised as a verification speedup.

The full backend regression run passed 4,062 tests, with 11 optional PostgreSQL
cases skipped because no disposable PostgreSQL test URL was configured. It
includes 77 new tests covering this session, the real CLI and experiment
retention, plus two new research-runner failure-report checks. The established
certificate suite again verified 99 policies and rejected all 2,791 corruptions.

## Remaining research work

A stronger method would identify individual proof dependencies, support useful
semantic changes without discarding all reusable work, and justify every retained
obligation. It needs a soundness argument, new frozen validation families after
any result-driven tuning, and workloads large enough to test its benefit fairly.
The current implementation has a full compiled-model signature and replays all
branches; call it conservative predicate reuse, not general incremental proof
verification.

No patentability, originality, external-cloud correctness, actual restore or
production-readiness claim follows from this experiment. The current result
does not justify promoting this optional prototype into a faster default path.
