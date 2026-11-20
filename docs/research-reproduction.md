# Reproduce the local research evidence

Run all ten registered finite validators with one command from the repository
root, using a new output directory:

```sh
.venv/bin/python scripts/run_local_research.py --output-dir artifacts/validation/research-run-NEW
```

The directory must not exist: a new run never overwrites retained evidence.
Each suite gets its own JSON report and log. `manifest.json` records the selected
suites, source fingerprints before/after, Python/package versions, limits,
per-suite durations, exit status and report hashes. It updates after each suite;
a timeout, missing/malformed report, nonzero exit or changed source cannot become
a passing run. Failed suites do not prevent the other selected suites from running.

Use repeatable `--suite` arguments to select checks and
`--timeout-seconds 300` to set the per-suite wall-clock limit. Expected unknown
and unsupported cases remain explicit inside each suite's own report and are
not silently turned into wins.

The runner sets cloud access off, disables AWS metadata lookup and points any
incidental runtime initialization at a separate directory inside the run. Its
Python audit hook blocks socket connection, binding, name resolution and datagram
send operations in each validator. This is not an operating-system sandbox or a
general security boundary against malicious code. The validators are local
project code and use generated inputs; no normal application database is opened.

## Retained run — 25 October 2026

All nine suites passed with unchanged source fingerprints.

| Suite | Recorded result |
| --- | --- |
| Atomic reference | 42 Mode A and 42 Mode B agreements |
| Timed containment | 83 agreements; zero false wins |
| Joint recovery | 194 agreements; zero false wins |
| Recovery-safety ablations | 148 supported objective agreements; 13 safe admissions over conservative checking; 18 unsafe current-only positives rejected |
| Combined certificates | 99 complete policies verified; 2,791/2,791 corruptions rejected; 12 expected negative cases and six source refusals retained |
| Authority transitions | 4,096 state agreements across 32 configurations |
| Timed refinement | 79 agreeing cases, 499 states, 284 action choices |
| Finite composition | 2,064 agreements and assumption-removal negative controls |
| Evidence drift rules | 48 agreements; required reanalysis and unknown outcomes retained |

These denominators measure different things and must not be added into one
accuracy percentage. The runner reuses existing independent references and
experiments; it is not a new independent solver. A one-run duration is useful for
reproduction but not a speedup benchmark. Full details, source and report hashes
are in `artifacts/validation/research-run-20261025/manifest.json`.

Eight runner tests verify success-report requirements, nonzero exit, missing or
malformed evidence, timeout, blocked socket access and preservation of old evidence.

The nine-suite run above is historical. On 30 October a tenth suite,
`policy-requalification`, adds 60 fixed generated cases for a conservative
same-process predicate-reuse prototype. It replays every policy branch; it is
not the proposed general dependency-scoped proof update algorithm. See the
[experiment plan](requalification-evaluation-plan-20261030.md) and
[prototype scope and results](policy-requalification-20261030.md).

Run this suite alone, with retained reports and socket access blocked:

```sh
.venv/bin/python scripts/run_local_research.py --output-dir artifacts/validation/requalification-NEW --suite policy-requalification
```

Its report retains baseline preparation, repeated paired replay timings,
replacement-policy synthesis, unsupported outcomes and all changed-clock and
damaged-policy refusals. Its progress log retains completed cases if interrupted.
The runner also rejects an explicit nonpassing report even if a validator exits
with code zero. Existing evidence directories are never overwritten.
