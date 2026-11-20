# Branch rechecking benchmark — 4 November 2026

The branch checker and complete replay agreed on all 480 paired attempts.
The matrix crossed 12 generated models with eight update cases and repeated
each pair five times. Policies ranged from 5 to 461 nodes and 4 to 1,194
edges. Models covered distinct keys, shared keys, and shared keys with held
attacker roles, across four delay widths. The cases were fixed after uncached
feasibility pilots and before measuring branch reuse.

Both methods used identical revised inputs, the same selected policy, and
the same verifier limits. The harness alternated method order, measured
baseline preparation separately, and checked that every exported candidate
matched the certificate verified by complete replay. The damaged-certificate
cases count agreement when complete replay rejects the graph and the branch
session refuses to establish a baseline.

| Workload | Complete replay median | Warm branch median | Median paired ratio | Baseline preparation median |
| --- | ---: | ---: | ---: | ---: |
| Unchanged inputs, all widths | 8.61 ms | 5.13 ms | 0.58 | 13.58 ms |
| Contract rename, all widths | 8.56 ms | 5.11 ms | 0.58 | 13.58 ms |
| Contract rename, widest delay tier | 57.93 ms | 21.58 ms | 0.37 | 76.94 ms |
| Unused repair delay edit | 8.73 ms | 10.38 ms | 1.22 | 13.58 ms |
| Validation delay edit | 8.54 ms | 10.34 ms | 1.22 | 13.58 ms |

The widest metadata tier took a median of 98.47 ms including preparation and
one update. Based on the median paired savings, preparation breaks even after
an estimated three updates to the same baseline in that tier. At zero delay
width, the warm rename was about 1.38 times slower than full replay. These
results apply to repeated use of an in-process session. The CLI prepares a
baseline each time it runs.

Unchanged and renamed inputs reused all local node and edge obligations.
Each timing edit reused 365 of 19,665 edge obligations across 60 pairs.
The checker treats the delay map as a single dependency, so editing one
operation can invalidate a node that reads a different operation from the
same map. All tested timing edits preserved the selected policy. Revoking
restore authority invalidated it, missing encryption relationships and
malformed policy evidence were unsupported, and every damaged certificate
was rejected. There were zero false approvals. The regression suite separately
checks that adding a possible validation failure is rejected after reusing
an unaffected prefix.

The benchmark uses generated inputs and compares methods in the same verifier.
The [soundness and prior-work note](branch-recheck-soundness.md) sets out
the argument for reuse and the scope of the external comparison.

```sh
.venv/bin/python scripts/benchmark_branch_recheck.py \
  --manifest artifacts/validation/branch-recheck-case-manifest-20261104.json \
  --repetitions 5 --output artifacts/validation/branch-recheck-new.json
```

[Frozen case manifest](../artifacts/validation/branch-recheck-case-manifest-20261104.json) ·
[Retained results and individual samples](../artifacts/validation/branch-recheck-benchmark-20261104.json)
