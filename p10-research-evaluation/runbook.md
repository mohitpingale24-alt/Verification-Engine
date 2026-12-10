# P10 reproducibility runbook

How to re-run this evaluation from scratch and get the same
numbers. Follows the E-series pattern: frozen tree, disposable
copies, per-dimension commands, expected outputs, verification
step. Mac and VM measurements are separate runs — never averaged,
never merged.

## 0. Preconditions

- Work dir: `~/workspace/v4-work/p10-research-evaluation/`
  (this dir). VM only. No Mac touch.
- Runner: `/home/hatch/workspace/eri_data_collection/dev/.venv/bin/python`
  (Z3 5.4.1). System python3 lacks pytest here; do not use it.
- The eval tree is disposable: rebuild it before every run
  (step 1). Never edit files inside `eval-tree/` by hand — edit
  `harness/assemble_eval_tree.py` and rebuild.
- Run id: a short id for the run, e.g. `run-20261207-vm1`.
  All records land in `runs/<run-id>/`.

## 1. Assemble the eval tree

```
python3 harness/assemble_eval_tree.py ~/workspace/v4-work/p10-research-evaluation
```

Expected: `eval tree: ... (35 files)`. Read
`eval-tree/provenance.json`: every file has a source path + SHA-256;
two adaptations are recorded (33-case validator imports-only;
P8 soundness test schema literal 6 → 7). The CSX-SRB runner hash
must be `14c2553a2917ef79981fff92b8ef2caf7f475000b014e90a19edba72ef903de5`
(the landed runner, Addendum 355).

Verify imports:

```
cd eval-tree && /home/hatch/workspace/eri_data_collection/dev/.venv/bin/python -c "
import sys; sys.path.insert(0, '.')
from backend.validation import recovery_properties, external_recovery_model, extended_recovery_models
from backend.app import exposure, cut_sets, blast_radius, counterfactuals
from backend.app.engine import recoverability
print('imports OK; exposure schema', exposure.SUPPORTED_SCHEMA_VERSION)"
```

Expected: `imports OK; exposure schema 7`, 42 scenarios, 33 cases.

## 2. Run the dimensions, in order

Each script takes `<work-dir> <run-id>`. Run them in this order —
later scripts read earlier scripts' records.

| Step | Command | Record(s) | Expected |
|---|---|---|---|
| 0 | `python3 harness/measure_csx_srb.py . <run-id>` | `d00-csx-srb-run.json`, `csx-srb-results.json` | agreement 42/42 + 33/33, matching the Mac reference exactly |
| 1–2 | `python3 harness/measure_d01_d02.py . <run-id>` | `d01-verification-correctness.json`, `d02-explicit-vs-symbolic.json`, `d01-d02-cases.json` | matched counts equal the CSX-SRB agreement (42/42 + 33/33) |
| 3 | `python3 harness/measure_d03.py . <run-id>` | `d03-state-space-scalability.json` | explicit complete to 4,096, `unknown` first at 4,097 |
| 4 | `python3 harness/measure_d04.py . <run-id>` | `d04-graph-scalability.json` | populated chains 1/10/50/100/250 replicas, 2 findings per replica |
| 5–6 | `python3 harness/measure_d05_d06.py . <run-id>` | `d05-solver-runtime.json`, `d06-memory-consumption.json` | requires `d01-d02-cases.json` and `d00-csx-srb-run.json` |
| 7 | `python3 harness/measure_p9_gated.py . <run-id>` | `d07-constrained-vs-unconstrained.json`, `d10-recovery-preservation.json` | both `awaiting` — this is correct, not a failure |
| 8 | `python3 harness/measure_d08.py . <run-id>` | `d08-exposure-reduction.json` | before 2 release findings; after removing e1, 2 instance findings (the count stays 2 — slice 2 never drops a finding, it re-levels it); GHSA 4 size-1 cut sets, PYSEC 4 |
| 9 | `python3 harness/measure_d09.py . <run-id>` | `d09-remediation-cost.json` | `partial: true`; policy-pair half awaiting |
| 11 | `python3 harness/measure_d11.py . <run-id>` | `d11-full-vs-incremental.json` | pytest exit 0; V_i == V_c' in every drift case; negative control fails closed |
| 12 | `python3 harness/measure_d12.py . <run-id>` | `d12-independent-verification-accuracy.json` | confirmation 35/46 (76.1%), correction 11/46 (23.9%); excluded 318, 339, 341, 342 |

## 3. Generate the report

```
python3 harness/generate_report.py . <run-id>
```

Expected: `p10-evaluation-report-<run-id>.md` in the work dir.
Read it back. The cover states what is measured, what is
awaiting, and that overall P10 pass is NOT claimed in this run.

## 4. Verify (before reporting)

```
python3 harness/test_harness.py
```

Expected: all refusal/consistency checks pass. The checks assert:
no aggregate score anywhere in the report or records; no
originality / publication / patentability / live-AWS claim; no
"72 ms" quoted as recovery time; every measured record names
tree + machine + inputs + worker; every awaiting dimension names
its prerequisite; D1 matched counts equal the CSX-SRB agreement;
D3 `unknown` first at 4,097; D8 before/after counts match the
fixture expectations.

## 5. Independent re-run (MacBook, D4)

MacBook re-runs the same commands on the Mac checkout
(same run id with a `-mac` suffix, separate `runs/` dir) and rules
in an Addendum. VM and Mac times are reported separately, never
averaged. A dimension measured in the VM but not reproduced on
the Mac is NOT VERIFIED.

## Known failure modes

- `ModuleNotFoundError: backend...` from a driver: the driver was
  run without PYTHONPATH. The harness sets it via
  `common.tree_env()`; do not run drivers by hand without it.
- `ImportError: ASSUMPTIONS_ENVELOPE` from exposure: the eval
  tree was assembled with the P9 work tree's older exposure.py.
  Rebuild from the current `assemble_eval_tree.py` (it takes
  exposure.py from the P3 work tree, the matched set).
- D5/D6 fail on a missing `d01-d02-cases.json`: run step 1–2 first.
- A D12 count that does not match 35/46: the register changed.
  Read the new Addendum entries and update `measure_d12.py`'s
  table with the evidence cited — never edit the count by hand.
