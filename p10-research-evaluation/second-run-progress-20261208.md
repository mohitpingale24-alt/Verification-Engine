# P10 second run — progress 2026-12-08 (run-20261208-maclab1)

Run id: `run-20261208-maclab1`. Tree: 37-file Mac-checkout tree,
built 2026-12-08 ~07:00 IST from a read-only pull of the Mac checkout
(`mac-checkout-20261208/`, commit d905c69). Provenance mode
`mac-checkout`. Import check passes: imports OK, exposure schema 7,
42 scenarios, 33 cases, relationships + database import OK, CSX-SRB
runner hash `14c2553a…` OK.

## Tree vs the first-run (Addendum 364) tree

8 files differ from the VM sources (Mac is newer): engine
`recoverability.py`, `cut_sets.py`, `counterfactuals.py`
(hardened, imports `.relationships`), `requalification.py`,
`manifests.py`, `validate_extended_recovery_models.py` (already
package-style), `test_recoverability.py`, `test_p8_soundness.py`
(already schema 7). 2 files added: `relationships.py` +
`database.py` (counterfactuals.py imports `.relationships`, which
imports `.database`). Neither recorded adaptation was needed (both
already applied upstream in the Mac copies); provenance
`adaptations` is empty. Per the plan, the tree change means D0–D6,
D8 and D11 are re-run with this tree and this run id — no mixing
with the first-run tree.

## Harness changes (this run)

- `harness/assemble_eval_tree.py`: optional second argument
  `<mac-checkout-dir>`. Mac mode sources the Mac-derived files from
  the pull, adds relationships.py + database.py (37 files), and
  applies each adaptation only if the source still needs it.
  Verified: VM mode (no second argument) rebuilds the first-run
  tree exactly — 35 files, zero hash diffs against the first-run
  provenance. Beta's separate `harness/assemble_eval_tree_mac.py`
  produces a byte-identical tree (37 files, zero hash diffs against
  this run's provenance) — the independent cross-check. Max's call
  2026-12-08 ~07:12 IST: the runbook's `assemble_eval_tree.py` is
  canonical for the post-lab-run rebuild; Beta's script stays the
  cross-check.
- `harness/measure_d05_d06.py`: the D5 timing wrapper now accepts
  and forwards `allow_soft_optimizer` and records it per call (the
  Mac engine added that parameter; the old wrapper crashed with
  `TypeError: timed_killing_set() got an unexpected keyword
  argument 'allow_soft_optimizer'`). R1 guard line reference
  497-500 → 498-501 (the def grew one line).

## Engine finding (D5) — the Mac's recoverability.py changed

`_minimum_cost_killing_set` gained keyword-only
`allow_soft_optimizer` (default True). `verify_recoverability`
passes `allow_soft_optimizer=False`, so its killing-set calls
always take the bounded-enumeration fallback — the Z3 Optimize
path is unreachable from verify in this engine. First run: 8
calls, all `z3_optimal`. This run: 8 calls, all
`bounded_enumeration`, `allow_soft_optimizer` False, 0 timeouts,
8 fallbacks. Hardening unchanged (`verified_candidate`, total
cost 4.0, `protect-key:key-x`). All three demo verdicts unchanged
(trap violation, safe holds, shared-role violation). This is the
engine's behaviour, measured honestly — not a harness artifact.
MacBook ruled it — Addendum 397 (2026-12-08): `allow_soft_optimizer=False`
is INTENDED (safe), NOT a regression; do NOT revert it. It forces the
bounded-enumeration path, which respects the deadline, eliminating the
unbounded Z3 Optimize call from `verify_recoverability` — consistent with
the R1 fix and the Gate 17 hard-bound direction. Verdicts and hardening
unchanged. It IS a D5 measurement difference: the D5 baseline resets at
this engine change. The second-run numbers are valid for this engine; the
first-run numbers for that engine. They are NOT comparable. One caveat:
the reason for the change is not documented in the code — it should be,
at the call site (Mac-code follow-up, not Green Peas). Venv Z3 is now 5.5.0 (first run: 5.4.1);
Python 3.12.3 unchanged.

## Measured this run (VM, run-20261208-maclab1)

- D0 CSX-SRB: agreement 42/42 + 33/33, matches the Mac reference
  exactly. Runner 31.21 s (first run 11.39 s — machine load).
- D1: 75/75 matched, replay 93/93. D2: status 72/72, path differs
  10/24. Identical to the first run.
- D3: explicit complete to 4,096, `unknown` first at 4,097.
  Peak RSS 27.1 MiB (first run 15.5 — RSS is noisy; the state
  count is the criterion and it reproduces).
- D4: 250 replicas = 2,000 nodes / 1,500 edges / 500 findings,
  exactly at cap. Identical counts to the first run.
- D5: Z3 bounded-failure 42 calls, median 75.422 ms, max
  8,663.195 ms. Killing-set 8 calls, all bounded_enumeration
  (see engine finding above). D6: 42-case 64.7 MiB, 33-case
  57.0 MiB, CSX-SRB runner 64.6 MiB, trap 28.2 MiB (first run
  58.9 — the trap no longer runs Z3 Optimize), D4 250-replica
  27.6 MiB.
- D8: before 2 findings, after removing e1 2 findings, levels
  re-leveled to instance. GHSA 4 + PYSEC 4 size-1 cut sets.
  Identical to the first run.
- D9: partial — policy-pair half awaiting the lab. Demo
  killing sets: trap `["key:key-x"]` cost 1, safe null,
  shared-role `["key:key-x"]` cost 1, method
  bounded_enumeration.
- D11: pytest exit 0, 6 passed. Per-case equality `V_i == V_c'`
  holds in every drift case; negative control fails closed.
  Ratios are small-chain noise (S3 0.002 / 0.029, S6 2.533,
  multi-family 4.279) — not a speedup claim.
- D7/D10: awaiting (P9 lab run on the Mac). D9 policy-pair:
  awaiting. D12: NOT yet re-run — the script's table ends at
  Addendum 364; the register is at 1,934 lines through Addenda
  371/372. Extend the table with evidence, then re-run D12 last,
  against the register at run time. Never hand-edit the count.

Records: `runs/run-20261208-maclab1/` (13 files: D0–D11 +
`csx-srb-results.json` + `d01-d02-cases.json`). Record-level
harness checks 4–9 verified by hand against the records (the
full 11/11 harness run needs the report file, and report
writing is forbidden in this session — it stays pending).

## Still blocked

- App DOWN on 8021 (re-checked 2026-12-08 ~06:55 IST; no
  Terminal/Python running). Reported to the main chat twice.
  Green Peas must not start it.
- No P9 lab run/export on the Mac yet. The lab run must be
  driven on the landed Mac lab once the app is up.
- No Addendum verifies the P9 lab landing, Fix A/B/C, or the
  proposals implementation (code presence verified; MacBook
  ruling outstanding). D2 ordering is CONFIRMED by Mohit
  (upgrade > remove-component > undeploy, among candidates
  satisfying security, feasibility, recovery and the established
  optimization requirements) — the tie label is still absent
  from the Mac code.
- If the Mac checkout changes before the lab runs (re-pin, sbom
  fix, MacBook-verification fixes), rebuild the tree from a
  fresh pull and re-run D0–D6/D8/D11 against the new tree.

## Tree 2 — rebuild 2026-12-08 ~15:00 IST (checkout changed since the 07:00 pull)

The checkout changed after the morning pull: Hold 15 (re-bases),
Hold 17 (patch) and Hold 18 (cut-sets fix) landed. mtime + hash
check against the morning staging found 5 changed tree files
(28 others unchanged by mtime; the 3 demo fixtures byte-identical):

- backend/app/cut_sets.py f4c289de… → 22e70f65… (19,127 → 20,912 B,
  Hold 18: chain-witness prefilter, followed release findings with
  a HAS_SCAN guard). All hashes in this list are sha256; the
  cut_sets md5s are 1e25d71f… → 85367e53… (MacBook, two pulls).
- backend/app/requalification.py ec56fac7… → b8a7d737… (38,986 →
  41,868 B, Hold 15: Fix B advisory-reader fix — advisory deps
  resolve via (scan_id, advisory_id) from manifest facts, not
  db.get by advisory id; + _BOUNDED_RERUN_ACTIONS; reverify now
  passes hard_bound=True).
- backend/app/engine/recoverability.py 75d5fa0c… → dba90e9d…
  (41,325 → 41,988 B, Gate 17 Pkg 4: hard_bound threaded through
  _minimum_cost_killing_set / verify_recoverability /
  harden_recoverability; R1 guard now at line 488).
- backend/validation/validate_extended_recovery_models.py
  3e89c5f3… → c8cff08c… (5,042 → 5,566 B: solver failure now
  returns unknown instead of crashing).
- scripts/benchmark_csx_srb.py 14c2553a… → c83f4eaa… (4,682 →
  8,599 B, Hold 15 B3/B4: re-based runner — asserts to
  RuntimeError, builds a run manifest (M-1) via
  scripts.csx_srb_manifest; measurements untouched).

The re-based runner imports scripts.csx_srb_manifest (stdlib
only, sha256 d953857a…; _frozen_tree fails closed in a scratch
tree — commit "uncommitted-tree", migration head None,
fingerprints None), so the tree now includes it. The assembler
was updated (Mac mode only): the runner + manifest module come
from the Mac checkout; the doc and the reference still come from
the landed package. The D0 comparison reads counts and structure
only, so the manifest_id pointer the new runner adds is ignored.

New staging: mac-checkout-20261208-2/ (37 files). New tree:
38 files, adaptations [], import check passes, exposure schema 7.
Morning (tree-1) records archived to
runs/run-20261208-maclab1-tree1/ (13 records + provenance-tree1.json;
the provenance copy is Beta's staging provenance, byte-identical
to the morning tree per the cross-check — the morning
eval-tree/provenance.json was overwritten by the rebuild).

Re-measurements on tree-2 (run-20261208-maclab1, VM venv
Python 3.12.3, Z3 5.5.0): D0 42/42 + 33/33, matches ref;
D1 75/75, replay 93/93; D2 72/72, path differs 10/24;
D3 unknown first at 4,097; D4 250 replicas 2,000 nodes / 1,500
edges / 500 findings cap; D5 8 killing-set calls, all
bounded_enumeration, allow_soft_optimizer False, hard_bound
False, timeouts 0, fallbacks 8 (Z3 median 83.651 ms/call);
D6 peaks 64.5 / 57.0 / 64.7 / 28.4 / 27.5 MiB; D8 before 2,
after 2, levels ['instance'], GHSA 4, PYSEC 4; D9 demo part
unchanged (safe holds, shared-role + demo violation_found,
cheapest key:key-x cost 1); D11 pytest 6 passed. D7/D10
awaiting (P9 lab), D9 policy-pair awaiting, D12 not re-run.
Record-level harness checks 4–9 verified by hand against the
tree-2 records. Full 11/11 for this run id still needs the
report file (not written this session).

Harness fix found by the rebuild: measure_d05_d06.py's
timed_killing_set wrapper rejected the engine's new hard_bound
keyword (TypeError). The wrapper now accepts and forwards
hard_bound (default False) and records it, and the docstring's
R1 guard reference is corrected to recoverability.py:488.
