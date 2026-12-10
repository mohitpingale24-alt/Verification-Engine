# P10 second run — eval-tree staging (Beta, 2026-12-08 ~07:00 IST)

Staged for Green Peas. The OFFICIAL rebuild (P6) happens after
the lab run, from the fresh pull — this is staging + a verified
dry run, not the run's tree. Nothing here touched Green Peas'
`eval-tree/` (first run), their `mac-checkout-20261208/`, or the Mac.

## What Green Peas already pulled (not duplicated)

`mac-checkout-20261208/` (Dec 8 ~06:45–06:55 IST): the full
Mac backend slice — backend inits, exposure/cut_sets/blast_radius/
counterfactuals/change_detection/requalification, engine/ (12 files),
validation package, both test files, the 3 demo inventories,
scripts/benchmark_csx_srb.py + CSX-SRB.md. Plus database.py,
main.py, worker.py, operational_lab.py, policy_synthesis.py for
the Fix A/B/C verification (in the same dir or verified from
uploads). Fix A/B/C are PRESENT in the Mac code; app down on
8021; no lab run yet — those are Green Peas' blockers, unchanged.

## What Beta verified about the staged files

Every staged file that has a live-Mac hash from this morning
matches it exactly: exposure 32e59e7d..., blast_radius 59ada072...,
cut_sets f4c289de... (the post-run change), manifests fba76b7f...,
recovery_properties c1157923..., extended models 4bcafcbe...,
external model 9c8d8e40..., validate_extended 3e89c5f3...,
validate_recovery f56959e2..., runner 14c2553a... (landed runner,
Addendum 355 — P6 requirement met), CSX-SRB.md 7bb3d828....

## The Mac assembler variant

`harness/assemble_eval_tree_mac.py` — P6 variant of
`assemble_eval_tree.py`, sourcing every file from
`mac-checkout-20261208/` (Mac paths recorded in provenance).
Same 35-file set + the 2 supporting files Addendum 364's Mac
tree adds (relationships.py + database.py — both already staged),
37 files total. Two adaptations do NOT apply to Mac files and
are recorded as such (asserted, not silently skipped):
validate_extended_recovery_models.py is already a package module;
test_p8_soundness.py is already schema 7. The runner hash is
asserted 14c2553a.... reference-benchmark.json comes from the
CSX-SRB landing (the recorded Mac reference, Addendum 364) —
NOT a checkout file.

Dry run (scratch dir, removed after): `eval tree: ... (37 files)`,
imports OK, exposure schema 7, 42 scenarios, 33 cases. Provenance
kept at `staging-check-provenance-20261208.json`.

## Hash check — CLOSED (Green Peas, 2026-12-08, Mac was up)

CORRECTION to the expectation above: the Mac's `csx-srb-results.json`
(checkout root, 3,462 B) hashes to **093ce9bf…** — exactly its pinned
hash from the Addendum 355 landing. It does NOT hash d88aa83e…; that
is **reference-benchmark.json**, a separate artifact (an earlier
reference run on the same Mac). The two files agree on every count
and structure field (42/42 + 33/33, same environment, same dataset)
and differ only in timing — the expected compare-counts-never-bytes
rule. So the tree's reference stands and no re-examination is needed.
The open item is closed. (Beta's earlier note wrongly expected
csx-srb-results.json to hash d88aa83e… — that hash belongs to the
reference artifact, not the checkout file.)

## Confirmation from Green Peas (2026-12-08 ~07:10 IST)

Green Peas compared this staging provenance against their run's
tree provenance (run-20261208-maclab1): the two trees are
BYTE-IDENTICAL — 37 files, same file set, zero hash diffs. The
staging check agrees with their build. They built the run's tree
from mac-checkout-20261208/ and measured D0–D6, D8, D9 (partial)
and D11 against it, by adding a mac-checkout mode to the runbook's
assemble_eval_tree.py (verified backward-compatible — VM mode
reproduces the first-run tree exactly). Either script produces the
same tree for the rebuild after the lab run. Suggestion (Max's
call, Green Peas already told him): keep the runbook's
assemble_eval_tree.py as canonical since the runbook names it,
with assemble_eval_tree_mac.py as the independent check. Beta
agrees — the independent check has now served its purpose.
The csx-srb-results.json hash remains the one open item (Mac
offline as of 07:10 IST; whoever is on the Mac when it returns
does the one upload + compare).

## Rebuild command (Green Peas, after the lab run)

```
python3 harness/assemble_eval_tree_mac.py ~/workspace/v4-work/p10-research-evaluation
```

Expected: `eval tree: ... (37 files)`, imports OK, exposure
schema 7, 42 scenarios, 33 cases. Then runbook §1 import check
with the dev venv python. If the lab run changed any staged
file (0028 applied, etc.), re-pull that file into
`mac-checkout-20261208/` first and re-verify its hash — the
assembler trusts the staged bytes.

## Still blocked (not Beta's)

App start on 8021 (Mohit has the start command), the lab run,
MacBook verification of the landings (no Addendum yet for the P9
lab, Fix A/B/C, or the proposals implementation), and the
Mac-network re-fetch route ruling (procedure + package staged
separately — see the dataset dir).
