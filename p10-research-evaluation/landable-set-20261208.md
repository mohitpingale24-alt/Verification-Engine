# P10 second-run landable set — 2026-12-08 (Green Peas)

Mohit's standing rule: once work is completed and verified, every
single thing goes to the Mac — nothing stays VM-only. This manifest
lists this session's completed + verified output for MacBook to
verify and port under a numbered hold. Green Peas does NOT port
anything itself.

## What this session completed + verified

1. P10 second-run readiness + literature-review completeness
   (reported to the main chat 2026-12-08 ~14:50 IST, ending
   YAYAYAY): harness 11/11 re-verified, D9 script unchanged +
   live pull proven + compat with Beta VM build and Mac
   implementation, lit review read in full (GreenShield [10]
   bibliographic gap resolved; Benabdelhafid + Chiu DOI caveats
   stand; Chiu citing neighbourhood still empty; venue-scope note
   + GreenShield-E2C candidate for MacBook ruling).
2. Second-run tree-2 rebuild + re-measurements (reported to the
   main chat 2026-12-08 ~15:30 IST, ending YAYAYAY): 5 tree
   files changed since the 07:00 IST pull, tree rebuilt (38
   files, adaptations [], import check passes), D0–D6/D8/D9-demo/
   D11 re-measured, all reproduce; record-level checks 4–9
   verified by hand. Harness fix: D5 wrapper now forwards
   hard_bound.

The second run itself is NOT complete: D7, D10, the D9
policy-pair half and D12 still await the P9 lab. This set is
this session's output only, not the whole P10 programme.

## Proposed Mac destination

`/Users/mohit/College/ERI-v4/p10-research-evaluation/` (new
directory at the checkout root, following the existing work-dir
pattern: p8-monitoring/, gate17-package/, hold16-refs/). No P10
directory exists on the Mac today (searched 2026-12-08). MacBook
decides the exact destination when porting under the hold.

## File list (VM path → Mac destination, size bytes, sha256)

Harness (2 files, updated this session):

| VM path | Mac destination | Size | SHA-256 |
|---|---|---|---|
| harness/assemble_eval_tree.py | p10-research-evaluation/harness/assemble_eval_tree.py | 15391 | e5de26180cd01e02fd3ac23aa3bf9bf3b373c58962e022929c13022fdb5886ec |
| harness/measure_d05_d06.py | p10-research-evaluation/harness/measure_d05_d06.py | 14825 | 71a80c44139f61c4e60697ae17367bc8f40a21b547161b4398369ce32ad87650 |

Harness change notes: assemble_eval_tree.py — Mac mode now takes
the runner + scripts/csx_srb_manifest.py from the Mac checkout
(the Mac's runner was re-based, Hold 15 B3/B4, and imports the
manifest module); doc + reference still come from the landed
package. measure_d05_d06.py — the D5 timing wrapper now accepts,
forwards and records hard_bound (Gate 17 Pkg 4 added the keyword
to the engine); R1 guard reference corrected to
recoverability.py:488.

Evidence + notes (2 files):

| VM path | Mac destination | Size | SHA-256 |
|---|---|---|---|
| harness-rerun-20261208.log | p10-research-evaluation/harness-rerun-20261208.log | 28 | 88cbac271eac6be1b75d46beb603089775cb8e180e6ef36ac25aaa36a48b1b96 |
| second-run-progress-20261208.md | p10-research-evaluation/second-run-progress-20261208.md | 10257 | 536a388df01b38f5699fed1fcfaad652fe80545134af8f7ac56567827b606f4a |

Current run records — tree-2 (13 files, runs/run-20261208-maclab1/):

| File | Size | SHA-256 |
|---|---|---|
| csx-srb-results.json | 3496 | 171af26873f508dc040832f01995eced0df3af71aa9af29f32ab4002adc11486 |
| d00-csx-srb-run.json | 5805 | 3b000e6acad5f52ebd3fceee644fc508b7fff44e7b37a32d13fac5dd6d319a2f |
| d01-d02-cases.json | 28917 | 67f6273d51a8578ed5ec9784e5e81cb4a13afb1b1a7ef91cd1cb8dcf67b583f8 |
| d01-verification-correctness.json | 2050 | ccbab86454180d33f610fe6e730bded7c06d7a3698406e16d7dbabdd55449283 |
| d02-explicit-vs-symbolic.json | 2328 | a7b9ca6cc13fc112c9d364f7342135892fde4cf9fbc4f04ef4b861a57ae9c3bf |
| d03-state-space-scalability.json | 3287 | 4fbf374729a760427a1533a384e6abfaad21f09926ae169aa7b60d6af2a02845 |
| d04-graph-scalability.json | 5406 | 27f18951647641568028df6010eda6651c24647d86198e04eab1c5f7cc431160 |
| d05-solver-runtime.json | 5491 | 155f433df56a1c225a0763e987d94da9787c0ae58c815a43b997286bdb0647fa |
| d06-memory-consumption.json | 2360 | 8f178a2a634307541e9447dbb2ed337e9eacb47a5c0277352779c00f8c2d7f59 |
| d07-constrained-vs-unconstrained.json | 1490 | bd35d3479121de7fad43f14379dcd4b088689e4b6570774cae20f1d7795a7968 |
| d08-exposure-reduction.json | 5783 | 399b32996e105ba793a21dc2e2be88eb29081095f8f37e29551b5031290b5545 |
| d09-remediation-cost.json | 2839 | 2a414975c12ceaecf0dde051338bd698fba544f40a7b497cd25f6bce0a8a34b5 |
| d10-recovery-preservation.json | 1626 | d78d3b82bf74859c71a95d58499ae8f1722288f400be32abdb9d8009a6d7b37c |
| d11-full-vs-incremental.json | 4279 | d1311e30e600a3205dbfe5fa3dfb8aab63f846c3943ee458af1813d9bcd9688a |

Note: d07 and d10 are the awaiting records (P9 lab L5/L7 and L8
prerequisites named); they are byte-identical to the tree-1
archive copies (same sha256), because the lab has not run yet.
The other 11 records are the tree-2 re-measurements.

Tree-1 archive (15 files, runs/run-20261208-maclab1-tree1/ —
the morning tree's records, superseded by tree-2, kept for the
audit trail):

| File | Size | SHA-256 |
|---|---|---|
| csx-srb-results.json | 3450 | d4bfc1b6fce327840271aa27f71ed8e3a1f204bc30a92bb59d5600c6a47f8f55 |
| d00-csx-srb-run.json | 5804 | 5fa8a733f72f5c5b4eed64327dee32289f782be45158bd880ee2dab44cd7fe46 |
| d01-d02-cases.json | 28906 | 3b0a0bb9705bc8a7cf7c5e115272c707d9d9b93b3d538f52e10b11f56cf0963e |
| d01-verification-correctness.json | 2053 | 82a559d98565e5b57181b9543a6f3e59fb0f1824b95248650fdc4eff191cdb4c |
| d02-explicit-vs-symbolic.json | 2331 | 14a00e6e058f11b188eec2560b8f061f3b8a8182fa7dc6533bd8acf45f86447d |
| d03-state-space-scalability.json | 3289 | 8991fb41809f32ed171951be5a30145dae88880259277f4ca457524bce5b27a3 |
| d04-graph-scalability.json | 5409 | 0af113a07668e4f15b1ba405744f4c184978fcffc93284a89d56800ad8f0cce1 |
| d05-solver-runtime.json | 5262 | 671a4149125a39ed568afba63a7a262d8b38796521fc50f5483047dd2903f868 |
| d06-memory-consumption.json | 2359 | f3a59b2d8a1601f365df9e4b56ef29990e37ad689311bc03aed53e7fa8be2b46 |
| d07-constrained-vs-unconstrained.json | 1490 | bd35d3479121de7fad43f14379dcd4b088689e4b6570774cae20f1d7795a7968 |
| d08-exposure-reduction.json | 5783 | 42ec4795fbfd0ac9ee43ddb0308aeb580cf358ae122dbf4da47b3601906d4c8e |
| d09-remediation-cost.json | 2839 | 4c9c690610ddfdfb587e77016338a3cc72318ffa984d1344336058862a0bcbbe |
| d10-recovery-preservation.json | 1626 | d78d3b82bf74859c71a95d58499ae8f1722288f400be32abdb9d8009a6d7b37c |
| d11-full-vs-incremental.json | 4280 | e9070e279dce62f71bdb2522eddfe38a7c1a236cd13bfe0948a2fc26ff16c81c |
| provenance-tree1.json | 13931 | 662449ba1b822125a0db83b8997a0f0fd61779b1b3b50e07857358cfad8e8cbb |

provenance-tree1.json is Beta's staging provenance, byte-identical
to the morning tree per the cross-check (the morning
eval-tree/provenance.json was overwritten by the tree-2 rebuild;
the morning tree is reconstructable from mac-checkout-20261208/
+ the landed CSX-SRB package).

Total: 32 files (2 harness + 2 evidence/notes + 13 current
records + 15 archive files). This manifest itself is the 33rd
file (landable-set-20261208.md); its own hash is recorded by
MacBook at port time.

## NOT in this set

- eval-tree/ — disposable, rebuilt from harness/assemble_eval_tree.py
  (38 files, tree-2; provenance.json inside it is the current tree's).
- mac-checkout-20261208/ and mac-checkout-20261208-2/ — pulls FROM
  the Mac, not output to it.
- harness/assemble_eval_tree_mac.py — Beta's independent
  cross-check script, not Green Peas' output.
- mac-back-20261207.flag, mac-back-20261208-r2.flag — watch flags.
- eval-tree-staging-20261208.md, mac-return-verification.md,
  staging-check-provenance-20261208.json — morning work, already
  reported; not this session's output.
- The two reports (readiness + lit-review completeness; tree-2
  rebuild + re-measurements) were delivered as main-chat messages,
  not files.

## Verification done (Green Peas, VM only)

- Harness 11/11 re-verified (log: harness-rerun-20261208.log,
  exit 0, 2026-12-08T09:22:28Z).
- Tree-2: 38 files, adaptations [], import check passes, exposure
  schema 7; runner c83f4eaa…, manifest module d953857a….
- Record-level harness checks 4–9 verified by hand against the
  tree-2 records (D0 42/42+33/33 = D1; D3 unknown first 4,097;
  D8 2→2 instance; D7/D10 awaiting with prerequisites; D9
  partial with policy-pair awaiting).
- Full 11/11 harness run for run-20261208-maclab1 still needs
  the report file (not written this session — report writing
  forbidden in the takeover session); record checks only.
- MacBook independent verification is the gate before anything
  counts as landed.
