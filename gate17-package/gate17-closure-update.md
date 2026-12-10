# Gate 17 closure checklist — update from the fresh-Mac phase (2026-12-08)

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-takeover/`.
**Base:** `../gate17-discharge-work/gate17-closure-checklist.md`
(2026-12-07; Gate 17 open — 3 rulings + 2 Mac-blocked work items +
3 verifications). **VM only, no Mac touch. MacBook verifies before
anything lands. Gate 17 is NOT closed by this note — that ruling is
Max's, after MacBook verification.**

What changed since the base checklist: the Mac returned, fresh Mac
files were pulled (`mac-fresh/`, md5 list `mac-fresh-md5s.txt`), the
O2 Standard A reference checker and the formal fragment + certificate
modules were built and verified on the VM copy, the R3 conditional
restatement was adopted (wording only), and the hard-bound M5+M6
implementation patch is built, measured, and incorporated into the
integration package. Landing packages are assembled in
`integration-package/` (see
`integration-package/INTEGRATION-PACKAGE.md`).

## Pins (recomputed over the fresh tree, workstream B; re-verified after implementation)

| Pin | REVIEWED (recorded) | Fresh tree | After hard-bound implementation |
|---|---|---|---|
| Engine | `a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c` | same — **HOLDS**, no re-pin | same — **HOLDS** |
| Extended | `a951bc8f13957f9efb4850c121c11e7f5ca0d089db3b7a54d746d38cfcc01adf` | `d4983de3dba57e492c8d794005dd41eb47653de125c4dec3b99d0d269625b1cd` — re-pin owed | `ec54e7ea34d9b56e67d92d0856cc71a360d7d85d1a0976cd3573d1c725465caa` — **PROPOSED only** |
| App | `c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57` | `af0176ed61b66709b7cf1a85c9d977694813e415a41cc56b7594524b1ccd785d` — re-pin owed | same `af0176ed…` — re-pin owed |

Recomputed with `recompute_impl_pins.py`; control (unmodified
Addendum 368 tree) reproduces all three recorded pins exactly. Call
closure clean in both trees. Promotion of the extended pin
(`ec54e7ea…`) and the app pin (`af0176ed…`) from PROPOSED to REVIEWED
is **Max's decision** — neither is promoted by this note.

## What the fresh-file evidence now closes (or advances)

- **O2-P3 — discharged (condition now met).** The SHA256SUMS line
  `9c8d8e40…` (`formal/external_recovery_model.py`) was verified
  against the live Mac file: the fresh `next-increments/SHA256SUMS`
  (line 12) carries the entry and the hash matches the live file.
  The base checklist's condition ("MacBook verifies the one-line
  SHA256SUMS addition against the live Mac file") is satisfied by
  the fresh-file evidence; MacBook's confirmation of that match is
  still the verification step before it counts as landed.
- **O2 core — supported by independent agreement on 118 cases
  (fresh counts confirmed).** Standard A was decided and the
  independent reference checker built and re-run on the fresh Mac
  tree (workstream A): Layer 1 temporal 75/75 agree (42 generated
  scenarios + 33 extended models; 3 tampered lasso replays rejected
  by both sides), Layer 2 oracle 43/43 checker–engine agree, engine
  meets hand expectations 43/43, checker meets hand expectations
  43/43, atom leg 633 plan-status checks / 0 mismatches. The fresh
  `compare-results.json` (md5 `75f3c314…`, Addendum 411 correction)
  is a genuine fresh-engine run; layer1/layer2 are byte-equal to
  MacBook's independent fresh run (md5 `2fc6eb7f…`). The honest
  statement is "supported by
  independent agreement on 118 cases" — NOT "proved". Validators
  re-run fresh: 42/42 + 33/33. Nothing here changes the O2-P2/R1
  soft-timeout question — that is settled by the hard-bound work,
  not by this agreement.
- **Formal fragment + certificates — built (fresh: 716 passed).**
  `formal_fragment.py` (approved §B.1 grammar parser + evaluator
  for all 13 combinations) and `formal_certificate.py` (emitter +
  standalone verifier that recomputes, never trusts the recorded
  verdict) exist with tests: fragment + certificate **716 passed**
  on the fresh tree (overnight split 346 + 370), existing suites
  re-run with no regression (105 passed), validators 42/42 + 33/33,
  refinement suites 13 passed + 1 skipped (skip is
  `test_landed_manifests_were_stale`, by design), formal API test
  1 passed. No pinned file was touched by this work, so no re-pin
  is owed by it. What these files do NOT do: wire anything into
  the formal workbench. The workbench route for formula checks +
  certificate issue/verify is a NEW API surface, not designed — a
  separate MacBook decision, not invented here.
- **O3 findings — RE-VERIFIED on the fresh tree (Addendum 411
  correction).** The test was adapted to `_analysis_compute`
  (ruling: the test follows the Mac) and re-run 10/10 on the fresh
  baseline AND 10/10 on the hard-bound impl tree, per-test
  identical. Behaviour change ruled ACCEPTABLE by MacBook
  (Addendum 407: malformed job returns `unknown` and completes —
  the fail-closed verdict); adaptation verified PASS (Addendum
  409). The adapted test is landed on the Mac under Hold 15 as
  `backend/tests/test_o3_findings.py`.

## What stays open

- **R3 — open (restatement adopted, evidence Mac-blocked).** The
  conditional restatement is adopted ("the recovery workflow wins
  over the declared outcome set within the declared bounds" — lab,
  not cloud; "guaranteed" retired), but the wording edits are NOT
  applied (they need fresh Mac files + MacBook verification) and
  the lab evidence is Mac-blocked: P9 lab runs complete on the Mac
  (L10 fixed, L5/L7 adapted) and D8 (second agent re-runs the
  frozen inputs on another machine) are both still owed.
- **Hard-bound (O2-P2 / R1) — implemented + measured, pending
  MacBook verification.** The M5+M6 implementation patch is built
  against the fresh files and incorporated into the integration
  package (Package 4): 8 files, `patch -p1` from the checkout root,
  verified here to reproduce the implementation tree
  byte-identically. 13 hard-bound tests passed (6 M5 + 7 M6);
  measurement script exit 0, ALL PARTS PASS — hard-bound 0.3–0.4 ms
  vs 50 ms deadline, M6 P5/P8 unknown in ~6 s, no children left
  behind; validators 42/42 + 33/33 after the change. Extended pin
  moved to `ec54e7ea…` (PROPOSED only; promotion is Max's decision);
  engine pin holds; app pin unchanged (`af0176ed…`, PROPOSED).
  Until MacBook verifies the patch and the re-runs, the
  soft-timeout sufficiency ruling (base checklist item 4) is still
  owed — a hard bound is measured, not asserted.
- **App + extended re-pins — owed (values in hand).** Extended
  `a951bc8f…` → `d4983de3…` on the fresh tree → `ec54e7ea…` after
  the hard-bound implementation; app `c7c727d1…` → `af0176ed…`.
  Both new values are recorded as PROPOSED; promotion to REVIEWED
  is Max's decision. Engine `a8e60c15…` HOLDS, no re-pin.
- **O1-P3, O1, O1-P2, T2 "counts as landed" conditions — still
  pending MacBook verification of the re-pins** (extended PROPOSED
  `ec54e7ea…` after hard-bound, app PROPOSED `af0176ed…`; engine
  `a8e60c15…` holds; see the pins table above). O3 is closed
  (item 10, resolved). T2 stays open on the fresh tree — the
  trio is unpinned (120 declarations) and the rewritten docstring
  patch records that honestly instead of claiming closure.
- **Obligations docstring patch — REWRITTEN for the fresh file
  (Addendum 411 correction), ready, unapplied.** The first filed
  patch did not apply to the fresh file and its values were wrong;
  the rewrite corrects the scope description to the fresh values
  and records T2 as open. Needs MacBook clearance before
  application. Applying it moves no pin (the docstring is not part
  of any pin).

## Short list, updated

| # | What | Kind | Status now |
|---|---|---|---|
| 1 | MacBook verifies the re-pins (extended `a951bc8f…` → PROPOSED `ec54e7ea…` after hard-bound; app `c7c727d1…` → PROPOSED `af0176ed…`; engine `a8e60c15…` holds) + Max's promotion decision | Verification / ruling | Open |
| 2 | MacBook confirms the SHA256SUMS `9c8d8e40…` line against the live Mac file | Verification | Evidence in hand (fresh file); confirmation owed |
| 3 | O2 evidence standard (A / B / C) | Ruling | Decided: Standard A; checker built, fresh counts confirmed (L1 75/75, L2 43/43, atom 633/0) |
| 4 | Soft z3 timeout sufficient for O2-P2 / R1 | Ruling | Open — hard-bound implemented + measured; MacBook verification owed |
| 5 | R3 conditional restatement | Ruling | Adopted (wording); lab + D8 evidence owed |
| 6 | P9 lab runs complete on the Mac | Mac-blocked work | Open |
| 7 | D8 closes (second-machine re-run) | Mac-blocked work | Open |
| 8 | MacBook clears the docstring patch; applied + suite re-run | Verification | Patch rewritten for the fresh file, unapplied |
| 9 | Formal workbench route (formula checks + certificate issue/verify) | MacBook decision | Open — new API surface, not designed |
| 10 | O3 findings test adaptation | Ruling | RESOLVED — adapted, 10/10 both trees, Addenda 407/409, landed under Hold 15 |

**Gate 17 stays OPEN.** Nothing in this update declares it closed.
