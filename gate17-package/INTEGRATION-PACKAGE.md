# Gate 17 — integration package (landing-ready, VM only)

**Prepared:** 2026-12-08. **VM only — NOTHING in this package has been
ported to the Mac.** Mac checkout root for all target paths:
`/Users/mohit/College/ERI-v4`. Target directory for the new code files
is `backend/validation/` in every case: the fresh Mac tree
(`../mac-fresh/backend/validation/`) already holds the files these
modules build on (`recovery_properties.py`,
`extended_recovery_models.py`, `external_recovery_model.py`,
`refinement_obligations.py`, `refinement_scope.py`) and the validation
tests (`test_refinement_obligations.py`, `test_refinement_scope.py`);
none of the new files exists there yet. No GitHub push is involved.

**Corrected 2026-12-08 ~11:20 IST (Addendum 411):** Package 1
re-run genuinely fresh + `compare.py` de-hardcoded; Package 3 patch
rewritten for the fresh file; O3 resolved (Addenda 407/409, test
landed on the Mac under Hold 15). See the corrected sections below.

**Counts status: FRESH — verified by re-runs on the fresh Mac tree
(workstream A, `../mac-fresh-run/`, run 2026-12-08 ~07:30–08:00 IST;
fresh-engine re-run 2026-12-08 ~11:20 IST).**
Fresh counts, all re-run on the fresh tree:

- Validators: `validate_recovery_properties.py` **42/42 matched**,
  exit 0, 24.6 s; `validate_extended_recovery_models.py` **33/33
  matched**, exit 0, 1.1 s (checker `c1157923…`, models `4bcafcbe…`,
  match the fresh manifest).
- Reference checker: **L1 75/75, L2 43/43** (engine + checker meet
  hand expectations 43/43), **atom leg 633 checks / 0 mismatches**.
  Fresh `compare-results.json` (md5 `75f3c314…`) is the output of a
  genuine fresh-engine run (Addendum 411 correction — the first
  filed file, md5 `37a1ec3b…`, was a stale-engine artifact: the old
  harness hardcoded the stale backend path). Layer1/layer2 in the
  fresh file are byte-equal to MacBook's independent fresh run
  (Addendum 411, md5 `2fc6eb7f…`); the two files differ only in the
  `engine` / `provisional` labels, which the correction fixed.
  Per-case differences from the stale run: min-method notes read
  `bounded_enumeration` (fresh, `allow_soft_optimizer=False`)
  instead of `z3_optimal`, plus one F-TIE-1 tie note.
- Formal fragment + certificate tests: **716 passed** in 57 s.
- Refinement suites: **13 passed + 1 skipped** (7 scope + 7
  obligations collected; the skip is
  `test_landed_manifests_were_stale`, by design — it fires only when
  a pre-rebase manifest dir exists; the fresh tree has the rebased
  manifests, so it correctly skips).
- Formal API test: **1 passed** (second run; first run failed on the
  4 s verification deadline — cold spawn ~4.8 s on this VM vs the
  endpoint's 4 s budget; environment timing, not a verdict. Re-run
  warmer: 1 passed in 10.5 s).
- **O3 findings: RE-VERIFIED on the fresh tree.** The test was
  adapted to `_analysis_compute` (ruling: the test follows the Mac)
  and re-run 10/10 on the fresh baseline AND 10/10 on the
  hard-bound impl tree, per-test identical. Behaviour change ruled
  ACCEPTABLE by MacBook (Addendum 407: malformed job returns
  `unknown` and completes — the fail-closed verdict); adaptation
  verified PASS (Addendum 409). The adapted test is landed on the
  Mac under Hold 15 as `backend/tests/test_o3_findings.py`.

**Hard-bound patch status: INCORPORATED.** See Package 4 —
`hard-bound/hard-bound-implementation.patch` + note are in this
package. Implemented + measured on the fresh tree; MacBook
verification still owed.

## Pins (recomputed, workstream B, re-verified after implementation)

| Pin | REVIEWED (recorded) | Fresh tree | After hard-bound implementation |
|---|---|---|---|
| Engine | `a8e60c157154312c10af8d7e9d154db23225df99aad25852c2b4fe3d4e5e605c` | same — **HOLDS**, no re-pin | same — **HOLDS** |
| Extended | `a951bc8f13957f9efb4850c121c11e7f5ca0d089db3b7a54d746d38cfcc01adf` | `d4983de3dba57e492c8d794005dd41eb47653de125c4dec3b99d0d269625b1cd` — **re-pin owed** | `ec54e7ea34d9b56e67d92d0856cc71a360d7d85d1a0976cd3573d1c725465caa` — **PROPOSED only** |
| App | `c7c727d1b5dcfd220199625f3934432ceca456b9d2b6466fe8a0e3e11b347c57` | `af0176ed61b66709b7cf1a85c9d977694813e415a41cc56b7594524b1ccd785d` — **re-pin owed** | same `af0176ed…` — **re-pin owed** |

Recomputed with `../recompute_impl_pins.py` over the fresh tree and
again over the implementation tree (`../mac-fresh-impl/`); both
recomputations match the `PROPOSED_*` constants recorded in the
fresh `refinement_scope.py`. Control: recompute over the unmodified
Addendum 368 tree reproduces all three recorded pins exactly. Call
closure clean in both trees: 0 violations, 0 unresolvable,
0 exclusions used. Promotion of the extended pin
(`ec54e7ea…`) and the app pin (`af0176ed…`) from PROPOSED to
REVIEWED is **Max's decision** — neither is promoted by this
package. `REVIEWED_EXTENDED_FINGERPRINT` (`a951bc8f…`) was NOT
edited anywhere.

## Package 1 — O2 independent reference checker (Standard A)

| File (in `o2-reference-checker/`) | Target path (Mac checkout) | Size | md5 |
|---|---|---|---|
| `reference_checker.py` | `backend/validation/reference_checker.py` | 41,646 B | `7cf791691932955f96ff1f7f7c009f9d` |
| `cases_layer2.py` | `backend/validation/cases_layer2.py` | 36,669 B | `86baa3c914d54a868b94a3acbebf7b35` |
| `compare.py` | `backend/validation/compare.py` | 32,003 B | `f9cc61789dde34cc7193b3dff81b1180` |
| `compare-results.json` | `backend/validation/compare-results.json` | 37,399 B | `75f3c3141836cf07f1d6d33945f0ed5e` |
| `verification-note.md` | `backend/validation/verification-note.md` | 7,125 B | `d8d9fdcc2c91329c7b85dbe56d70e599` |

What each file is:

- `reference_checker.py` — the independent checker, written from the
  design doc + engine docstrings only (never read the engine bodies;
  never z3 — brute-force/DP hitting sets, pure BFS exploration).
  Implements the Layer 1 temporal checks and the Layer 2 2.0 oracle
  (plan construction, hitting-set computation, witness replay).
- `cases_layer2.py` — the 43 Layer 2 cases (acceptance trap/safe/
  shared, raw-trap, O3 fixtures, composition fixtures, trap
  mutations).
- `compare.py` — comparison harness: engine vs checker vs hand
  expectations, cross-replay of each side's witness through the
  other side, plus the atom leg. The harness may import the engine;
  the checker may not (independence boundary).
- `compare-results.json` — full per-case results from the genuine
  fresh-engine run (Addendum 411 correction). Layer 1 75/75 agree
  (42 scenarios + 33 extended; 3 tampered lasso replays rejected by
  both); Layer 2 43/43 checker–engine agree, 43/43 engine meets hand
  expectations, 43/43 checker meets hand expectations; atom leg 633
  plan-status checks / 0 mismatches. Labels are honest now:
  `"provisional": false` and `engine` is the actual fresh backend
  path. Layer1/layer2 are byte-equal to MacBook's independent fresh
  run (Addendum 411, md5 `2fc6eb7f…`).
- `verification-note.md` — the verification record: the honest
  statement ("supported by independent agreement on 118 cases", NOT
  a proof), the findings (F-TIE-1/F-TIE-2 min-cost tie quirks, the
  corrected verdict rule e′, destination flags falsify, association/
  authority/validation/key-repair semantics), the independence
  boundary, and the 5 open spec questions. **Updated since package
  assembly (re-synced from the source):** now carries the MacBook
  Addendum 380 validator-flake caveat — the 42-case validator flaked
  once, 40/42 in 1 of 4 MacBook runs, the two widest cases hitting
  the shared 30 s deadline under load; 42/42 is the normal result;
  the flake is a validator robustness caveat, not a defect. The
  validator was not changed to hide it.

Not included (deliberately): `compare-results-overnight.json` from the
source dir is the STALE-engine run (md5 `37a1ec3b…`) — kept in the
source dir as the pre-correction record, not duplicated here;
`probe/engine_outputs.json`
(25,041 B, recorded engine outputs used during probing) stays in the
source dir as working evidence and is not a landing file.

MacBook must verify:

- The checker is genuinely independent (spec + docstrings only; no
  engine code copied) and the 5 open spec questions are recorded,
  not silently resolved.
- All three files land in the SAME directory (`backend/validation/`)
  — `compare.py` does flat imports (`import reference_checker`,
  `from cases_layer2 import build_cases`).
- **VM-specific path — FIXED in the Addendum 411 correction, not a
  landing re-point:** `compare.py` used to hardcode the VM backend
  path at line 35 (that hardcode is what produced the stale-engine
  artifact). It now resolves the engine from `CSX_BACKEND`
  (default: the checkout's own `backend/`, the parent of the
  harness's directory) and the recorded 42-case crosscheck from
  `CSX_CROSSCHECK_JSON` (default: the engine tree's
  `validation/property-crosscheck.json`). On the Mac, run it with
  both unset — the defaults resolve inside the checkout — or set
  `CSX_CROSSCHECK_JSON` if the Mac's record file lives elsewhere.
- **Stale banner — FIXED in the Addendum 411 correction:** the
  harness now prints the actual engine path instead of the hardcoded
  `PROVISIONAL` banner, and the module docstring describes the fresh
  engine. The counts were never provisional as counts; the banner
  was stale text.
- The fresh re-run reproduces (or is reported against) L1 75/75,
  L2 43/43, atom 633/0. Any divergence is reported, not smoothed over.

Numbered hold + go-ahead must cover: copying the 5 files to
`backend/validation/`; running the harness on the Mac and recording
the fresh counts.

## Package 2 — formal verification modules (fragment + certificates)

| File (in `formal-verification/`) | Target path (Mac checkout) | Size | md5 |
|---|---|---|---|
| `formal_fragment.py` | `backend/validation/formal_fragment.py` | 16,490 B | `de3a8395538fd1c3e6e91129fffce5ea` |
| `formal_certificate.py` | `backend/validation/formal_certificate.py` | 9,718 B | `a6cbf1517edea25d8f23969eac952916` |
| `test_formal_fragment.py` | `backend/validation/test_formal_fragment.py` | 14,140 B | `337552861b9668fb64b8cb56b561e9e2` |
| `test_formal_certificate.py` | `backend/validation/test_formal_certificate.py` | 7,721 B | `db50b630c54f7be90f9b441838268c89` |
| `note.md` | `backend/validation/formal-verification-note.md` | 4,878 B | `1101687f6e0a56d66d2384f64914e545` |

What each file is:

- `formal_fragment.py` — formula parser for exactly the approved
  §B.1 grammar (EF/AF/AG over goal/failure/not failure/deadlock,
  EF<=k failure, k in 0..32) + full-fragment evaluator for all 13
  combinations under the §B.2 stuttering semantics, with witness/
  lasso evidence for every verdict. §B.3 items (nested operators,
  until/release, past operators, fairness, real-time bounds,
  probabilities, first-order predicates, infinite-state systems)
  are REJECTED with a named reason, never silently approximated.
- `formal_certificate.py` — certificate emitter + standalone
  verifier. A certificate records formula, model_id, system SHA-256,
  system summary, checker file pins, the full evaluation, the replay
  result, bounds, scope/fairness. The verifier never trusts the
  recorded verdict: it recomputes the system hash, re-runs the
  evaluator, compares verdict + evidence, and replays both the
  recorded and the recomputed evidence.
- `test_formal_fragment.py` — parser accept/reject, agreement with
  the checker on 42+33, hand-computed expectations for the 8 new
  formulas, tampered evidence must not replay, unknown on bound
  exceed. **Fresh: 716 passed combined with the certificate tests
  (overnight split was fragment 346 + certificate 370; the fresh
  run reported a combined total).**
- `test_formal_certificate.py` — certificate tamper cases,
  determinism, unknown on bound exceed, ValueError on invalid
  systems. **Fresh: 716 passed combined (see above).**
- `note.md` (landed as `formal-verification-note.md` — renamed at
  landing so it does not collide with any other `note.md`) — the gap
  analysis (a: grammar was prose only; b: AG φ partial; c: replay
  exists for the 5 old formulas; d: no formal-property certificate
  existed; e: UNKNOWN on bound exceed exists), what was built, the
  verification numbers, and what this does NOT prove (finite
  agreement and replay validity only).

What these files do NOT wire in (explicit): **nothing in this package
touches the formal workbench.** The workbench route for formula checks
+ certificate issue/verify is a NEW API surface, not designed here —
  flagged as a separate MacBook decision. Do NOT invent it. The Mac's
  landed workbench (`backend/app/formal_verification.py` +
  `backend/tests/test_v4_formal_verification_api.py`, present in the
  fresh tree) is untouched by these files, and no wiring to it is
  proposed. These modules also touch no pinned file, so no re-pin is
  owed by this package.

MacBook must verify:

- The two modules + two test files, and the re-run of the 42/33
  validators + 105 existing tests on the fresh Mac files (no
  regression).
- All four `.py` files land in the SAME directory
  (`backend/validation/`) — `formal_certificate.py` does a flat
  `import formal_fragment`, and both test files do flat imports of
  the modules; the validation dir must be on `sys.path` as the
  existing validation tests already arrange.
- **VM-specific path — must be re-pointed at landing, not used as
  is:** both test files insert `../../r2-obligations-mac` into
  `sys.path` (fragment lines 19–21; certificate lines 22–24). That path does not exist on the Mac.
  MacBook re-points it at the Mac checkout root (or the equivalent
  Mac-side arrangement) and re-runs: fragment 346, certificate 370.
- The §B.3 rejection list is honoured (no silent approximation).

Numbered hold + go-ahead must cover: copying the 5 files to
`backend/validation/` (with `note.md` renamed to
`formal-verification-note.md`); re-pointing the test `sys.path`
lines; running both test files + the 105-test regression set on the
Mac. It must NOT cover any workbench route — that needs its own
decision first.

## Package 3 — obligations docstring correction patch

| File (in `docstring-patch/`) | Applies to (Mac checkout) | Size | md5 |
|---|---|---|---|
| `obligations-docstring-correction.patch` | `backend/validation/refinement_obligations.py` | 1,893 B | `804bde996c527b274d3babcbae6e764f` |

Status: **REWRITTEN for the fresh file (Addendum 411 correction),
ready, UNAPPLIED, needs MacBook clearance before application.**
The first filed patch did NOT apply to the fresh file
(`git apply --check` failed at hunk 1) and its values were wrong
for it — it was written against the VM copy. What the rewritten
patch does: corrects the module docstring only — the scope
description to the fresh values (390 lines, 120 declarations,
extended REVIEWED `a951bc8f…`, app REVIEWED `c7c727d1…`
re-pinned from `657eec52…`, with PROPOSED `af0176ed…` recorded
and promotion owed with the hard-bound landing), and records T2
honestly as OPEN on this tree (the old patch's "T2 is closed"
claim is false on the fresh tree: the trio is unpinned, the
extended table is 120 declarations, and the file's own code says
"T2 open" — adding them would move the pin, which is MacBook's
decision). The Lemma 3 hunk is dropped: the fresh file already
carries the resolved counting (lines 40–48). Verified:
`git apply --check` clean against the pristine fresh file (md5
`99663ddf…`); refinement suites re-run with the patch applied:
**13 passed + 1 skipped**, same as the fresh baseline. **Applying
it moves no pin — the docstring is not part of any pin.**

MacBook must verify: the patch applies cleanly to the fresh Mac
`refinement_obligations.py` (fresh md5 `99663ddf1c4fa21cb3b68c77eae7c39b`
in `../mac-fresh/mac-fresh-md5s.txt`); then it is applied and the
suite re-run.

Numbered hold + go-ahead must cover: applying this one patch to
`backend/validation/refinement_obligations.py` and re-running the
suite. Nothing else.

## Package 4 — hard-bound M5+M6 implementation patch

| File (in `hard-bound/`) | Size | md5 |
|---|---|---|
| `hard-bound-implementation.patch` | 50,738 B (1,035 lines) | `6db8015889a22cdeed9381b80cebcb05` |
| `hard-bound-implementation-note.md` | 16,485 B | `19c0c5c7dd7c11a1eee999c886aad3c9` |

Status: **implemented + measured on the fresh tree (VM only);
MacBook verification still owed. NOT included as a REVIEWED change
— the new extended pin is recorded as PROPOSED only.**

What the patch does (8 files, unified diff `mac-fresh-run/` →
`mac-fresh-impl/`, applies with `patch -p1` from the ERI-v4
checkout root — verified here: a scratch copy of the base + the
patch is byte-identical to `mac-fresh-impl/`):

| File in patch | Target path (Mac checkout) |
|---|---|
| `backend/app/engine/recoverability.py` | same (M5: `hard_bound` flag threading; `_minimum_cost_killing_set` / `verify_recoverability` / `harden_recoverability`) |
| `backend/app/worker.py` | same (M5 call sites + M6 P5 dispatch rewire) |
| `backend/app/requalification.py` | same (M5 call site + M6 P8 dispatch rewire) |
| `backend/validation/refinement_scope.py` | same (`PROPOSED_EXTENDED_FINGERPRINT` updated to the recomputed value; `REVIEWED_*` untouched) |
| `backend/validation/test_refinement_scope.py` | same (`CANDIDATE_EXTENDED_PIN` updated; `PREVIOUS_REVIEWED_EXTENDED_PIN` untouched) |
| `backend/tests/test_hard_bound_m5.py` | same (**new**, 228 lines) |
| `backend/tests/test_hard_bound_m6.py` | same (**new**, 274 lines) |
| `next-increments/SHA256SUMS` | same (two new test-file entries) |

Verified numbers (all on `mac-fresh-impl/`):

- Hard-bound tests: **13 passed** (6 M5 + 7 M6).
- Measurement script (`measure_hard_bound.py`, stays in
  `../hard-bound/` — NOT in the patch; its in-tree landing
  location is undecided, MacBook's call): **exit 0, ALL PARTS
  PASS** — hard-bound 0.3–0.4 ms vs 50 ms deadline
  (`bounded_enumeration` cost 227; control `z3_optimal` cost 97 in
  14.3 s); verdict identity holds/violation identical; M6 P5
  unknown in ~6 s; M6 P8 unknown in ~6 s; no children left behind
  either run.
- Validators after the change: **42/42 + 33/33**, exit 0.
- Refinement suites: **13 passed, 1 skipped** (same as the fresh
  baseline). Formal tests: **716 passed**.
- Pins after implementation: engine `a8e60c15…` HOLDS; extended
  `ec54e7ea34d9b56e67d92d0856cc71a360d7d85d1a0976cd3573d1c725465caa`
  (PROPOSED only); app `af0176ed…` (PROPOSED only, unchanged by
  this patch). Exactly 3 extended declarations changed, all in
  `app/engine/recoverability.py`; app table 0 changed.

MacBook must verify:

1. The M5 flag threading and the three `hard_bound=True` call sites
   (worker plan-sets + reverify, requalification reverify) — in
   particular that `allow_soft_optimizer=False` still stands at the
   `verify_recoverability` call site (O2-P2 requires it).
2. The P5 dispatch rewire: the split bound replaces the whole-job
   `run_with_deadline` bound; confirm the timeout unknown stage
   `"synthesis"` (plan open question #2) and that the parent-phase
   DB reads running in-process is acceptable.
3. The P8 dispatch rewire: production now routes through
   `_run_p8_rerun_bounded`; confirm the 300 s whole-job cap (plan
   open question #3) and recording capped reruns as `unknown` /
   `stale`.
4. The test-only dotted-path seams (`_compute` / `_runner`) — plan
   open question #4 (values are Python arguments, never job params).
5. The two M5 test-fixture corrections (holds fixture has no killing
   sets; harden returns the hardened result when a candidate
   verifies) — both verified against the stale tree as pre-existing
   engine behaviour, not implementation drift.
6. The new extended PROPOSED pin `ec54e7ea…` and whether it is
   promoted to REVIEWED (with the app PROPOSED `af0176ed…`).
7. The `extended-crosscheck.manifest.json` re-record after
   promotion.
8. Re-run on the Mac: the 13 hard-bound tests, the measurement
   script, validators, refinement suites, formal tests, and the
   full backend suite (expect the Mac count + 13, 0 failed).

Numbered hold + go-ahead must cover: applying
`hard-bound-implementation.patch` (`patch -p1` from the ERI-v4
checkout root) to the 8 files above; the pin promotion decision
for the extended pin (PROPOSED `ec54e7ea…` → REVIEWED or not) —
NOT included in this patch as a REVIEWED change; the measurement
script's in-tree landing location; the Mac-side re-runs listed in
item 8 above before anything counts as landed.

## Closure update

`gate17-closure-update.md` (also at `../gate17-closure-update.md`) —
which items the fresh-file evidence now closes (O2-P3 discharged;
O2 supported by independent agreement on 118 cases, fresh counts
confirmed; formal fragment + certificates built, 716 passed;
hard-bound implemented + measured, pending MacBook verification),
which stay open (R3 lab evidence Mac-blocked; O3 test adaptation
ruling; app + extended re-pins owed — promotion is Max's decision).
**Gate 17 is NOT declared closed** — that ruling is Max's after
MacBook verification.

## Open items (not TBCs — explicit decisions owed)

- **O3 findings — RESOLVED.** Adapted test re-verified 10/10 on both
  trees; behaviour change ruled ACCEPTABLE (Addendum 407);
  adaptation verified PASS (Addendum 409); test landed on the Mac
  under Hold 15.
- **Pin promotions (Max's decision):** extended PROPOSED
  `ec54e7ea…` and app PROPOSED `af0176ed…` → REVIEWED or not.
- **MacBook decisions:** formal workbench route (new API surface,
  not designed); measurement script's in-tree landing location;
  timeout unknown stage `"synthesis"` vocabulary; 300 s job cap;
  dotted-path seams; `extended-crosscheck.manifest.json`
  re-record after promotion.
- **MacBook verifications:** every package above, before anything
  counts as landed.

## Verification / hold summary (all packages)

- MacBook verifies every package above before anything counts as
  landed. No file in this package moves to the Mac without its own
  numbered hold + explicit go-ahead for that touch.
- One VM-specific path re-point remains a MacBook step at landing:
  Package 2 test `sys.path` lines. Package 1's harness path was
  fixed by design in the Addendum 411 correction (env var +
  checkout-relative default) — no re-point owed.
- The stale PROVISIONAL banner in `compare.py` and the stale
  `"provisional": true` / engine labels inside
  `compare-results.json` were FIXED in the Addendum 411 correction,
  not flagged-and-left: the harness prints the real engine path and
  the filed results file carries honest labels.
