# Gate 17 discharge work — 2026-12-07 (Butter, VM only)

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**Source analysis:** `../gate17-discharge-analysis.md` (§6 discharge
standard). **VM only, read-only on the Mac, no Mac touch. MacBook
verifies before anything lands. Gate 17 stays open.**

## What was done

Four items from the analysis, all dischargeable by defined bounded
work. O2's core (oracle⇒predicate implication), O2-P2's
sufficiency measurement (needs the forced-timeout measurement),
R3's restatement (a claim change for Mohit/MacBook), and the T2
pin (needs the cross-file closure first, then its own re-pin) were
explicitly NOT touched. The obligations module's docstring was NOT
edited (it still carries the old wrong Lemma 3 counting — flagged
in the analysis, owed through MacBook verification).

### (1) O1 — per-exclusion argument + pin the entry-point models

**Files:** `per-exclusion-argument.md`, `refinement_scope.py`,
`refinement_obligations.py`, `test_refinement_obligations.py`,
`test_refinement_scope.py`.

- The per-exclusion argument is written (one paragraph per group:
  49 remaining schema models, the 15 gaps_recovery execution-API
  names, constants/classes/reference-model labels, `world_order`,
  and the live gaps that are NOT discharged — `synthesize_containment`,
  `node_id`, `state_evidence`).
- **Correction to the brief.** The brief said "pin the Analyze API
  defaults (a change there currently moves no pin)". Checking the
  code showed the premise was wrong in the specifics: the bound
  defaults (`attack_depth` 3, `recovery_depth` 8, `max_states`
  20000, `timeout_seconds` 60) live in the `Bounds` class
  (`schemas.py:334-337`), which is **already pinned**. `Analyze`
  itself is `{contract_id, bounds: Bounds = default_factory(Bounds)}`;
  pinning it alone would have been theater. The actual hole was
  the other entry-point models whose fields the worker reads to
  decide engine behavior: `RecoverabilityJob.harden`
  (`worker.py:55`), `LocalLabJob.harden`, and `Harden.controls` /
  `Harden.weights` (`worker.py:66`). All four models are now
  pinned (extended table 120 → 124 declarations).
- **Re-pin implied (recorded):** extended pin
  `a951bc8f13957f9efb4850c121c11e7f5ca0d089db3b7a54d746d38cfcc01adf`
  → **`14004fbc032aa6da5684d5f1ab2b0ca7ec90b806576d72984bebe7396591f50d`**.
  Engine `a8e60c15…` and app `c7c727d1…` unchanged. The constant
  in the work-dir `refinement_scope.py` is set to the new value;
  it awaits MacBook verification before it counts as landed.
- The obligations module copy drops the four models from
  `O1_PUBLIC_EXCLUSIONS` (85 → 81 exclusions, 53 → 49 schema
  models) and updates the O1-P3 detail string. Its docstring was
  NOT touched (see the header note).

### (2) O1-P2 — cross-file closure

**Files:** `refinement_scope.py` (`check_call_closure`,
`_resolve_imported_module`, `_import_map`),
`refinement_obligations.py` (`KNOWN_CROSS_FILE_GAPS`,
`_check_o1_p2`), `test_refinement_scope.py` (closure test renamed
and re-asserted).

- The closure check now resolves calls into other pinned files
  through the declaration's import map (top-level imports plus
  function-local imports, relative and absolute). A call into a
  module that is not pinned stays out of scope; a name that is
  only re-exported by a pinned file is out of scope, never a
  violation. A call to a class resolves to `Class.__init__`, and
  a pinned class covers its `__init__` (the pin hashes the whole
  class node) — this fixed two false positives on the first run
  (`Authorizer.__init__`, `RecoveryGame.__init__`).
- **It surfaces exactly the 3 known gaps, no more, no less:**
  `_strategy` → `synthesize_containment` (T2),
  `world_record` → `state_evidence`,
  `_world_record` → `state_evidence`. 0 unresolvable, 0 exclusions
  used. No new surprises.
- O1-P2 now passes only when the violation set is EXACTLY that
  known set. A new violation (a new unpinned cross-file callee)
  or a missing one (a gap closed without updating the list) fails
  the premise — that is the tripwire working. Closing a gap means
  pinning the callee and removing it from `KNOWN_CROSS_FILE_GAPS`
  in the same change (T2 for `synthesize_containment` — its own
  re-pin, out of scope here).

### (3) O3 — per-caller handoff table + z3-encoding test

**Files:** `handoff-table.md`, `test_z3_encoding.py` (intended
Mac path `backend/tests/test_z3_encoding.py`).

- The handoff table covers all 16 production callers (the exact
  `KNOWN_CALLERS` list, read back from the module — not the
  summary's older list): what each calls, with what, and where the
  handoff precondition is checked. Checked at the boundary:
  worker job creation, main.py certificate route, formal_verification
  (422 on invalid model), hardening (fails closed), gaps_recovery
  (fingerprint gate). Constructed (check upstream): requalification,
  the engine internals, all validation callers.
- **Four findings, none a wrong-verdict path** (each fails as an
  exception or a failed run, not a silent wrong answer): (1) the
  worker re-validates nothing at the call; (2) no shape assertion
  on the `apply_controls` → recursive verify snapshot; (3) the
  containment token is never validated between unpinned
  `synthesize_containment` and pinned `RecoveryGame.enter` (closes
  with the T2 pin); (4) requalification does not validate stored
  scenarios before `build_transition_system`.
- The z3-encoding test compares the solver's optimum against
  brute-force enumeration over all subsets on small families
  (tricky family where greedy fails, singleton clauses, empty
  family, 30 seeded random families), plus the fallback path
  (deadline passed / z3 unavailable). **6 passed.** The solver's
  answer hits every clause and costs the brute-force optimum on
  every family; the fallback returns the minimum candidate.

### (4) O2-P3 — discharged (conditional on one MacBook check)

**Files:** `o2-p3-discharge.md`, `SHA256SUMS`, `manifests/`.

- Both manifests re-based to the new extended pin (their
  `extended_fingerprint` was `a951bc8f…`; both now record
  `14004fbc…`) after re-running the records: **42/42 and 33/33
  matched**. Both manifests check `current` in the verify-tree.
- The generator gap is closed: `SHA256SUMS` gains the one line
  for `formal/external_recovery_model.py`
  (`9c8d8e40…`, matching the rebased manifest's recorded
  dependency hash and the file in the tree). `sha256sum -c`
  verifies the new line OK and every other `formal/` entry OK.
- **Caveats.** The Mac went offline during this turn, so the live
  Mac `SHA256SUMS` was not re-read; the patch is derived from the
  workspace copy (whose hashes match the rebased manifest's
  Mac-verified hashes) — MacBook must verify the one-line
  addition against the live Mac file before landing. The workspace
  copy's two `refinement/` entries do not match their listed
  hashes — pre-existing staleness in that snapshot (it predates
  the P8 table, the rename, and the re-pin), not caused by this
  patch; flagged, not fixed here.
- O2-P3 is **discharged**, conditional on that MacBook check. The
  maintenance process (per-change re-runs enforced by tripwires;
  weekly full re-run manual by Mohit's choice) is defined in
  `o2-p3-discharge.md`.

## Verification (verify-tree, Mac files as of HEAD 7cce5b0)

- **126 tests passed:** 7 refinement-scope (incl. the renamed
  closure test asserting exactly the 3 known gaps), 1 app-pin,
  7 obligations, 105 model tests (102 extended + 3
  recovery-properties), 6 z3-encoding.
- Validators re-run: **42/42 + 33/33 matched**.
- Both manifests check `current` with the new pin.
- Extended pin `14004fbc…`, engine `a8e60c15…` unchanged, app
  `c7c727d1…` unchanged.
- Two tests initially failed and were fixed by updating the
  Mac's test expectations in the work dir (not by changing the
  code): `test_refinement_scope.py`'s hardcoded candidate pin
  (now `14004fbc…`, 124 declarations) and its closure test (now
  asserts the known set). The obligations tests passed once the
  manifests were re-based — their earlier failures were the stale
  manifests, which is the machinery working as designed.

## What is still open (Gate 17 stays open)

- **O2 core:** the oracle⇒predicate implication — not
  dischargeable in the fragment. Needs the independent 2.0
  reference checker, or a recorded decision accepting finite
  agreement as the standard.
- **O2-P2 sufficiency:** needs the forced-timeout measurement
  (separate measurement task).
- **R3 restatement:** a claim change for Mohit/MacBook to approve.
- **T2 pin:** pin `synthesize_containment` (and `state_evidence`)
  via the cross-file closure, then its own re-pin. The closure
  work in this delivery is the prerequisite; the pin itself is
  the next step.
- **O3 findings 1, 2, 4:** fix (add a check) or accept by a
  recorded decision naming them. Finding 3 closes with the T2 pin.
- **O1:** the per-exclusion argument is written and the
  entry-point models are pinned; O1 is discharged when the T2 pin
  closes the remaining gaps and MacBook verifies this re-pin.
- **The obligations module docstring** still carries the old
  wrong Lemma 3 counting (9 + wait) and now also a stale O1-P2
  description ("requires zero violations"). Both are owed
  corrections through MacBook verification — not edited here, per
  the brief.

## Deliverables in this dir

- `per-exclusion-argument.md` — O1 argument (corrected: the bound
  defaults were already pinned in `Bounds`; the four entry-point
  models were the real hole).
- `refinement_scope.py` — Analyze/Harden/LocalLabJob/
  RecoverabilityJob pinned (124 decls, new pin `14004fbc…`) +
  cross-file closure.
- `refinement_obligations.py` — 81 exclusions, O1-P2 known-gap
  set, O1-P3 new pin. Docstring untouched.
- `test_refinement_obligations.py` — pin references updated.
- `test_refinement_scope.py` — candidate pin `14004fbc…`, 124
  decls, closure test asserts the known set.
- `test_z3_encoding.py` — 6 tests, intended Mac path
  `backend/tests/test_z3_encoding.py`.
- `handoff-table.md` — 16 callers, 4 findings.
- `o2-p3-discharge.md` — O2-P3 discharge + maintenance process.
- `SHA256SUMS` — one line added (generator).
- `manifests/` — both manifests re-based to the new pin.
- `verify-tree/` — scratch, not a deliverable.
