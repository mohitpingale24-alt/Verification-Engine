# T2 pin — synthesize_containment + its helpers, via the cross-file closure

**Work dir:** `~/workspace/v4-work/p4-extend/gate17-discharge-work/`.
**2026-12-07. VM only, read-only on the Mac, no Mac touch (the Mac
is offline). MacBook verifies before anything lands.**

T2 was the live oracle-calling effect outside every pin:
`synthesize_containment` (called by pinned `Model._strategy`,
calls `model.plan_recovery`), invisible to the old same-module
closure check because of the function-local import plus the
plain-name call. The Gate 17 discharge work built the cross-file
closure that can see it. This delivery pins it.

## What was pinned

The extended table (`app/engine/containment.py`) grew by three
names, not one — and the closure is the reason:

1. **`synthesize_containment`** (the briefed pin). Pinning it
   alone left 4 closure violations, because the newly pinned
   function calls two unpinned helpers of its own:
   - `synthesize_containment` → `node_id` (same module)
   - `synthesize_containment` → `state_evidence` (same module)
2. **`node_id`** (`containment.py`'s own `node_id`, distinct from
   the already-pinned `common_recovery.node_id`). Listed in the
   exclusions as "helper of synthesize_containment (unpinned)".
3. **`state_evidence`** (called by pinned `timed._world_record`
   and `common_recovery.world_record`, and by
   `synthesize_containment` itself).

The analysis (§5) already said both helpers "stand or fall with
T2". They are part of the same oracle-calling effect, so all
three were pinned together. The brief's scope was the T2 gap;
the closure showed the pin was incomplete without the helpers,
and pinning only the headline name would have left O1-P2 failing.
This is recorded here rather than silently widened.

## Pins: old → new

| Pin | Old | New |
|---|---|---|
| Extended (reviewed) | `14004fbc032aa6da5684d5f1ab2b0ca7ec90b806576d72984bebe7396591f50d` (Gate 17 discharge work, 124 decls) | **`9c818f48c24750aae7ec093358cc88618fde6124557aff0976114ae98674117f`** (127 decls) |
| Engine | `a8e60c15…` | unchanged |
| App | `c7c727d1…` | unchanged |

For reference, the pin before the discharge work was
`a951bc8f…` (P8 extended table, Addendum 337, 120 decls). Two
re-pins in one day: 120 → 124 (entry-point models) → 127 (T2 trio).

## What changed in the scope

- `refinement_scope.py`: `app/engine/containment.py` now pins
  `('_coverage_complete', 'defender_candidates',
  'recovery_containment_status', 'synthesize_containment',
  'node_id', 'state_evidence')`. `REVIEWED_EXTENDED_FINGERPRINT`
  set to the new value; the comment records the pin history.
- `refinement_obligations.py`: the three names removed from
  `O1_PUBLIC_EXCLUSIONS` (81 → **78** exclusions;
  `app/engine/containment.py` now has an empty exclusion dict —
  no exclusions left for that file). `KNOWN_CROSS_FILE_GAPS` is
  now the **empty set**: the closure is clean, so O1-P2 passes
  only when the violation set is empty. The O1-P3 detail string
  records the new pin. **The module docstring was NOT edited**
  (per the brief): it still describes T2 as open and still
  carries the old wrong Lemma 3 counting (9 + wait). Both are
  owed corrections through MacBook verification. The comment
  above `O1_PUBLIC_EXCLUSIONS` (not the docstring) was updated
  to state T2 is closed, so the revised module does not contradict
  itself.
- `test_refinement_scope.py`: candidate pin `9c818f48…`, 127
  declarations, and the closure test is back to asserting zero
  violations (renamed to the original
  `test_extended_call_closure_has_no_unpinned_callee` — the
  fragment is closed again).
- `test_refinement_obligations.py`: pin references updated to
  `9c818f48…`.
- `manifests/`: both manifests re-based to the new pin (records
  re-run first: 42/42 + 33/33 matched; both check `current`).

## Verification (verify-tree, Mac files as of HEAD 7cce5b0)

- **126 tests passed:** 7 refinement-scope, 1 app-pin, 7
  obligations, 105 model tests (102 extended + 3
  recovery-properties), 6 z3-encoding.
- Validators re-run: **42/42 + 33/33 matched**.
- Both manifests check `current` with the new pin.
- Closure: **0 violations, 0 unresolvable, 0 exclusions used.**
  The fragment is closed under calls for the first time since the
  cross-file closure was built — there are no known gaps left in
  O1-P2.
- Engine and app pins unchanged (the T2 trio is in the extended
  table only).

## What this closes, and what it does not

- **T2 is closed** (pending MacBook verification of the re-pin):
  the live oracle-calling effect and its helpers are pinned, and
  the closure is clean.
- **O1 is now dischargeable on its own terms:** the per-exclusion
  argument is written, the entry-point models are pinned, the
  closure is clean, and all three pins recompute to reviewed
  values. What remains for O1 is MacBook's verification of this
  re-pin (and the one before it).
- **Gate 17 stays open.** What remains: O2's core
  (oracle⇒predicate implication — not dischargeable in the
  fragment), O2-P2's forced-timeout measurement, R3's
  restatement, and O3 findings 1/2/4 (fix or accept by recorded
  decision; finding 3 closed with this pin, since the containment
  token's construction is now pin-covered).
- **The obligations module docstring** still carries the old
  wrong Lemma 3 counting and now also a stale T2 description
  ("outside every pin", "T2 open"). Both are owed corrections
  through MacBook verification — not edited here, per the brief.

## Deliverables (updated in this dir; new files in `manifests/`)

- `refinement_scope.py` — T2 trio pinned (127 decls, new pin
  `9c818f48…`) + cross-file closure.
- `refinement_obligations.py` — 78 exclusions, empty known-gap
  set, O1-P3 new pin. Docstring untouched.
- `test_refinement_scope.py` — candidate pin `9c818f48…`, 127
  decls, closure test asserts zero violations.
- `test_refinement_obligations.py` — pin references updated.
- `manifests/` — both manifests re-based to the new pin.
- `per-exclusion-argument.md` — §5 updated (the live gaps are
  now pinned; the section records the closure).
- `gate17-discharge-work-note.md` — unchanged (the discharge
  work as delivered); this note is the T2 follow-up.
