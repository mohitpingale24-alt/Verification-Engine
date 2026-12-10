# P5 app pin integrated into the R2 refinement file — prepared patch

**What this is.** The integration the P5 implementation note (§10) and
the R2 note both owed to the R2 owner: the P5 app pin
(`APP_SEMANTICS` + pin `e3743acc…`) now lives in the R2
`refinement_scope.py`, and the manifest checker can verify it. This
is a **prepared patch, VM only** — nothing has landed, nothing is
reviewed, and the pin is named `APP_PROPOSED_FINGERPRINT` on purpose.

**Work dir:** `~/workspace/v4-work/p4-extend/r2-app-pin/`. Patch bases
are the Mac's landed R2 files, verified byte-identical to the VM
delivery before editing (md5s match the files uploaded from
`/Users/mohit/College/ERI-v4/runtime/qualification/resume-243bd37/
next-increments/refinement/`).

## Deliverables

| File | Contents |
|---|---|
| `refinement_scope.py.patch` (7,473 B) | Patch vs landed R2 `refinement_scope.py` |
| `manifest.py.patch` (3,028 B) | Patch vs landed R2 `manifest.py` |
| `test_refinement_scope.py.patch` (7,230 B) | Patch vs landed R2 test file |
| `test_manifest.py.patch` (5,192 B) | Patch vs landed R2 test file |
| `patched/` | Full integrated files (refinement_scope.py 21,745 B; manifest.py 5,922 B; test_refinement_scope.py 19,489 B; test_manifest.py 10,079 B) |
| `base/` | Unmodified landed R2 files (patch bases) |
| `verify-tree/` | Scratch overlay the tests ran in (NOT a deliverable) |

Patches apply with `patch -p1` from the repo root; path labels are
`backend/validation/...` per the R2 convention (the landed path is
`runtime/qualification/resume-243bd37/next-increments/refinement/`;
content is identical, only the label differs — MacBook to confirm at
apply time). All four patches verified to apply cleanly to the base
copies and reproduce `patched/` byte-for-byte.

## What it adds

- **`APP_SEMANTICS`** (2 files, 67 declarations), verbatim from the
  P5 candidate: `app/policy_synthesis.py` (60 top-level names — the
  whole module, mapping table and bound constants included, so a
  bound change is a T3 fingerprint change) and
  `validation/recovery_properties.py` (7 names).
- **`APP_PROPOSED_FINGERPRINT = e3743acc…`** — the candidate's value,
  recomputed here over the Mac's files (see Verification). It is
  deliberately NOT named `APP_REVIEWED_FINGERPRINT`: P5 is with
  MacBook for verification and nothing in this file is reviewed.
- **`app_refinement_fingerprint(backend_dir)`** and
  **`app_refinement_review_scope(backend_dir)`**. The scope's state
  is `proposed` on a match — deliberately not `conditional_review` —
  and `requalification_required` otherwise (or when files are
  missing). The reference key is `proposed_fingerprint`, not
  `reviewed_fingerprint`.
- **Call-closure exclusions** for `app/policy_synthesis.py`
  (`hashlib`, `json`, `time`, `z3`; no same-file exclusions), verbatim
  from the candidate. The `recovery_properties.py` entry already
  existed in the R2 file and is byte-identical to the candidate's, so
  it is untouched.
- **Manifest checker support** (closes the R2 note's "app-pin
  verification gap"): `check_manifest` now verifies a recorded app
  pin when a backend dir holding `app/policy_synthesis.py` is
  supplied — `current` on match, `stale` on mismatch or unreadable
  module, `not_recorded` when the entry records no app pin,
  `unchecked` with no backend dir. `not_recorded` never stales a
  record on its own. A stale app pin stales the record, like the
  engine and extended pins.
- **Tests:** 5 new scope tests (pin matches proposed; mapping-table
  change trips it; missing file gives `None`; whole-module coverage;
  app call closure; app cross-file imports) + 1 new manifest test
  (all four app states, including module-edit staling). The resolves
  test now covers all three tables.

## What it does NOT move

- Engine pin `761418ac…` and extended pin `c2365767…` — **unchanged**.
  Their tables are untouched; the two existing pin tests are the
  no-move proof (both pass). Old pin `a8e60c15…` preserved.
- The delivered R2 manifests — untouched (`app_fingerprint: null`).
  They check `current` with the new checker, reporting
  `not_recorded` for the app pin: the records claim no app pin, which
  is correct — they were written before P5 existed.
- The reconciliation the R2 note owed is done here, in the file:
  `recovery_properties.py` now carries the identical 7 declarations
  in both `EXTENDED_SEMANTICS` and `APP_SEMANTICS` (same file, same
  declarations, two tables with different scopes). Both pins are
  computed over the same file content; there is no conflict, only
  duplication by design.

## Verification (all run here, VM only)

- **Full suite: 22 passed** in the verify-tree overlay
  (`test_refinement_scope.py` 15 + `test_manifest.py` 7). That is the
  16 R2 tests — all still passing, unchanged — plus the 6 new ones.
- **Pins recompute from the patched module:** engine `761418ac…`,
  extended `c2365767…`, app `e3743acc…` — all match. The app pin was
  computed over the assembled backend dir the candidate test defines:
  the P5-delivered `policy_synthesis.py` (dev-v4 copy byte-identical
  to the P5 stage copy, md5 `63c378c2…`) + the temporal checker as
  the Mac file stands (`p5-policy-synthesis/mac-reads/`).
- **Change detection:** a mapping-table edit (`"falsified_by"` →
  `"falsified_when"`) trips the app pin to `requalification_required`
  and stales a manifest recording the proposed pin.
- **Closure:** the R2 strengthened closure helper was run over the
  app files first and flags nothing — the app classes have no
  self-calling methods that would need individual method pins — so
  the app tests reuse the R2 helper, one helper for all three tables.
- The 42/33 crosscheck regression suites were not re-run: no engine
  or validation file was touched, only the refinement dir files and
  their tests.

## What still gates it

- **MacBook's P5 verdict.** If the verdict changes
  `policy_synthesis.py` in any way, the app pin moves and
  `APP_PROPOSED_FINGERPRINT` must be recomputed — never carried
  forward silently. Only after MacBook confirms the P5 app pin does
  `APP_PROPOSED_FINGERPRINT` become `APP_REVIEWED_FINGERPRINT` and
  the scope state `proposed` become `conditional_review`. That rename
  is a one-line change plus the state string; it is NOT made here.
- **MacBook verification of this patch** before anything lands.
- **Landing** (needs the Mac hold/go-ahead process): apply the four
  patches to
  `runtime/qualification/resume-243bd37/next-increments/refinement/`,
  then run the full suite on the Mac (22 tests). Env vars for the
  tests: `CSX_REFINE_QUAL_ENGINE` (engine dir) plus
  `CSX_R2_GAPS_RECOVERY`, `CSX_R2_SCHEMAS`,
  `CSX_R2_EXTERNAL_MODEL`, `CSX_R2_RECOVERY_PROPERTIES`,
  `CSX_REFINE_QUAL_POLICY_SYNTHESIS`, `CSX_R2_MANIFESTS`,
  `CSX_R2_V4_WORK`. The R2 manifests need no change at landing.
- Gate 17 stays open; the app pin discharges nothing (same standing
  as the R2 pins: detection, not proof).
