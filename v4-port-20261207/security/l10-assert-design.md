# L-10 fix design — replace the `assert`s in both runners with explicit checks

**Finding:** L-10 (security review 20261207b, §6, Low) — both runners
use `assert` for control expectations; under `python -O` the checks
vanish. `csx-srb-landing/scripts/benchmark_csx_srb.py`
(`state_controls`, `graph_controls`: `assert explicit["status"] ==
...`, `assert not result["findings"]`) and
`csx-srb-benchmark-landing/csx_srb_benchmark.py` (every family
asserts its hand-computed expectation). The runners are documented to
run with normal python, not `-O`, but a benchmark runner whose job
is to fail loudly should not depend on assertions being enabled.

**Fix (from the review):** replace the control assertions with
explicit checks that raise `RuntimeError` naming the case.

**Design only.** No code, no manifest changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. The inventory — every assert site (22), with file, line, and what it guards

Two runner files, 22 sites. The base runner's `state_controls` /
`graph_controls` are imported by the extended runner (line 69:
`from scripts.benchmark_csx_srb import graph_controls, measure,
state_controls`), so the base runner's 4 control asserts execute in
**both** runners — one fix in the base runner covers both. The
extended runner's 17 sites are its own.

The base runner exists in three byte-identical copies (md5
`c70c4a9d…`): `csx-srb-landing/scripts/benchmark_csx_srb.py`,
`csx-srb-benchmark/verify-tree/scripts/benchmark_csx_srb.py`, and
`p10-research-evaluation/eval-tree/scripts/benchmark_csx_srb.py`.
The extended runner exists in three byte-identical copies (md5
`a58c5ffa…`): `csx-srb-benchmark/csx_srb_benchmark.py`,
`csx-srb-benchmark-landing/csx_srb_benchmark.py`, and
`csx-srb-benchmark/verify-tree/scripts/csx_srb_benchmark.py`. The
fix lands in all copies of each file, and the implementation verifies
the md5s match afterwards (the same invariant the L-8 design states
for the extended runner).

### 1.1 Base runner — `scripts/benchmark_csx_srb.py` (5 sites)

| # | Line | Function | What it guards | Message today |
|---|---|---|---|---|
| B1 | 55 | `state_controls()` | The explicit checker's status for a chain of `size` states (16–4097): `"complete"` up to 4096 states, `"unknown"` at 4097 (the D3 boundary — complete to 4,096, unknown at 4,097) | **None** — bare assert |
| B2 | 57 | `state_controls()` | For a complete chain (size ≤ 4096), inevitable recovery holds (`explicit["inevitable_recovery"]["holds"] is True`) | **None** — bare assert |
| B3 | 67 | `state_controls()` | The bounded SMT check finds a counterexample for a failure-reaching model (sizes 4, 16, 32) | **None** — bare assert |
| B4 | 87 | `graph_controls()` | A generated chain graph with no exposure produces zero findings (sizes 10–2000) | **None** — bare assert |
| B5 | 96 | `main()` | The checkout-root precondition: `backend/validation/recovery_properties.py` exists | `"Run from the checkout root"` |

### 1.2 Extended runner — `csx_srb_benchmark.py` (17 sites)

| # | Line | Function | What it guards | Message today |
|---|---|---|---|---|
| E1 | 224 | `identity_cases()` | The identity base graph produces exactly 1 finding | `f"identity base graph: expected 1 finding, got {len(...)}"` |
| E2 | 267 | `identity_cases()` | Adding identity nodes must not change the finding set (`got_ids == base_ids`) | `f"identity nodes changed the finding set: {base_ids} -> {got_ids}"` |
| E3 | 325 | `network_cases()` | The blast radius members equal the expected set (stored edges only) | `f"network radius mismatch: expected {sorted(...)}, got {sorted(...)}"` |
| E4 | 327 | `network_cases()` | `w2` was not inferred into the radius | `"w2 was inferred into the radius"` |
| E5 | 346 | `exposure_cases()` | At each size, the number of release findings equals the size | `f"exposure size {size}: expected {size} release findings, got {len(release)}"` |
| E6 | 349 | `exposure_cases()` | At each size, zero instance findings | `f"exposure size {size}: expected 0 instance findings, got {len(instance)}"` |
| E7 | 358 | `exposure_cases()` | (The single-case exposure: exactly 1 finding) | **None** — bare assert |
| E8 | 362 | `exposure_cases()` | Exactly 4 size-1 cut sets | `f"exposure cut sets: expected 4 size-1 sets, got {len(size_one)}"` |
| E9 | 413 | `policy_cases()` | The policy case produces exactly 1 finding | **None** — bare assert |
| E10 | 419 | `policy_cases()` | The synthesis result status is `"stage1_only"` | `f"policy: expected stage1_only, got {result['status']!r}"` |
| E11 | 422 | `policy_cases()` | The top cut is `['cut-affects']` | `f"policy: expected top cut ['cut-affects'], got {top['cut_ids']}"` |
| E12 | 424 | `policy_cases()` | Exactly 1 finding closed (the finding id) | `f"policy: expected 1 finding closed, got {top['findings_closed']}"` |
| E13 | 426 | `policy_cases()` | The total cost is 1 | `f"policy: expected cost_total 1, got {top['cost_total']}"` |
| E14 | 428 | `policy_cases()` | The verification label is `"not re-verified"` (Stage 1 only; candidates are labelled, not re-verified) | **None** — bare assert |
| E15 | 470 | `requalification_cases()` | The incremental verdict set equals the complete verdict set | `f"requalification size {size}: incremental != complete"` |
| E16 | 473 | `requalification_cases()` | The affected (stale) set equals the expected affected set | `f"requalification size {size}: affected set mismatch"` |
| E17 | 520 | `main()` | The checkout-root precondition (same file as B5) | `"Run from the checkout root"` |

Seven sites have **no message at all** (B1–B4, E7, E9, E14) — a
tripped assert there is a bare `AssertionError` with no text. The
design supplies a message for each (§3).

### 1.3 Checked and out of scope

- `scripts/csx_srb_manifest.py` (the builder/checker module): **no
  asserts** — it raises `ValueError` on malformed input already.
  Nothing to replace.
- The dataset scripts (`acquire.py`, `acquire_records.py`,
  `acquire_zoo.py`, `build_manifest.py`): **no asserts**. Nothing to
  replace.
- The test files (`test_csx_srb_manifest.py` and any future runner
  tests): asserts are the test mechanism there, not control
  expectations — out of scope, and the design does not touch them.
  (A test that asserts is doing its job; a runner that asserts is
  depending on the interpreter to enforce its controls.)

## 2. What breaks today — compiled out, and tripped

### 2.1 Under `python -O`: the checks vanish, and the run certifies what it did not verify

`python -O` compiles every `assert` out of the bytecode. All 22
checks disappear — silently, with no warning and no change to the
run's output shape. The runners then proceed and **write a run
record that certifies the control expectations without having
checked any of them**:

- **Extended runner:** `csx-srb-benchmark-manifest.json` is written
  and the results JSON is printed, certifying the reference agreement
  (42/42 + 33/33), the state/graph controls, and the
  identity/network/exposure/policy/requalification families — with
  the hand-computed expectations unchecked. A reader of that record
  cannot tell it was produced with the checks off: it looks
  identical to a checked run, byte for byte in shape.
- **Base runner:** the results JSON is printed today (and, after
  the M-1 implementation lands, `csx-srb-results.json` +
  `csx-srb-base-manifest.json` are written) — certifying the same
  state/graph controls and the 42/42 + 33/33 agreement, unchecked.

The runners are "documented to run with normal python, not `-O`"
— but documentation is not enforcement, and a `-O` invocation is
one flag away (a wrapper script, a `PYTHONOPTIMIZE=1` environment
variable, a future operator who copies the command from a runbook
and adds `-O` for speed). This is the M-1 finding's class: a record
that claims something it did not establish, presented as if it did.
The benchmark's whole job is to fail loudly when an expectation is
violated; depending on assertions being enabled makes that job
conditional on an interpreter flag the runner never checks.

### 2.2 When an assert trips today: loud, but unnamed

A tripped assert does fail loudly — `AssertionError`, non-zero exit,
and nothing written (every assert runs before any write, §4) — but
it fails *unnamed*:

- Seven sites have no message (B1–B4, E7, E9, E14): the error is a
  bare `AssertionError` with no text. The operator must read the
  traceback and the source to learn which case failed and what was
  expected.
- The other fifteen have messages, but they are parenthesised
  f-strings attached to an `AssertionError` — a programmer-error
  type, which signals "the code is wrong", not "the measurement
  failed". A control failure means the *measured code* did not meet
  its hand-computed expectation, and the run must stop: the signal
  should name the case, not the assertion mechanism.
- The checkout-root assert (B5/E17): under `-O` it vanishes, and
  the runner proceeds from the wrong directory — the imports fail
  with a confusing `ModuleNotFoundError`, or worse, it imports a
  *different* `backend/` (if run from another checkout) and measures
  the wrong code, writing a record for the wrong tree.

## 3. The replacement — an explicit check per site, raising `RuntimeError` naming the case

Every `assert <cond>, <msg>` becomes, at the same line, in the same
function:

```python
if not <cond>:
    raise RuntimeError("<family>: <message>")
```

- **Error type: `RuntimeError`.** The review's fix names it, and it
  is the right type: the failure is a violated control expectation
  at run time (the measured code did not meet its hand-computed
  expectation), not a bad argument (`ValueError` is what the manifest
  builder raises for malformed *inputs* — a control failure is not
  a malformed input) and not a programmer error (`AssertionError`).
  `RuntimeError` is also the type the runners' other operational
  failures already use (the OSV lookup's `RuntimeError`, the
  manifest builder's refusal path).
- **The message names the case.** The existing message is kept
  verbatim where it exists, prefixed with the family (and the size,
  where the assert is inside a size loop) so the error names the
  case without the traceback. The seven message-less sites get a
  message written from the expectation (§1 tables) — e.g.:
  - B1: `f"state_controls: size {size}: expected explicit status {'complete' if size <= 4096 else 'unknown'}, got {explicit['status']!r}"`
  - B2: `f"state_controls: size {size}: expected inevitable_recovery.holds True, got {explicit['inevitable_recovery']['holds']!r}"`
  - B3: `f"state_controls: size {size}: expected bounded status 'counterexample', got {smt['status']!r}"`
  - B4: `f"graph_controls: size {size}: expected 0 findings, got {len(result['findings'])}"`
  - E7: `f"exposure_cases: expected 1 finding, got {len(findings)}"`
  - E9: `f"policy_cases: expected 1 finding, got {len(findings_output['findings'])}"`
  - E14: `f"policy_cases: expected verification 'not re-verified', got {top['verification']!r}"`
- **No helper, no new module.** The replacement is inline, one site
  at a time — each check sits where the assert sat, with the same
  condition and a named message. A helper (e.g. `_check(cond, msg)`)
  would centralise the raise but hide the condition, and the pattern
  is one line per site. The mechanical form is also what makes it
  reviewable: MacBook can diff assert-for-assert (§6).
- **No `try/except` is added.** Neither runner catches around
  `main()` (the extended runner's only `try/except` is inside
  `_frozen_tree()`, around the git call; the base runner's only `try`
  is the `finally` in `measure()`). A `RuntimeError` propagates out
  of `main()` uncaught, Python exits non-zero (exit code 1), and the
  traceback names the case. Catching it and continuing would defeat
  the check — the run must stop.

## 4. What the replacement preserves — non-zero exit, nothing written, same output on a passing run

**Ordering (verified, not assumed).** In the extended runner,
`main()` runs: the checkout-root check (line 520) → the reference
drivers → the `output` dict (which calls `state_controls()`,
`graph_controls()`, and all five family functions) → the
`implementation` build → `build_run_manifest` → the manifest write
(`csx-srb-benchmark-manifest.json`) → the results print. In the base
runner, `main()` runs: the checkout-root check (line 96) → the
`output` dict (`reference_agreement`, `state_controls`,
`graph_controls`) → the results print. **Every check runs before
any write in both runners.** A raised `RuntimeError` therefore means
no manifest is written and no results are printed — exactly the
behaviour a tripped assert has today, preserved. (For the base
runner's M-1 implementation — which will add the results +
`csx-srb-base-manifest.json` writes — the design states the ordering
as a requirement: the writes go after the controls, so a raised
`RuntimeError` still means nothing is written.)

**What is preserved, exactly:**

- A violated expectation fails loudly, with a non-zero exit, and
  nothing written — as today when an assert trips, and now also
  under `python -O` (the check is an `if`, and `-O` does not remove
  `if` statements).
- The messages are preserved verbatim where they exist, and supplied
  where they do not (§3) — so a failure after the fix is *more*
  informative than a failure today, never less.
- A passing run is unchanged: the checks pass, the run proceeds
  identically, and the output shape (results JSON, manifest) is
  byte-for-byte the same as a passing run today — no new fields, no
  changed values, no changed `manifest_id` (the manifest's id does
  not depend on the checks).

## 5. Verification

### 5.1 One test per replaced assert (22 tests)

A new test module next to the runners (`test_csx_srb_runners.py`
in the benchmark tree — no runner test file exists today, only
`test_csx_srb_manifest.py`), stdlib pytest, no network, no database.
Each test proves the new failure path for one site: it patches the
specific dependency the assert guards so the expectation is violated,
calls the function, and asserts it raises `RuntimeError` with the
case named. The patch point per site:

| Sites | Patch point (what the test rigs) | Expected error names |
|---|---|---|
| B1 | `check_recovery_properties` to return status `"unknown"` for size 16 | `state_controls`, the size, expected vs got status |
| B2 | `check_recovery_properties` to return `inevitable_recovery.holds = False` for a complete chain | `state_controls`, the size, `holds` |
| B3 | `bounded_failure_check` to return status `"complete"` (no counterexample) | `state_controls`, the size, `counterexample` |
| B4 | `correlate_exposure` to return one finding for a chain graph | `graph_controls`, the size, the finding count |
| B5 / E17 | Run `main()` from a `tmp_path` checkout without `backend/validation/recovery_properties.py` | `Run from the checkout root` |
| E1 | The identity base graph's expected findings to 0 (or 2) | `identity`, the finding count |
| E2 | The identity-augmented graph to change the finding set | `identity`, the before/after id sets |
| E3 | The radius members to differ from the expected set | `network`, the expected vs got members |
| E4 | `w2` present in the radius members | `network`, `w2` |
| E5 | The release findings to one fewer (or one more) than the size | `exposure`, the size, expected vs got |
| E6 | One instance finding present | `exposure`, the size, the instance count |
| E7 | The single-case findings to 0 (or 2) | `exposure`, the finding count |
| E8 | The size-1 cut sets to 3 (or 5) | `exposure`, the expected 4 |
| E9 | The policy findings to 0 (or 2) | `policy`, the finding count |
| E10 | The synthesis result status to `"complete"` (or another status) | `policy`, `stage1_only` |
| E11 | The top cut to a different id | `policy`, `cut-affects` |
| E12 | The findings closed to empty (or two) | `policy`, the finding id |
| E13 | The cost total to 2 (or 0) | `policy`, `cost_total` |
| E14 | The verification label to `"re-verified"` | `policy`, `not re-verified` |
| E15 | The incremental verdict set to differ from the complete set | `requalification`, the size |
| E16 | The stale set to differ from the expected affected set | `requalification`, the size |

Each test asserts two things: the exception type is `RuntimeError`
(not `AssertionError` — that is the point of the fix), and the
message names the case (the family and the expected-vs-got values).
A test that only asserted "it raises" would pass for the old code
too; the type + message assertions are what prove the replacement.

### 5.2 The `-O` test — the finding's test

The per-site tests are run under **both** normal python and
`python -O` (the suite is invoked once each way), and all 22 pass
both ways. Under `-O`, the old code's tests would fail (the asserts
are compiled out, so no error is raised); under `-O`, the new code's
tests pass (the `if` checks run regardless of the flag). This is
the test that proves the finding is closed: the checks no longer
depend on assertions being enabled. (The existing manifest tests
are run under `-O` too, as a control — they must pass unchanged,
proving `-O` itself does not break the test harness.)

### 5.3 The existing suites still green

After the replacement, with no rigged violation:

- The benchmark's existing tests (`test_csx_srb_manifest.py`, both
  trees) pass, under normal python and under `python -O`.
- The new runner tests (§5.1) pass, under normal python and under
  `python -O`.
- A full run of each runner (base + extended) on the checkout
  completes with the same results as before the fix (the same
  agreement numbers, the same control rows, the same families) —
  proving a passing run is unchanged (§4). The run is compared
  against the pre-fix output, not just eyeballed: the results JSON
  must match the recorded run's values.

## 6. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to any measured value, any family function's logic, or
  any hand-computed expectation — the conditions are the same
  conditions, with the same thresholds (4096/4097, the 4 cut sets,
  the cost 1, the `stage1_only` status). The fix changes the
  *failure mechanism*, not the *expectation*.
- No change to the manifest, the `manifest_id` derivation, the
  `frozen_tree`, or the run record's shape.
- No change to the M-1 implementation's planned writes (the base
  runner's results + base manifest) — except the ordering
  requirement in §4 (writes after the controls).
- No change to the test files' asserts (they are the test mechanism,
  §1.3), and no change to the manifest module or the dataset scripts
  (they have no asserts, §1.3).
- No change to the L-1 fix (redirect policy), the L-2 fix (streaming
  gzip cap), the L-3 fix (CVE-id validation), the L-4 fix (OSV resume
  verification), the L-5 fix (manifest pins), the L-6 fix (run
  manifest builder pin), the L-8 fix (migration head), or the L-9
  fix (dep-id keys): all separate findings, none folded in here.
- No Mac touch.

## 7. How MacBook checks this design

1. **The inventory is complete and exact:** §1 names all 22 sites
   with file, line, function, guarded expectation, and today's
   message — including the 7 message-less sites, and the sharing
   note (the base runner's 4 control asserts execute in both
   runners). The test: after implementation, `grep -n "assert "`
   over both runner files returns nothing (except the test files,
   which are out of scope), and each of the 22 sites has a
   corresponding `if not …: raise RuntimeError` at the same line.
2. **The replacement is mechanical and named:** §3 gives the form
   (inline `if` + `RuntimeError`, the family-prefixed message, no
   helper, no `try/except`). The test: §5.1 — each site's test
   asserts `RuntimeError` (not `AssertionError`) with the case
   named.
3. **What breaks today is stated plainly, in both directions:** §2
   names the `-O` case (the record certifies unchecked expectations)
   and the tripped case (loud but unnamed, 7 sites with no message
   at all). The test: §5.2 — the suite passes under `python -O`,
   which the old code cannot do.
4. **Nothing is written on failure, and a passing run is unchanged:**
   §4 verifies the ordering (every check before every write) and
   states the M-1 ordering requirement. The test: §5.3 — a full run
   of each runner matches the pre-fix output exactly.
5. **The scope is the two runners and nothing else:** §1.3 names
   the checked-and-clean files (manifest module, dataset scripts)
   and the out-of-scope test asserts. A fix that touched the test
   files' asserts, or that added a helper module, would fail this
   check.
