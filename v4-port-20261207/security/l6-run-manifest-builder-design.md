# L-6 fix design — pin the run manifest's own builder, `scripts/csx_srb_manifest.py`

**Finding:** L-6 (security review 20261207b, §6) — the run manifest
does not pin its own builder, `scripts/csx_srb_manifest.py`.
`csx_srb_benchmark.py::main()` builds the `implementation` dict with
six modules (`exposure.py`, `cut_sets.py`, `blast_radius.py`,
`policy_synthesis.py`, `manifests.py`, `recovery_properties.py`) and
`inputs` pins the four reference files plus the generated-cases model
hash — but `scripts/csx_srb_manifest.py`, the module that builds and
validates the manifest itself, appears nowhere. A change to the
manifest builder/validator (its validation rules, its state machine)
would not make any recorded run stale.

**Design only.** No code, no manifest changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. Which run manifests are affected — two, one live and one designed

| Manifest | Built by | Written to | Status |
|---|---|---|---|
| **Extended runner manifest** | `scripts/csx_srb_benchmark.py::main()` (the extended runner), via `build_run_manifest` | `csx-srb-benchmark-manifest.json` in the checkout root | **Live.** The verify-tree copy (`csx-srb-benchmark/verify-tree/csx-srb-benchmark-manifest.json`, manifest_id `csx-srb-run-6c7d1e439708`) was read from disk: its `implementation` has exactly the six modules and **no builder entry** (`'scripts/csx_srb_manifest.py' in implementation` → `False`), state `"current"`. That is the affected manifest, confirmed, not assumed. |
| **Base runner manifest** | `scripts/benchmark_csx_srb.py::main()` (the base runner), via `build_run_manifest` | `csx-srb-base-manifest.json` next to the base results | **Designed, not yet built.** The M-1 design specifies it (runner hash, two implementation modules, four reference files, two driver outputs) — but no `csx-srb-base-manifest.json` exists in the VM yet, because the M-1 implementation is pending. The L-6 fix applies to it from its first build: its `implementation` dict gains the builder entry alongside the two modules. |

Both manifests are built by the same function (`build_run_manifest`
in `scripts/csx_srb_manifest.py`) and checked by the same function
(`check_run_manifest` in the same module), so one fix — one new
`implementation` entry, added by both runners — covers both. The
fix is not two fixes.

The builder module itself lives at `scripts/csx_srb_manifest.py`
relative to the checkout root (the landed path — the path the L-6
finding names and the path the pin key uses). In the VM work trees it
sits at the top level of the benchmark tree
(`csx-srb-benchmark-landing/csx_srb_manifest.py`, and the same file
in `csx-srb-benchmark/` and `verify-tree/scripts/`); the three copies
are the same module. The pin key is the **landed** path
(`"scripts/csx_srb_manifest.py"`), matching the other keys in the
manifest (`"scripts/csx_srb_benchmark.py"` for the runner,
`"backend/app/exposure.py"` for the modules — all checkout-relative).

## 2. What is pinned — the exact set: one entry, the builder module's file hash

One additional entry in each manifest's `implementation` dict:

```python
implementation = {
    # ... the existing six (extended) / two (base) modules ...
    "scripts/csx_srb_manifest.py": file_sha256(manifest_mod.__file__),
}
```

- **Key:** `"scripts/csx_srb_manifest.py"` — the landed,
  checkout-relative path. It follows the existing convention: the
  `implementation` section keys entries by bare path (the L-9 issue
  notes that `inputs` use `file:` dep ids while `implementation`
  uses bare paths — the L-6 fix follows the existing `implementation`
  convention and does not change the keying scheme; L-9 is a separate
  fix and is not folded in here).
- **Value:** `file_sha256(manifest_mod.__file__)` — the SHA-256 of
  the builder module's file **as actually loaded**, streamed in 64 KB
  chunks (the `file_sha256` already in the module). Hashing the
  imported module's `__file__` — not a path literal — is the same
  rule the six modules already follow, and it matters for the same
  reason: it pins the file Python actually imported, not a path that
  might resolve differently from what was executed.
- **Where it is computed:** in the runner, when it builds the
  `implementation` dict — in the extended runner, alongside the six
  existing entries (lines 564–571, before the `build_run_manifest`
  call at line 596); in the base runner, alongside its two entries.
  All pins are computed at the same instant, before the manifest is
  built, so the manifest records one coherent snapshot.

### Why the module file, not "the builder function's hash"

The brief asks whether to pin the builder script's hash, the manifest
builder function's hash, or the builder module's hash. The answer is
the **module file's hash** — and the other two are not well-defined:

- **The builder script's hash** is the same thing as the module
  file's hash (`scripts/csx_srb_manifest.py` *is* the script). There
  is no separate script to pin.
- **The manifest builder function's hash** (`build_run_manifest`'s
  hash) has no stable meaning. You cannot hash a function object —
  you would have to hash its source text, its bytecode, or its
  closure, none of which is stable across interpreters and none of
  which the existing checker can compare (it compares file hashes).
  Worse, pinning only `build_run_manifest` would leave
  `validate_run_manifest`, `check_run_manifest`, `file_sha256`, and
  `canonical_sha256` unpinned — and the run depends on all of them
  (the validator's rules and the checker's state machine are exactly
  what L-6 says a change to would go unnoticed). The module file's
  hash covers all five functions at once, in the one form the
  checker already understands.

The builder module is code the run depends on, same as the six
modules — the review's fix says so in one sentence, and the design
follows it literally: add it to the `implementation` section. The
M-1 design's completeness rule ("every file the run executes is
pinned, nothing it does not execute is pinned") already covers it —
both runners import `scripts.csx_srb_manifest` and call its
functions, so the builder is in the executed set, and its absence
from the `implementation` dict is the gap.

## 3. Where the pin lives — in the manifest's `implementation` section, and why there is no circularity

The pin lives in the manifest itself, as an `implementation` entry
(§2). The brief asks whether the manifest can pin its own builder
without circularity. Yes — because the manifest pins the **builder**,
not **itself**:

- **The builder and the manifest are different files.** The builder
  is `scripts/csx_srb_manifest.py`; the manifest is
  `csx-srb-benchmark-manifest.json` (or `csx-srb-base-manifest.json`).
  The builder reads its own file, hashes it, and writes that hash
  into the manifest it is building. At no point does the manifest
  contain its own hash, and at no point does the builder hash the
  manifest. There is no self-reference to be circular about.
- **The manifest never pins itself** (the module docstring, and the
  M-1 design §2): its own hash is recorded externally — in SHA256SUMS
  next to the run output — never inside the manifest. The builder pin
  does not change that rule; it adds a pin on a *different* file.
- **The `manifest_id` does not depend on the `implementation`
  section.** It is derived as `"csx-srb-run-" +
  canonical_sha256({"run_id": run_id, "runner_sha256":
  runner_sha256})[:12]` — from the run id and the runner's hash
  only. Adding an implementation entry therefore does **not** change
  any existing manifest's id, and it does not change the id of the
  next manifest built from the same run id and runner. The fix adds
  a pin; it does not rename anything.
- **The only race is a mid-run edit, and it is bounded.** If the
  builder file were edited *during* a run, between the hash
  computation and the manifest write, the recorded hash would be the
  pre-edit bytes. That is a race, not a circularity — and it is
  bounded by §2's ordering (all pins are computed together, before
  the manifest is built, so the window is the build call itself).
  A run whose builder changed mid-run is a broken run, not a
  circular one, and the checker would catch it on the next
  verification (the recorded hash would not match the current file).

## 4. Who checks it — `check_run_manifest`, at verification time, with no checker change

The checker is `check_run_manifest(manifest, current_hashes)` in
`scripts/csx_srb_manifest.py` — the same function that checks the
six modules today. **It needs no code change.** It already iterates
`manifest.get("implementation", {}).items()` and, for each path,
looks up `current_hashes.get(path)`:

```python
for path, digest in manifest.get("implementation", {}).items():
    current = current_hashes.get(path)
    if current is None:
        unreadable.append(path)
    elif current == DELETED:
        deleted.append(path)
    elif current != digest:
        changed.append(path)
```

A new entry flows through that loop unchanged. What changes is the
**caller's** obligation: whoever verifies a run (MacBook, then the
P11 pack — per the M-1 design §3.3) must supply the builder's
current hash in `current_hashes`, keyed by the bare path
`"scripts/csx_srb_manifest.py"`, computed as
`file_sha256(Path("scripts/csx_srb_manifest.py"))` from the checkout
being verified. If the verifier does not supply it, the checker
returns `"unknown"` for that entry (`current is None` →
unreadable) — which is the honest verdict (the builder was not
checked), not `"current"`. A verifier that reports `"current"`
without having supplied the builder's hash has not checked the
builder, and the design says so plainly so the gap is not hidden.

The three check points from the M-1 design (§3) are unchanged, and
the L-6 entry is enforced at the third one:

1. **At build** — `build_run_manifest` refuses a malformed
   implementation entry (a non-64-hex value → `ValueError(f"Implementation
   entry {path!r} needs a 64-hex sha256")`). The new entry is
   validated by the same rule.
2. **At verification** — `check_run_manifest`, run by whoever cites
   the run. This is where the builder pin is enforced.
3. **(No third change.)** The manifest is never trusted from
   storage; it is always recomputed from the current inputs at
   check time (the module docstring).

## 5. What happens on a mismatch — the exact verdict, and stale vs unknown

`check_run_manifest` **never raises on a mismatch** (M-1 design §3.3)
— it returns a verdict dict, and the caller must treat any state
other than `"current"` as a failed check. The exact verdicts for the
builder entry:

| Builder's current state | Returned verdict |
|---|---|
| File exists, hash differs from the recorded pin | `{"state": "stale", "changed": ["scripts/csx_srb_manifest.py"], "deleted": [], "unreadable": []}` |
| File deleted (caller passes `DELETED`) | `{"state": "stale", "changed": [], "deleted": ["scripts/csx_srb_manifest.py"], "unreadable": []}` |
| File unreadable (caller passes `None`, or omits the key) | `{"state": "unknown", "changed": [], "deleted": [], "unreadable": ["scripts/csx_srb_manifest.py"]}` |
| File exists, hash matches | `{"state": "current", ...}` (assuming every other entry also matches) |

**Stale vs unknown, precisely:** a changed builder hash is
**stale** — the manifest was produced by a different builder than
the current one, so its claims (including the validation rules that
produced them) are from the old builder, and the run's validity under
the current builder is not established. An unreadable builder is
**unknown** — the builder could not be checked at all, so nothing can
be said about the run. The distinction is the state machine's (P8
§4): a changed hash or a deleted dependency makes a manifest stale;
a dependency that cannot be checked at all makes it unknown. The
builder entry follows the same rule as every other entry — it is not
a special case.

**The remedy is always re-run, never hand-edit** (the M-1 design's
rule, adopted verbatim). A stale manifest is not repaired by editing
the recorded hash to match the new builder — that would claim the
old run was produced by the new builder, which it was not. The run
is re-run under the current builder, producing a new manifest with
the new builder's hash.

**Old manifests are not retroactively invalidated.** A manifest
built before the fix has no builder entry, and the checker only
checks entries present in the manifest — so it reads `"current"` on
this pin (the pin did not exist when the run was made). That is the
honest treatment, and it is the same rule as the M-1 migration ("existing
records stay honestly 'unpinned', first pinned record from next
run"). A verifier that *requires* the builder pin must check for the
entry's presence (`"scripts/csx_srb_manifest.py" in
manifest["implementation"]`), not just the state — a `"current"`
verdict on a manifest without the entry means "nothing pinned was
violated", not "the builder was checked". The design states this so
the fix is not mistaken for retroactive invalidation, and so a
verifier does not mistake an unpinned manifest for a checked one.

## 6. Verification

The tests live with the benchmark's tests (a new test module next to
the runner, stdlib pytest, no network, no database). They call
`build_run_manifest` and `check_run_manifest` directly, with a
scratch builder file (a copy of `csx_srb_manifest.py` in a `tmp_path`
scripts dir) so the test never touches the real builder.

### 6.1 The builder-byte test — one changed byte makes the manifest stale

1. Build a run manifest with `build_run_manifest`, passing an
   `implementation` dict that includes
   `"scripts/csx_srb_manifest.py": file_sha256(scratch_builder)`.
2. Change exactly one byte in the scratch builder file — a character
   in a comment (the hash changes even though the behaviour does
   not, which is the point: the pin is on the bytes, not on the
   behaviour).
3. Recompute the current hashes from disk (including the builder's
   new hash) and call `check_run_manifest(manifest,
   current_hashes)`.
4. Assert the returned dict is `{"state": "stale", "changed":
   ["scripts/csx_srb_manifest.py"], "deleted": [], "unreadable":
   []}` — the builder is named in `changed`, and the state is
   `"stale"` (not `"current"`, not `"unknown"`).

The comment-byte case matters: it proves the pin catches a change
that does *not* change the output. A pin that only caught behaviour
changes would be a reproducibility test, not an integrity pin — and
the finding is about integrity (a changed builder, even a
cosmetically changed one, must be visible).

### 6.2 The control — nothing changed, the manifest is current

The same manifest, checked with the current hashes recomputed
without touching the builder file. Assert `{"state": "current",
"changed": [], "deleted": [], "unreadable": []}`. Without this
control, §6.1 could pass because the checker always reports stale.

### 6.3 The deleted-builder test — a deleted builder is stale, named

Delete the scratch builder file, pass `DELETED` for its path in
`current_hashes`, and call `check_run_manifest`. Assert the state is
`"stale"` and the path is in `"deleted"`. (A deleted builder is a
changed dependency, not an unreadable one — the state machine's
distinction, §5.)

### 6.4 The old-manifest test — no entry, no retroactive staleness

Build a manifest *without* the builder entry (the pre-fix shape) and
check it with current hashes. Assert the state is `"current"` (the
checker only enforces pins that exist) — and assert separately that
`"scripts/csx_srb_manifest.py" not in manifest["implementation"]`,
so the test documents that the manifest is unpinned on the builder,
not checked. This is the test for §5's no-retroactive-invalidation
rule.

### 6.5 The malformed-entry test — the build refuses a bad pin

Call `build_run_manifest` with an `implementation` entry whose value
is not a 64-hex hash (e.g. `"not-a-hash"`). Assert it raises
`ValueError` with the existing message shape (`"Implementation entry
'scripts/csx_srb_manifest.py' needs a 64-hex sha256"`). This proves
the new entry is validated by the same rule as the six existing
entries, not smuggled in unchecked.

## 7. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to `build_run_manifest`'s signature, to the
  `manifest_id` derivation (it does not depend on `implementation`,
  §3), or to `check_run_manifest`'s code — the checker already
  handles the new entry.
- No change to the `inputs` / `reference_outputs` sections, the
  `frozen_tree`, or the `environment`.
- No change to the keying scheme (bare paths in `implementation` vs
  `file:` dep ids in `inputs`) — that is L-9, a separate fix, not
  folded in here.
- No retroactive invalidation of old manifests (§5).
- No change to the L-1 fix (redirect policy), the L-2 fix (streaming
  gzip cap), the L-3 fix (CVE-id validation), the L-4 fix (OSV resume
  verification), the L-5 fix (manifest pins), or the L-8 fix
  (migration head): all separate findings, none folded in here.
- No Mac touch.

## 8. How MacBook checks this design

1. **The affected manifests are named exactly:** §1 names the
   extended manifest (`csx-srb-benchmark-manifest.json`, manifest_id
   `csx-srb-run-6c7d1e439708`, read from disk with no builder entry)
   and the base manifest (`csx-srb-base-manifest.json`, designed in
   M-1, not yet built). The test: after implementation, both
   manifests' `implementation` dicts contain
   `"scripts/csx_srb_manifest.py"`.
2. **The pinned set is exactly one entry, and it is the module file:**
   §2 names the key, the value (`file_sha256(manifest_mod.__file__)`),
   and why a "function hash" is not a thing. The test: the
   implementation dict gains exactly one key, and its value is the
   64-hex hash of the builder file as loaded.
3. **There is no circularity, and the claim is checkable:** §3 says
   the manifest pins the builder (a different file), never itself,
   and the `manifest_id` does not depend on `implementation`. The
   test: a manifest built after the fix has the same `manifest_id`
   derivation as before (run id + runner hash), and its own hash is
   still recorded externally, not inside it.
4. **The mismatch behaviour is exact and follows the state machine:**
   §5 names the four verdicts (changed → stale, deleted → stale,
   unreadable → unknown, match → current) and the rule that the
   checker never raises. The test: §6.1–§6.3 — a changed builder
   byte yields `"stale"` with the path in `"changed"`, a deleted
   builder yields `"stale"` with the path in `"deleted"`.
5. **Old manifests are not retroactively invalidated, and the design
   says so:** §5 states the rule and §6.4 tests it. A design that
   claimed old manifests become stale would fail this check.
