# L-9 fix design — unify the dep-id keys (bare path vs `file:`)

**Finding:** L-9 (security review 20261207b, §6, Low, latent) —
`check_run_manifest` keys implementation entries by bare path while
inputs use `file:` dep ids. `csx_srb_manifest.py::check_run_manifest()`
looks up the `implementation` loop with `current_hashes.get(path)` and
bare paths like `backend/app/exposure.py`, while `inputs` /
`reference_outputs` use dep ids like `file:backend/app/exposure.py`.
A caller that builds `current_hashes` keyed by dep id would miss
every implementation entry and report `unknown`. No caller builds
`current_hashes` yet except the tests (which use bare paths
correctly), so this is latent.

**Design only.** No code, no manifest changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. Where the two forms are produced — the runner, the builder, and the checker

The two forms are produced in the same manifest, by the same run, in
adjacent code — which is why the mismatch is easy to write and hard
to notice.

### 1.1 The runner produces both forms in one manifest

`csx_srb_benchmark.py::main()` (lines 564–594) builds the two
sections side by side:

```python
implementation = {
    "backend/app/exposure.py": file_sha256(exposure_mod.__file__),
    "backend/app/cut_sets.py": file_sha256(cut_sets_mod.__file__),
    # ... four more, all bare paths
}
inputs = {
    "file:backend/validation/validate_recovery_properties.py": {
        "sha256": file_sha256(...), "kind": "reference_driver", ...},
    "file:backend/validation/external_recovery_model.py": {...},
    "model:csx-srb-project-cases": {...},
    # ...
}
```

The `implementation` section is keyed by **bare paths**
(`"backend/app/exposure.py"`). The `inputs` and
`reference_outputs` sections are keyed by **dep ids**
(`"file:backend/validation/…"`, `"model:csx-srb-project-cases"`,
`"reference:42"`, `"reference:33"`). The base runner (M-1 design)
does the same: its `implementation` has two bare-path entries, its
`inputs` use dep ids. The runner is the first producer of the
mismatch — it writes one manifest with two key schemes in it.

### 1.2 The builder passes both forms through unchanged

`build_run_manifest` (`csx_srb_manifest.py`) validates the
`implementation` values (each must be a 64-hex hash, else
`ValueError`) but does not touch the keys — whatever keys the runner
passes are the keys the manifest records. It likewise passes the
`inputs` / `reference_outputs` dep ids through unchanged. The builder
is the second producer: it is the single place that *could* enforce
one key scheme, and today it enforces none.

### 1.3 The checker looks both forms up in one dict

`check_run_manifest(manifest, current_hashes)`:

```python
for section in ("inputs", "reference_outputs"):
    for dep_id, facts in manifest[section].items():
        current = current_hashes.get(dep_id)        # dep-id form
        ...
for path, digest in manifest.get("implementation", {}).items():
    current = current_hashes.get(path)              # bare-path form
    ...
```

One `current_hashes` dict, two lookup forms. The caller must supply
a dict containing dep ids *and* bare paths, mixed — and nothing in
the checker's signature or docstring says so (the docstring says
only "`current_hashes: {dep_id: sha256 | "deleted" | None}`", which
describes the dep-id form and says nothing about the bare-path form).
The natural way to build `current_hashes` is keyed by dep id — the
`dependency_id("file", path)` helper exists for exactly that, and
the `inputs` section uses it — so the first real verifier will key
by dep id, miss every implementation entry, and report `unknown`.

### 1.4 The callers — nobody in production yet, and the tests only test one form

No production caller builds `current_hashes` today. The only callers
are the tests (`test_csx_srb_manifest.py`, in both trees), and they
use bare paths for implementation — correctly, per the current rule,
but only ever in that one form:

- `_manifest()` builds a manifest with **no** implementation entries
  at all, so `test_check_current_when_nothing_changed` never
  exercises the implementation lookup.
- `test_implementation_entries_are_pinned` builds a manifest with
  `implementation={"backend/app/exposure.py": "88"*32}` and checks it
  with `{"backend/app/exposure.py": "88"*32}` — bare path on both
  sides. No test builds `current_hashes` keyed by dep id for an
  implementation entry (which would miss and report `unknown`), and
  no test records an implementation entry under a `file:` key.

The first real verifiers will be MacBook (at verification of the
implementation) and the P11 verification pack (at re-verification) —
per the M-1 design §3.3, which already documents this trap and
defers it: "this is the L-9 key rule — implementation entries are
looked up by bare path while inputs use `file:` dep ids. A verifier
that builds `current_hashes` keyed only by dep id would miss every
implementation entry and report `unknown`. The base-manifest verifier
must document this rule in its own docstring (the L-9 fix — keying
implementation entries as `file:<path>` for consistency — is a
separate change to the manifest module, not part of this fix)."
This design is that separate change. The M-1 design's documentation
stopgap ("the verifier must document this rule") is replaced by the
fix itself — documentation does not prevent a miss, it only explains
it afterwards.

## 2. The canonical form — the dep id (`file:<path>`), and why

**Canonical form: the dep id.** An implementation entry is keyed as
`file:<path>` — e.g. `"file:backend/app/exposure.py"` — the same form
the `inputs` section already uses for the same files. (The same file
can appear in both sections: `backend/app/exposure.py` is an
`implementation` entry in the extended manifest and a `file:` input
in the test fixtures' `_inputs()` — the two sections already name
the same file in two different forms, which is the mismatch in
miniature.)

Why the dep id, not the bare path:

- **It is the manifest's own documented scheme.** The module
  docstring: "Dependency ids follow the P8 scheme, extended with
  benchmark kinds: `file:<backend-relative path>`,
  `dataset:<source>:<version>`, `reference:<scope>`,
  `model:<id>`, `graph:<id>`, `manifest:<manifest_id>`." The
  `implementation` section is the only section that does not use it.
  The bare path is the outlier, not the dep id.
- **It is the only form that is unambiguous.** A bare path
  (`backend/app/exposure.py`) carries no kind — it could be a file,
  a model, or anything else. A dep id carries its kind (`file:`),
  so a reader (and a checker) knows what the key refers to without
  knowing which section it came from. That is the point of the P8
  scheme.
- **The helper already exists.** `dependency_id("file", path)`
  builds `f"file:{path}"` and rejects empty kinds, kinds containing
  `:`, and empty identifiers. The fix uses it instead of hand-writing
  the prefix — so a malformed key is impossible to construct through
  the helper.
- **One rule for the caller.** After the fix, `current_hashes` is
  uniformly keyed by dep id — one rule ("key everything by dep id"),
  not two ("dep ids for inputs, bare paths for implementation"). The
  caller that builds `current_hashes` keyed by dep id — the natural
  way, and the way the first real verifier will do it — now finds
  every entry.

The alternative — canonicalizing on the bare path (stripping `file:`
from the `inputs` keys) — is rejected: it would rewrite the two
sections that already follow the documented scheme, it would lose
the kind information the dep id carries, and it would break every
existing manifest's `inputs` keys (the verify-tree manifest's
`file:…` input keys would no longer match). The fix canonicalizes
the one outlier section, not the two conforming ones.

## 3. Where the normalization happens — at build time AND at check time

Both, for different reasons. Build-time normalization makes new
manifests canonical; check-time normalization makes old manifests
still verify. Neither alone is sufficient.

### 3.1 At build time — `build_run_manifest` canonicalizes the keys

`build_run_manifest` normalizes the `implementation` keys it
receives: a key with no `:` in it (a bare path) gets `file:`
prepended, via `dependency_id("file", key)` — so a malformed key
(empty, or containing a `:` in the wrong place) is still rejected
by the helper's validation. The normalized keys are what the
manifest records. The value validation is unchanged (each value must
still be a 64-hex hash).

The runners are updated to pass the canonical form directly (the
`implementation` dict literals use `dependency_id("file", …)` or the
literal `"file:backend/app/exposure.py"`), so the builder's
normalization is a safety net, not the primary path — but the
builder is the enforcement point, because it is the single place
every caller passes through. A future caller that passes a bare path
still gets a canonical manifest.

`validate_run_manifest` needs no change: it validates the
implementation *values* (64-hex), not the keys, and it iterates the
dict regardless of key form.

### 3.2 At check time — `check_run_manifest` looks both forms up

The checker must handle old manifests — the verify-tree manifest
(`csx-srb-run-6c7d1e439708`) records its six implementation entries
under bare paths, and it must still verify after the fix. So
`check_run_manifest` normalizes each key before lookup, through one
helper used for every section:

```python
def _lookup(current_hashes, key):
    """Return the current hash for a manifest key, trying the key
    as recorded, then the alternate form (file:<path> <-> <path>).
    The dep-id (canonical) form wins if both are present."""
    if key in current_hashes:
        return current_hashes[key]
    if key.startswith("file:"):
        return current_hashes.get(key[len("file:"):])
    if ":" not in key:
        return current_hashes.get("file:" + key)
    return None
```

- For a key recorded as `file:<path>`, the alternate is the bare
  `<path>`.
- For a key recorded as a bare path (no `:`), the alternate is
  `file:<path>`.
- For any other dep id (`reference:42`, `model:…`, `dataset:…`,
  `manifest:…`), there is no bare-path alternate — the lookup is
  as-is only. The normalization is bounded to the `file:` kind; it
  does not invent alternates for kinds that have none.
- **Precedence:** the key as recorded wins if present; the alternate
  is only tried when the recorded form is absent. If both forms are
  present in `current_hashes` with different hashes, the recorded
  form wins (the manifest's own key is authoritative for its own
  entry). The design states the precedence so a caller that supplies
  both forms inconsistently gets a deterministic answer, not a coin
  flip.
- **The reported key is the manifest's key.** When an entry is
  changed, deleted, or unreadable, the `changed` / `deleted` /
  `unreadable` lists carry the key as the manifest records it — so
  the verdict names what the manifest pins, not what the caller
  passed. A verifier reading the verdict sees
  `"file:backend/app/exposure.py"` (the canonical key) for a new
  manifest and `"backend/app/exposure.py"` (the bare key) for an old
  one, and both mean the same file.

The docstring is updated to state the rule in one sentence:
"`current_hashes` is keyed by dep id; implementation entries are
looked up by dep id, with a bare-path fallback for manifests built
before the L-9 fix." The M-1 design's documentation stopgap is
superseded by this sentence plus the code that enforces it.

## 4. What happens on a mismatch — the exact verdict, and stale vs unknown

`check_run_manifest` never raises on a mismatch — it returns a
verdict dict, and the caller must treat any state other than
`"current"` as a failed check (M-1 §3.3). The normalization changes
*when* a lookup misses, not what a miss means:

| Lookup result | Verdict |
|---|---|
| Found (in either form) and the hash matches the recorded pin | The entry is current. |
| Found (in either form) and the hash differs | **Stale** — the entry's path is in `"changed"`, under the manifest's key. The dependency changed; the run's numbers are no longer citable as the recorded run. Remedy: re-run, never hand-edit. |
| Found as `DELETED` (in either form) | **Stale** — the path is in `"deleted"`. |
| **Not found in either form** | **Unknown** — the path is in `"unreadable"`. The dependency could not be checked at all. |

A lookup that misses is **unknown, not stale** — and the fix does
not change that. The checker cannot tell whether the dependency
changed or the caller keyed it differently (or the file is gone), so
it reports the one verdict that is honest about that ignorance:
unknown. What the fix changes is the *cause* of a miss: after
normalization, a form difference can no longer cause one, so a
remaining "unknown" means a genuinely uncheckable dependency — a
file that cannot be read, a hash the caller did not supply, or a
manifest entry for a dependency that no longer exists. The fix
removes the false "unknown" (the form miss); it does not remove the
true "unknown" (the genuine miss), and §5.2 tests that the true one
is still caught.

**Old manifests are not retroactively invalidated.** A manifest
built before the fix records bare-path implementation keys, and the
checker normalizes them at check time (§3.2) — so it verifies
exactly as before, with the same verdicts. No manifest is rewritten
and no old manifest becomes stale because of the fix. A new
manifest records `file:` keys; an old manifest records bare keys;
the checker accepts both, and the verdict is the same either way.
(The L-6 rule applies here too: the checker only enforces pins that
exist — the fix changes the keys, not the pins.)

## 5. Verification

The tests live in `test_csx_srb_manifest.py` (both trees), stdlib
pytest, no network, no database. They call `build_run_manifest` and
`check_run_manifest` directly.

### 5.1 The both-forms test — the same dependency, recorded under both forms, is found

The same dependency (`backend/app/exposure.py`, hash `"88"*32`) is
recorded under each form in turn, and checked with `current_hashes`
keyed under the *other* form — proving the lookup finds it in both
directions:

- **(a) Manifest records the bare path, caller keys by dep id:**
  build a manifest with `implementation={"backend/app/exposure.py":
  "88"*32}` (the pre-fix form — the builder normalizes it to
  `"file:backend/app/exposure.py"` on build, so the test asserts the
  recorded key is the `file:` form *and* that checking it with
  `current_hashes={"file:backend/app/exposure.py": "88"*32}` returns
  `"current"`). This is the case the finding describes: the caller
  keys by dep id, and the entry is found.
- **(b) Manifest records the `file:` key, caller keys by bare path:**
  build a manifest whose implementation key is
  `"file:backend/app/exposure.py"` and check it with
  `current_hashes={"backend/app/exposure.py": "88"*32}` (the
  old-form caller). Assert `"current"`. This is the reverse
  direction — an old caller checking a new manifest — and it must
  work too, because the checker normalizes both ways.
- **(c) The old manifest, checked with dep-id keys:** load the
  verify-tree manifest's shape (six bare-path implementation keys)
  and check it with `current_hashes` keyed by `file:` dep ids.
  Assert `"current"`. This is the test that the live manifest still
  verifies after the fix.

Each case also asserts the *changed* direction: the same setup with
the current hash `"99"*32` (in the other form) returns `"stale"`
with the manifest's key in `"changed"` — proving the normalization
finds the entry for comparison, not just for the current case.

### 5.2 The genuinely-missing test — a real miss is still caught

Build a manifest with an implementation entry for
`backend/app/exposure.py`, and call `check_run_manifest` with a
`current_hashes` that contains **neither** form of that path
(neither `"file:backend/app/exposure.py"` nor
`"backend/app/exposure.py"`). Assert the state is `"unknown"` and
the path is in `"unreadable"` (under the manifest's key) — not
`"stale"` and not `"current"`. Repeat for an input entry (a
`file:` dep id present in neither form). This proves the fix does
not paper over a real miss: the normalization only bridges forms,
it does not invent a hash, and a dependency the caller did not
supply is still reported as uncheckable.

### 5.3 The builder-normalizes test — the recorded key is canonical

Call `build_run_manifest` with an `implementation` dict keyed by a
bare path (`{"backend/app/exposure.py": "88"*32}`) and assert the
returned manifest's `implementation` key is
`"file:backend/app/exposure.py"`. This is the test for §3.1: the
builder canonicalizes, so a caller that passes the old form still
gets a canonical manifest.

## 6. What does NOT change

- **The pins themselves:** no hash changes, no entry is added or
  removed. The fix changes the *keys*, not the *pins* (and the L-6
  builder entry, when it lands, is recorded under the canonical
  `file:` key from the start).
- **The state machine:** current / stale / unknown mean exactly what
  they meant (P8 §4). A miss is still unknown (§4); a changed hash
  is still stale.
- **The `manifest_id` derivation:** it depends on `run_id` +
  `runner_sha256` only, not on the `implementation` keys — so
  re-keying does not change any manifest's id.
- **The `inputs` / `reference_outputs` keying:** already dep ids,
  unchanged. The fix canonicalizes the one outlier section.
- **`validate_run_manifest`:** validates values, not keys — no
  change.
- **The runners' `inputs` construction:** unchanged. Only the
  `implementation` dict literals gain the `file:` prefix (via
  `dependency_id`).
- **Old manifests:** not rewritten, not invalidated (§4).

## 7. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to the L-1 fix (redirect policy), the L-2 fix (streaming
  gzip cap), the L-3 fix (CVE-id validation), the L-4 fix (OSV resume
  verification), the L-5 fix (manifest pins), the L-6 fix (run
  manifest builder pin), or the L-8 fix (migration head): all
  separate findings, none folded in here — except that the L-6
  builder entry, when it lands, uses the canonical key from the
  start (§6).
- No change to the dep-id scheme itself (the P8 scheme, extended
  with benchmark kinds) — the fix applies the existing scheme to
  the one section that did not use it.
- No new verifier program — the verification is the tests in §5.
- No Mac touch.

## 8. How MacBook checks this design

1. **The producers are named exactly:** §1 names the runner (the
   two sections, side by side, lines 564–594), the builder (which
   passes keys through unchanged), the checker (two lookup forms in
   one dict), and the callers (only the tests today; MacBook and the
   P11 pack next). The test: after implementation, the runner's
   `implementation` literals use `file:` keys.
2. **The canonical form is the dep id, with reasons:** §2 names
   `file:<path>` and gives four reasons (the documented scheme, the
   only unambiguous form, the helper exists, one rule for the
   caller) — and rejects the bare-path alternative with reasons.
   The test: §5.3 — a bare-path key passed to the builder comes
   back as a `file:` key.
3. **The normalization is at both points, and the old manifests
   still verify:** §3 names build-time canonicalization and
   check-time fallback, with the precedence rule (recorded form
   wins) and the reported-key rule (the manifest's key). The test:
   §5.1(c) — the live verify-tree manifest, with bare-path keys,
   still checks `"current"` under dep-id `current_hashes`.
4. **A miss is unknown, not stale, and a real miss is still
   caught:** §4 states the verdict table, and §5.2 tests it — a
   dependency in neither form is `"unknown"` with the path in
   `"unreadable"`. A fix that reported a form miss as `"stale"` (or
   that silently treated a missing entry as current) would fail
   this check.
5. **The fix is the one the M-1 design deferred, and the stopgap is
   superseded:** §1.4 quotes the M-1 design's deferral and names
   what replaces it (the code, not the documentation). The test:
   the `check_run_manifest` docstring states the one-sentence rule
   (§3.2) *and* the code enforces it — documentation alone would
   fail this check.
