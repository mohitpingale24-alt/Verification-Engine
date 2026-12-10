# M-1 fix design — pin the base benchmark run record

**Finding:** M-1 (security review 20261207b, §6) — the base benchmark run
record pins nothing internally. `reference-benchmark.json` (and the Mac's
`csx-srb-results.json`, sha256 `093ce9bf…`) carries timings, counts, and
environment, but no runner hash, no implementation hash, no input hash.
A changed implementation silently produces a new record. Same class as
V-2, applied to the base run — which is the accepted definition and the
cited evidence.

**Design only.** No code, no record changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. The fix pattern (already built and verified)

The extended runner (`scripts/csx_srb_benchmark.py`, landed, Addendum 358)
already implements the fix pattern, and its manifest module
(`scripts/csx_srb_manifest.py`, 13 tests, fail-closed state machine) is
the machinery. This design applies that pattern to the base runner
verbatim — it invents no new hashing, no new state machine, no new file
format.

The pattern, in one sentence: **the results JSON is the measurements;
a run manifest built by `build_run_manifest` is the pins; the
manifest's own hash is recorded externally (SHA256SUMS), never inside
the manifest.**

`build_run_manifest` takes: `run_id` (uuid4), `runner` (path string),
`runner_sha256`, `environment` (dict with at least `python`),
`frozen_tree` ({commit, migration_head, graph_schema,
engine_fingerprint, extended_fingerprint, app_fingerprint} — any value
may be None), `inputs` ({dep_id: {sha256, kind, input_class, …}}),
`reference_outputs` ({dep_id: {sha256}}), `implementation` ({path:
64-hex sha256}), `base_runner_sha256` (optional, None allowed). It
raises `ValueError` on anything malformed and returns a dict with
`manifest_id` (derived: `"csx-srb-run-" +
canonical_sha256({run_id, runner_sha256})[:12]`), the fields above,
and `"state": "current"`.

`check_run_manifest(manifest, current_hashes)` validates first
(malformed → `{"state": "unknown", …, "unreadable": [all listed
deps]}`), then compares every input and reference output by dep id and
every implementation entry by bare path against the current hashes:
`unknown` if anything is unreadable, `stale` if anything changed or
was deleted, `current` otherwise. It returns `{state, changed[],
deleted[], unreadable[]}` — it never raises on a mismatch, so the
caller must treat any state other than `"current"` as a failed check.

Hash rules (from the manifest module, reused unchanged):
- Files: `file_sha256(path)` — SHA-256 of the file's bytes as read,
  streamed in 64 KB chunks.
- JSON values: `canonical_sha256(value)` — SHA-256 of
  `json.dumps(value, sort_keys=True, separators=(",", ":"))`.

## 2. What the base runner gains

`scripts/benchmark_csx_srb.py` (`main()`) builds a run manifest with
`build_run_manifest` and writes it next to the results, and the results
JSON gains one field: `manifest_id` (the derived id, a pointer to the
manifest). The pin fields live in the manifest — not duplicated in the
results JSON. (The alternative — pins inline in the results JSON — is
rejected in §6: there is no checker for a bare results JSON, so it
would need a second verifier for the same binding.)

### 2.1 `runner_sha256`

`file_sha256(Path("scripts/benchmark_csx_srb.py"))` — the runner's own
file, hashed from disk at run time. The extended runner already pins
the base runner this way (`base_runner_sha256` in its manifest); here
it is the base manifest's own `runner_sha256`. If the runner file
changes, the manifest's `runner_sha256` changes and its `manifest_id`
changes with it (the id is derived from `run_id` + `runner_sha256`),
so an old manifest can never be mistaken for a run of the new runner.

### 2.2 `implementation` — the two modules the base run executes

| Path | What the base run uses from it |
|---|---|
| `backend/app/exposure.py` | `correlate_exposure` + `SUPPORTED_SCHEMA_VERSION` (graph_controls) |
| `backend/validation/recovery_properties.py` | `check_recovery_properties`, `bounded_failure_check` (state_controls) |

Hashed as `file_sha256(mod.__file__)` on the imported module objects —
the hash is of the file actually loaded, not of a path that might
differ from what Python imported. This is exactly how the extended
runner pins its six modules.

Note the set is **two, not six**: the base run does not execute
`cut_sets.py`, `blast_radius.py`, `policy_synthesis.py`, or
`manifests.py` — those are pinned by the extended manifest because the
extended runner measures the policy/requalification families. Pinning a
file the base run never executes would make the base manifest go stale
on an unrelated change; omitting a file it does execute is the M-1 gap
itself. The completeness rule is: **every file the base run executes
is pinned, nothing it does not execute is pinned.** The full executed
set is: the runner (§2.1), these two modules, the four reference files
(§2.3), and the two driver outputs (§2.4). The solver (z3) is not a
file: it is already recorded as a version string in `environment`
(`z3: "5.1.0"`), and the manifest's `environment` carries the same
dict — that is the existing scheme's treatment of the solver, kept
unchanged.

### 2.3 `inputs` — the four reference files

Dep ids, kinds, and input classes — identical to the extended
manifest's `inputs`, because these are the same four files:

| Dep id | Kind | Input class | Hashed by |
|---|---|---|---|
| `file:backend/validation/validate_recovery_properties.py` | `reference_driver` | `reference_verdict` | `file_sha256(Path(...))` |
| `file:backend/validation/external_recovery_model.py` | `reference_model` | `reference_verdict` | `file_sha256(Path(...))` |
| `file:backend/validation/validate_extended_recovery_models.py` | `reference_driver` | `reference_verdict` | `file_sha256(Path(...))` |
| `file:backend/validation/extended_recovery_models.py` | `reference_model` | `reference_verdict` | `file_sha256(Path(...))` |

`build_run_manifest` requires every input to carry a `sha256` and a
valid `input_class` (one of `real_public_dataset`, `local_collection`,
`lab_observation`, `generated_model`, `reference_verdict`) and raises
`ValueError` otherwise. The four files are hashed from disk — the
bytes the run used, never a hash copied from feed metadata.

### 2.4 `reference_outputs` — the two driver JSONs, whole

| Dep id | Value |
|---|---|
| `reference:42` | `canonical_sha256(details_42)` |
| `reference:33` | `canonical_sha256(details_33)` |

where `details_42` / `details_33` are the **full parsed JSON** of the
two driver runs (the whole stdout of `backend.validation.
validate_recovery_properties` and `backend.validation.
validate_extended_recovery_models`, run as subprocesses with
`--timeout 60`).

This requires one change inside the base runner: its current
`reference_agreement(module)` keeps only four summary fields
(`scope`, `cases`, `matched`, `runner_seconds`) and discards the rest.
It must keep the full parsed report — the extended runner's
`reference_detail(module)` does exactly this (same subprocess call,
returns `json.loads(completed.stdout)` whole) — and derive the summary
from it. The summary in the results JSON is unchanged; only the
discarded full report is now retained for hashing.

**Consequence, stated explicitly:** the driver JSON includes
`duration_seconds`, which varies run to run. So the `reference:42` /
`reference:33` hashes are per-run records, not stability checks: a
re-run produces a new manifest, and the old manifest's reference
outputs no longer match the fresh driver output. That is correct
behaviour, not a bug — the manifest records what *that* run consumed,
and a re-run consumes a new driver output. The old manifest going
stale after a re-run is the state machine working as designed.

### 2.5 `frozen_tree` — reuse, relocated

`build_run_manifest` requires a `frozen_tree` dict (values may be
None). The base manifest reuses the extended runner's `_frozen_tree()`
(commit from `git rev-parse HEAD`, fallback `"uncommitted-tree"`;
migration head from `backend/migrations/versions/`; graph schema from
`SUPPORTED_SCHEMA_VERSION`; the three R2 fingerprints scraped from
`refinement_scope.py`).

**Relocation required.** `_frozen_tree()` currently lives in
`scripts/csx_srb_benchmark.py`, which imports the base runner
(`from scripts.benchmark_csx_srb import graph_controls, measure,
state_controls`). If the base runner imported `_frozen_tree` from
there, the import would be circular. So `_frozen_tree` moves into
`scripts/csx_srb_manifest.py` as a shared function (a pure move, no
behaviour change), and both runners import it from there. The move is
part of this fix's implementation, not a separate task: the frozen-tree
computation must live in exactly one place, or the two runners' trees
will drift.

**L-8 is inherited, not fixed here.** `_frozen_tree` takes the
lexicographic max of revision strings as the migration head and
resolves `git` via PATH (review §6, L-8). The base manifest inherits
both weaknesses by reusing the function. That is acceptable because the
relocation makes L-8's fix land once, in the shared location, for both
runners — the L-8 fix is a separate, smaller change and must not be
folded into this one.

### 2.6 `environment`, `run_id`, `base_runner_sha256`

- `environment`: the same dict the results JSON already carries
  (`python`, `platform`, `architecture`, `z3`) — passed through, not
  recomputed.
- `run_id`: `str(uuid.uuid4())`, fresh per run (same as the extended
  runner).
- `base_runner_sha256`: `None` in the base manifest. The field exists
  so the extended manifest can point at the base runner; the base run
  *is* the base runner, so it has no base runner of its own.
  `build_run_manifest` accepts `None` for it.

### 2.7 The manifest file and the results pointer

- **Manifest file:** `csx-srb-base-manifest.json`, written to the
  checkout root by the base runner (alongside the results). Distinct
  from the extended runner's `csx-srb-benchmark-manifest.json` — one
  manifest per run, and the base run and the extended run are different
  runs with different `run_id`s. Gitignored by design, like the
  extended manifest and the results (review §6, O-2: the Mac run's
  manifest and results live on the Mac, not in the repo).
- **Results JSON:** gains exactly one field, `manifest_id` (the
  derived id from §1), so the cited record names its manifest. No other
  change to the results format: `dataset`, `input_classification`,
  `environment`, `reference_agreement`, `state_controls`,
  `graph_controls` are byte-for-byte the same shape as today (the
  current record has exactly those six keys). The measurements are
  untouched by this fix.
- **External recording:** the manifest's own hash goes into SHA256SUMS
  next to the results, the same way the extended manifest's hash is
  recorded. The manifest never pins itself. The runbook's verification
  step (`shasum -a 256 csx-srb-results.json`) gains a second line for
  `csx-srb-base-manifest.json`.

## 3. Where the pin is checked

Three check points, and only three. No other place reads the pins.

### 3.1 At run time — nothing is checked, by design

A run always records the current hashes: the manifest is built from
the files as they are at run time, so its state is `"current"` by
construction at build time. The base runner does not compare anything
while running, and it must not refuse to run because an old manifest
is stale — a stale old manifest is a record of an old run, not an
error in the new one. The check happens after the run, against the
recorded manifest.

### 3.2 At manifest build — `build_run_manifest` refuses malformed input

The builder raises `ValueError` (and the base runner lets it
propagate — non-zero exit, no manifest written, no results printed)
if: the run has no `run_id`; the runner path or its sha256 is missing
(`"Run manifest needs the runner path and its sha256"`); the
environment is not a dict or lacks `python`; `frozen_tree` is not a
dict; any input lacks a sha256 (`"Input ... carries no sha256"`) or a
valid input_class; any reference output lacks a sha256; any
implementation entry is not a 64-hex hash (`"Implementation entry ...
needs a 64-hex sha256"`). A malformed manifest is never written — the
fail-closed gate is at build time, before anything is recorded.

### 3.3 At verification — `check_run_manifest`, run by whoever cites the run

The verifier recomputes the current hashes and calls
`check_run_manifest(manifest, current_hashes)`:

- **Inputs + reference outputs**, keyed by dep id (`file:<path>`,
  `reference:42`, `reference:33`): `current_hashes[dep_id]` is the
  freshly computed hash, `"deleted"` if the file is gone, `None` if it
  cannot be read at all.
- **Implementation**, keyed by **bare path**
  (`backend/app/exposure.py`, `backend/validation/recovery_properties.py`):
  this is the L-9 key rule — implementation entries are looked up by
  bare path while inputs use `file:` dep ids. A verifier that builds
  `current_hashes` keyed only by dep id would miss every
  implementation entry and report `unknown`. The base-manifest verifier
  must document this rule in its own docstring (the L-9 fix — keying
  implementation entries as `file:<path>` for consistency — is a
  separate change to the manifest module, not part of this fix).
- **Who runs it:** MacBook at verification of the implementation, and
  the P11 verification pack at re-verification. The runbook gains a
  verification step: after the run, recompute the hashes and check the
  manifest; the run is citable only while the check returns
  `"current"`.

## 4. What breaks if the pin mismatches — fail closed, exact behaviour

| What changed | Check result | Consequence |
|---|---|---|
| An implementation file (`exposure.py` or `recovery_properties.py`) | `{"state": "stale", "changed": ["backend/app/exposure.py"]}` (or the recovery path) | The run's numbers are no longer citable as the recorded run. The fix is to **re-run** (new `run_id`, new manifest). Never edit the manifest to match the new hash — a manifest is a record of a run, not a living document. |
| A reference file (any of the four in §2.3) | `{"state": "stale", "changed": ["file:backend/validation/..."]}` | Same: re-run. The driver or model changed, so the agreement numbers (42/42, 33/33) were produced by different code than the manifest pins. |
| A driver output (re-run produces different JSON, e.g. a different `duration_seconds`) | `{"state": "stale", "changed": ["reference:42"]}` (or `reference:33`) | Same: re-run. Per §2.4 this is expected on any re-run — the old manifest is a record of the old run, and it is stale by design once its inputs have moved. |
| The runner file itself | The new run's `runner_sha256` differs, so its `manifest_id` differs; the old manifest's `runner_sha256` no longer matches the current file | A verifier comparing the recorded runner hash against the current file finds the mismatch. The old manifest is not "wrong" — it records the old runner — but it cannot be cited as a run of the new runner. |
| A pinned file deleted | `{"state": "stale", "deleted": [...]}` | Same: re-run (after restoring the file, if the deletion was accidental). |
| A pinned file unreadable, or the manifest malformed | `{"state": "unknown", "unreadable": [...]}` | **Never `"current"`.** An `unknown` manifest is not citable at all — the verifier must treat it as a failed check, not as "no change found". |
| The manifest file itself edited by hand | Its hash no longer matches the SHA256SUMS entry recorded next to the results | Detected by the external hash check, not by `check_run_manifest` (the manifest never pins itself). The remedy is the same: re-run; do not repair the hash by hand. |

**What does NOT break:** the measurements. `state_controls` and
`graph_controls` are computed by the same code, unchanged. The results
JSON gains only `manifest_id`. A run that produces a manifest is still
the same benchmark — it is now a benchmark whose provenance can be
checked.

## 5. Migration — none

The record is a file, not a table; the change is additive.

- **No migration of existing records.** The VM's
  `reference-benchmark.json` and the Mac's `csx-srb-results.json`
  (`093ce9bf…`) predate the fix and are **not** retro-pinned. They stay
  exactly as they are, cited with their external SHA256SUMS hash. Their
  status is honestly "unpinned", not "stale" — `stale` means a pinned
  record whose inputs moved; these records were never pinned. The
  first pinned base record is produced by the next run after the fix
  lands.
- **No re-run is required to land the fix.** The fix lands as code
  (the runner change + the `_frozen_tree` relocation + the runbook
  step); the next scheduled run — or the next P11 verification run —
  produces the first pinned record.
- **No schema change.** The manifest format is the existing
  `build_run_manifest` format; the results JSON gains one additive
  field (`manifest_id`). Nothing that reads the current results JSON
  breaks: the six existing keys are unchanged in shape.

## 6. Rejected alternative — pins inline in the results JSON

M-1's fix text offers a second option: record `runner_sha256` + the
implementation hashes inside the base runner's output JSON, without a
manifest file. Rejected, for three reasons:

1. **No checker exists for a bare results JSON.** `check_run_manifest`
   works on manifests. Inline pins would need a second verifier for
   the same binding — a second format, a second key rule, a second
   state machine to keep in sync with the manifest module's.
2. **The extended runner already settled this.** Its output carries no
   pins; the manifest carries them. Following the same split keeps one
   binding format across both runners, so a verifier that understands
   the extended manifest understands the base manifest with no new
   code.
3. **The results JSON is a measurement record.** Adding pin fields to
   it mixes provenance into the measurements. The `manifest_id`
   pointer (§2.7) gives the cited record its link to the pins without
   duplicating them.

## 7. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to the reference drivers: the 42-case driver's output still
  has no self-pin (review §6, M-1 notes `reference-models.md:61` says
  so explicitly). The base manifest pins the driver's *output* hash,
  which is the binding the base run needs; the driver's own self-pin is
  a separate fix (the 33-case driver already self-pins with
  `checker_sha256` + `models_sha256`).
- No L-8 fix (lexicographic-max migration head, PATH-resolved `git`):
  inherited by reuse, fixed once in the shared location by the L-8 fix.
- No L-9 fix (bare-path vs `file:` dep-id keys): documented in §3.3
  as a trap for the base verifier, fixed separately in the manifest
  module.
- No change to the extended runner except the `_frozen_tree` import
  (a pure move — its measurements, its manifest format, and its
  manifest filename are unchanged).
- No Mac touch. No change to the cited evidence: the Mac's
  `csx-srb-results.json` (`093ce9bf…`) remains the cited base run
  until the next run produces the first pinned record.

## 8. How MacBook checks this design

1. **Implementation set completeness:** every file the base run
   executes is pinned (runner + 2 modules + 4 reference files + 2
   driver outputs = 9 pinned items), and nothing it does not execute
   is pinned. The test: read `benchmark_csx_srb.py`'s imports and
   subprocess calls and match them against §2.2–§2.4, line by line.
2. **Hash rules match the manifest module:** files via `file_sha256`,
   JSON via `canonical_sha256` — no new hash rule anywhere in the
   design.
3. **Check points are named and owned:** build-time refusal (§3.2),
   verification-time check (§3.3) with the caller named (MacBook, then
   the P11 pack). No check point is "someone will check it later".
4. **Fail-closed behaviour is exact:** every mismatch row in §4 names
   the check result and the remedy (re-run, never hand-edit). No row
   ends in "current".
5. **Migration is none:** §5 names the existing records and their
   honest status ("unpinned", not "stale"), and no re-run is required
   to land the fix.
