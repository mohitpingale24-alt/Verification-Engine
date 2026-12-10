# L-5 fix design — pin the normalized outputs + the adapters in the dataset manifest

**Finding:** L-5 (security review 20261207b, §6) — the manifest pins
raw bytes but not normalized outputs or adapters. The dataset is
supplied in two forms: raw acquisition bytes, and normalized JSONL
(the adapters' outputs, which the benchmark reads). The manifest pins
raw files' hashes (`manifests/dataset-manifest.json`, `artifacts`,
12 entries, `source_version`, `attribution`, `input_class`,
`source`, `fetched_at`, `license`, `license_url`) but not the
normalized outputs or the adapter code that produced them — a changed
adapter or a corrupted normalized file would not be caught. Normalized
outputs are produced by running the adapters after acquisition; the
manifest is built after normalization, so the normalized files exist
at build time. A changed adapter could silently produce different
outputs, or a normalized file could be corrupted, and nothing in the
manifest would notice.

**Design only.** No code, no manifest changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. What is pinned today — and what is not

`build_manifest.py` pins 12 raw artifacts (one entry each, `file` /
`bytes` / `sha256` / `source` / `source_version` / `fetched_at` /
`license` / `license_url` / `attribution` / `input_class`), plus —
for NVD only — a `record_sha256` (the canonical-JSON hash of the
record inside the file, because NVD stamps the envelope with the
fetch time and the file hash can never reproduce). Each entry's hash
is recomputed from disk and checked against its summary's recorded
hash; on mismatch the build refuses (`SystemExit`, "HASH MISMATCH
for {filename}: summary says … — the artifact changed after its
summary was written. Refusing."). The manifest's own hash is recorded
externally in `manifests/SHA256SUMS` (13 lines: 12 artifacts + the
manifest file), so `sha256sum -c manifests/SHA256SUMS` verifies the
whole set with a standard tool. The manifest does not pin itself.

What is **not** pinned:

- The 7 normalized JSONL files in `normalized/` (2,532 records,
  ~4.4 MB) — the form the benchmark actually reads.
- The 7 adapter files in `adapters/` — the code that produced those
  outputs.

A normalized file can be edited (or corrupted by a truncated write)
and no check notices, because nothing records what its bytes should
be. An adapter can be edited (changing what the normalized output
*means* — a field renamed, a filter widened, a severity remapped)
and nothing records what its bytes should be either. The two gaps are
one finding because they are the two halves of the same provenance
chain: the normalized output is only trustworthy if both the output
bytes and the code that produced them are pinned.

## 2. What is pinned — the exact set

### 2.1 The 7 normalized files

| File | Records | Bytes | Source | Produced by |
|---|---|---|---|---|
| `normalized/kev.jsonl` | 1,814 | 2,529,595 | cisa-kev | `adapters/normalize_kev.py` |
| `normalized/epss.jsonl` | 3 | 2,386 | first-epss | `adapters/normalize_epss.py` |
| `normalized/attack.jsonl` | 706 | 1,779,404 | mitre-attack | `adapters/normalize_attack.py` |
| `normalized/osv.jsonl` | 2 | 5,282 | osv | `adapters/normalize_osv.py` |
| `normalized/nvd.jsonl` | 2 | 5,645 | nvd | `adapters/normalize_nvd.py` |
| `normalized/cveorg.jsonl` | 2 | 4,473 | cve-org | `adapters/normalize_nvd.py --cveorg` |
| `normalized/zoo.jsonl` | 3 | 58,983 | internet-topology-zoo | `adapters/normalize_zoo.py` |

Total: 2,532 records. Note the asymmetry: 6 `normalize_*.py`
adapters produce 7 files, because `normalize_nvd.py` produces two
(`nvd.jsonl` by default, `cveorg.jsonl` with `--cveorg`). The mapping
is recorded per file (§3), so a reader can see which adapter produced
which output without guessing.

### 2.2 The 7 adapter files

| File | Bytes | Role |
|---|---|---|
| `adapters/common.py` | 3,726 | Shared helpers (`build_record`, `load_summary`, `write_jsonl`) — imported by all six `normalize_*.py` |
| `adapters/normalize_kev.py` | 2,762 | KEV → `kev.jsonl` |
| `adapters/normalize_epss.py` | 5,678 | EPSS → `epss.jsonl` |
| `adapters/normalize_attack.py` | 4,468 | ATT&CK → `attack.jsonl` |
| `adapters/normalize_osv.py` | 2,787 | OSV → `osv.jsonl` |
| `adapters/normalize_nvd.py` | 4,116 | NVD / CVE.org → `nvd.jsonl`, `cveorg.jsonl` |
| `adapters/normalize_zoo.py` | 4,853 | Zoo → `zoo.jsonl` |

`common.py` is pinned even though it produces no file itself: all six
`normalize_*.py` import it (`from common import build_record,
load_summary, write_jsonl`), so a change to `common.py` changes what
every adapter does. Leaving it out would pin the six adapters and
leave the code they all share unpinned — the same hole, one file down.
The `__pycache__/` directory under `adapters/` is **not** pinned (it
is a build artifact, regenerated from the sources; pinning it would
record bytecode that changes on every Python version).

**What is deliberately not pinned:** the summaries (`raw/*-summary.json`)
— they are already checked against the files they describe by the
existing hash-mismatch refusal, and they are inputs to the manifest,
not outputs of it. The `manifests/` directory itself (other than the
manifest file, whose hash is already in SHA256SUMS). The `raw/`
acquisition scripts (`acquire.py`, `acquire_records.py`,
`acquire_zoo.py`) — they are the fetchers, not the normalizers; their
outputs (the raw files) are already pinned, and pinning the fetchers
is a separate concern (the L-1/L-3/L-4 fixes cover their behaviour,
not their bytes). If a future review wants the fetchers pinned, it is
a one-section addition in the same shape as §3.2 — the design does
not add it now, because the finding is about the normalization chain.

## 3. Where the pins live — two new manifest sections

Two new top-level sections in `manifests/dataset-manifest.json`,
alongside the existing `artifacts` (raw) section. The manifest's
`manifest_id` stays `"csx-srb-dataset-v1"` (it is the dataset's id,
not the format's) and `version` goes **1 → 2** (the manifest's shape
changed — two new top-level sections — and a consumer reading the
manifest should know which shape it is).

### 3.1 `normalized` — one entry per normalized file

Each entry mirrors the artifact entry's shape (so a reader, and a
checker, treats the three sections uniformly), with one extra field
naming the producer:

```json
{
  "file": "normalized/kev.jsonl",
  "bytes": 2529595,
  "sha256": "<sha256 of the file as built>",
  "source": "cisa-kev",
  "records": 1814,
  "produced_by": "adapters/normalize_kev.py",
  "input_class": "real_public_dataset"
}
```

- `file` / `bytes` / `sha256` — the same as an artifact entry: the
  path relative to the work dir, the byte count, and the SHA-256
  recomputed from disk at build time.
- `source` — the slug-form origin, matching the artifact entry for
  the same source (`cisa-kev`, `first-epss`, `mitre-attack`, `osv`,
  `nvd`, `cve-org`, `internet-topology-zoo`). This is what lets a
  reader (and the cross-check in §6.3) tie a normalized file to the
  raw artifact it was derived from.
- `records` — the JSONL line count. It is a second, cheap integrity
  signal (a truncated file loses lines as well as changing its hash),
  and it is the number a consumer can check without hashing a 2.5 MB
  file. It is recorded, not checked, at build time (like `bytes`).
- `produced_by` — the adapter path that produced the file. For
  `cveorg.jsonl` the value is `"adapters/normalize_nvd.py --cveorg"`
  (the flag is part of the producer identity — the same file with a
  different flag is a different producer).
- `input_class` — `"real_public_dataset"`, as for the raw artifacts
  (the normalized files are the same inputs, in normalized form).

`license`, `license_url`, `attribution`, `fetched_at`, and
`source_version` are **not** repeated in the normalized entries —
they belong to the raw artifact (the same source's raw entry already
carries them, and repeating them would let the two copies drift).
A normalized entry is a pin on the *output*, not a second copy of the
source's metadata.

### 3.2 `adapters` — one entry per adapter file

```json
{
  "file": "adapters/normalize_kev.py",
  "bytes": 2762,
  "sha256": "<sha256 of the file as built>"
}
```

No `source`, no `license`, no `input_class` — the adapters are code,
not data, and none of those fields apply. `file` / `bytes` / `sha256`
are the whole entry: the path relative to the work dir, the byte
count, and the SHA-256 recomputed from disk at build time. The
adapter's hash is recorded here and **only** here — the normalized
entries name the adapter by path (`produced_by`), and this section is
the single source of truth for what its bytes were. (Recording the
adapter hash inline in the normalized entry as well would duplicate
it and let the two copies drift.)

### 3.3 SHA256SUMS — extended, same format

`manifests/SHA256SUMS` gains 14 lines (7 normalized + 7 adapters) in
the same `sha256sum` format, so it becomes 27 lines (12 raw artifacts
+ 7 normalized + 7 adapters + the manifest file). No format change —
the file is still one `hash  path` line per pinned file, and the
manifest's own hash is still the last line. This is the existing
pattern (the artifact hashes already appear both in the manifest and
in SHA256SUMS): the manifest is the rich record (with `source`,
`produced_by`, `records`), and SHA256SUMS is the flat, checkable
record. The chain is closed: SHA256SUMS pins the manifest file (so
editing the manifest's sections breaks the manifest's line), the
manifest pins the normalized files and adapters (so editing a section
breaks the manifest's hash), and SHA256SUMS pins the normalized files
and adapters directly (so editing a file breaks its own line). A
tamper anywhere in the chain breaks `sha256sum -c`.

## 4. Who computes them — `build_manifest.py`, at build time, after normalization

`build_manifest.py` computes all of it, at build time, reusing the
`_sha256(path)` helper it already has (streamed, 1 MB chunks — the
same helper that hashes the 2.5 MB `kev.jsonl` without loading it
whole). The workflow is acquire → normalize → build manifest, and the
manifest is built after normalization, so the normalized files exist
when the builder runs. The builder gains two loops in the same shape
as the existing `_entry()` calls:

- For each of the 7 normalized files: check the file exists and is
  readable; compute its hash from disk; count its lines; record the
  entry (§3.1).
- For each of the 7 adapter files: check the file exists and is
  readable; compute its hash from disk; record the entry (§3.2).

**There is no summary to check the normalized files against at build
time** — unlike the raw artifacts, which are checked against their
summaries' recorded hashes (`expected_sha`), the normalized files
have no prior recorded hash. The build *records* their hashes (like
it records the manifest's own hash in SHA256SUMS); it does not
*check* them against a previous value. The check happens at
verification time (§5). This is the same pattern as the manifest's own
hash: recorded at build, checked later.

**Missing files refuse the build.** If a normalized file or an
adapter file is missing (or unreadable) at build time, the builder
refuses with a named `SystemExit`, in the existing style:

```
build_manifest: NORMALIZED FILE MISSING for normalized/kev.jsonl — run the adapters first. Refusing.
build_manifest: ADAPTER MISSING for adapters/normalize_kev.py — the producer code is not in the tree. Refusing.
```

A missing normalized file means the normalization did not run, and
the manifest must not be built from an incomplete normalized set —
a manifest that silently omits a normalized file would be an
incomplete pin, and a consumer could not tell "not yet normalized"
from "normalized file deleted". The refusal is the same fail-loud
discipline as the existing HASH MISMATCH refusal. (The raw
artifacts' refusal already works this way: a missing raw file fails
the hash check, because `_entry()` hashes a file that is not there.)

## 5. What breaks if a pin mismatches — build vs verification

The two moments are different, and the design keeps them distinct:

| Moment | What is checked | On mismatch |
|---|---|---|
| **Build** (`build_manifest.py`) | The normalized files and adapters exist and are readable. (Their hashes are *recorded*, not checked — there is no prior value.) | `SystemExit` with the named missing-file error (§4). The manifest is not written, and SHA256SUMS is not written — a failed build leaves the previous manifest untouched. |
| **Verification** (`sha256sum -c manifests/SHA256SUMS`) | Every pinned file's hash — raw, normalized, adapter, and the manifest file itself — recomputed from disk and compared with SHA256SUMS. | `sha256sum` prints `normalized/kev.jsonl: FAILED` (its own output, per file) and exits non-zero. The verification fails; the dataset is not trusted until the mismatch is explained (a legitimate rebuild re-records the pins; an unexplained mismatch is treated as corruption or tampering, and the manifest is rebuilt only after the cause is understood — never by hand-editing the recorded hash). |

The verification is the existing tool (`sha256sum -c`), extended to
cover the new files — **no new verifier is written**. That is the
point of putting the normalized and adapter hashes in SHA256SUMS
(§3.3): the check is one command a reviewer can run without the
project's code, and its output names the exact file that failed.
(The manifest-level check — recomputing the `normalized` and
`adapters` sections and comparing them with the manifest — is the
richer check a future P11 verification step could add; it is not
needed here, because the manifest file's own hash in SHA256SUMS
already ties the sections to the checked file: editing a section
changes the manifest's hash, which breaks the manifest's SHA256SUMS
line.)

**What a mismatch does not do:** it does not delete or rewrite
anything. The verification is read-only — it reports, and the operator
decides. A legitimate change (an adapter edited on purpose, a
re-normalization after a raw refetch) is handled by re-running the
adapters and rebuilding the manifest, which re-records all the pins
in one step; the old manifest's hashes are superseded, not edited in
place.

## 6. Verification

### 6.1 The normalized-byte test — one changed byte is caught

In a scratch copy of the dataset tree (never the live tree):

1. Build the manifest (the new sections are recorded).
2. Change exactly one byte in `normalized/epss.jsonl` (e.g. flip a
   digit in a score) — and, separately, in a second run, change one
   byte in `normalized/kev.jsonl` (the largest file, to prove the
   check works at 2.5 MB, not just on a 2 KB file).
3. Run `sha256sum -c manifests/SHA256SUMS`.
4. Assert it exits non-zero and names the changed file
   (`normalized/epss.jsonl: FAILED` / `normalized/kev.jsonl: FAILED`),
   and that every other line passes. Assert the manifest's own line
   still passes (the manifest was not edited — only the normalized
   file was).

The test uses the smallest file (`epss.jsonl`, 3 records) for the
precise case and the largest (`kev.jsonl`, 1,814 records) for the
scale case, because a check that only works on small files is not a
check.

### 6.2 The adapter-byte test — one changed byte is caught

Same shape, on the producer side:

1. Build the manifest.
2. Change exactly one byte in `adapters/normalize_epss.py` (e.g. a
   character in a comment — the hash changes even though the behaviour
   does not, which is the point: the pin is on the bytes, not on the
   behaviour) — and, separately, in `adapters/common.py` (the shared
   helper, to prove the shared code is pinned too, not just the six
   `normalize_*.py`).
3. Run `sha256sum -c manifests/SHA256SUMS`.
4. Assert it exits non-zero and names the changed file, and that
   every other line passes.

The comment-byte case matters: it proves the pin catches a change
that does *not* change the output. A pin that only caught behaviour
changes would be a reproducibility test, not an integrity pin — and
the finding is about integrity (a changed adapter, even a
cosmetically changed one, must be visible).

### 6.3 The cross-check — a normalized record names its raw input

Each normalized record carries a `sha256` field naming the raw file
it was derived from (verified live: `osv.jsonl`'s records carry
`cf388f23…`, which is the OSV summary's recorded hash). The verifier
checks, for every record in every normalized file, that the record's
`sha256` equals the corresponding raw artifact's hash in the
manifest's `artifacts` section. A normalized file whose records name
a raw hash that is not in the manifest — or that names the wrong
source's raw hash — fails the check. This is a consistency check, not
a pin: it ties the normalized outputs to the pinned raw inputs
without re-running the adapters, and it catches a normalized file
that was regenerated from a different (unpinned) raw file. It runs as
part of the verification step, after `sha256sum -c` passes.

### 6.4 The missing-file test — the build refuses

In a scratch copy, delete `normalized/kev.jsonl` and run
`build_manifest.py`. Assert it exits non-zero with the named
missing-file error (§4) and that no new manifest was written (the
previous manifest file is untouched). Repeat with
`adapters/normalize_kev.py` deleted. This proves the build does not
silently produce an incomplete pin.

## 7. The stated limit — what the pins do NOT prove

The pins prove the normalized files and the adapters have not changed
**since the build**. They do **not** prove the normalized files were
produced by the pinned adapters. That would require re-running the
adapters on the pinned raw files and comparing the outputs — a
reproducibility check, not a manifest check. The reproducibility
procedure already exists separately (the refetch check re-ran the
acquisition; the adapters' determinism is documented in
`refetch-reproducibility.md`), and it is out of scope for this fix.
The design states the limit plainly so the pins are not oversold: if
an adapter is edited *after* normalization but *before* the manifest
build, the manifest records the new adapter and the old output as a
pair, and no check in this design notices the mismatch. The
`produced_by` field (§3.1) plus the `records` count (§3.1) plus the
cross-check (§6.3) narrow that window (a stale output would still
have to match the raw hashes and the record counts), but they do not
close it. Closing it is the reproducibility check's job, and it stays
separate.

## 8. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to the manifest's `manifest_id` (`"csx-srb-dataset-v1"`),
  the `artifacts` section, the `sources` verdicts, or the raw
  acquisition scripts.
- No change to the adapters' behaviour, the normalized records'
  shape, or the normalization workflow (acquire → normalize → build
  manifest).
- No new verifier program — the verification is the existing
  `sha256sum -c` on the extended SHA256SUMS (§5).
- No pinning of `__pycache__/`, the summaries, or the raw acquisition
  scripts (§2.2).
- No change to the L-1 fix (redirect policy), the L-2 fix (streaming
  gzip cap), the L-3 fix (CVE-id validation), or the L-4 fix (OSV
  resume verification): all separate findings in the same files,
  none folded in here.
- No Mac touch.

## 9. How MacBook checks this design

1. **The pinned set is exact and complete:** §2 names all 7
   normalized files (with record counts and bytes, so the set can be
   counted) and all 7 adapter files (including `common.py`, with the
   reason it is pinned — every adapter imports it). The test: after
   implementation, the manifest's `normalized` section must have 7
   entries and its `adapters` section 7 entries, and SHA256SUMS must
   have 27 lines.
2. **The fields are named and the duplication is avoided:** §3.1
   names `produced_by` (path only) and §3.2 names the `adapters`
   section as the single source of truth for adapter hashes. The
   test: no adapter hash appears twice in the manifest.
3. **The build-time behaviour is exact:** §4 names the two refusal
   messages and the rule that a failed build writes nothing. The
   test: §6.4 — delete a normalized file, assert the refusal and the
   untouched manifest.
4. **The verification covers both directions:** §6.1 proves a
   changed normalized byte is caught, §6.2 proves a changed adapter
   byte is caught (including a comment-only change and a `common.py`
   change). A fix that only pins one half fails the other half's test.
5. **The limit is stated, not hidden:** §7 says plainly that the
   pins do not prove the normalized files were produced by the pinned
   adapters, and names the reproducibility check as the procedure
   that does. A design that claimed the pins prove provenance would
   fail this check.
