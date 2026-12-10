# Mac dataset refresh package — landing note (Alpha), 2026-12-07

**Status:** package assembled in the VM, ready to apply the
moment the Mac is back online. **The Mac is offline now — nothing
has been applied.** MacBook verifies this package before anything
lands. VM only, no Mac touch in assembling it.

## Why this refresh exists

The Mac's landed dataset copies are two revisions behind, and
both gaps land together (Beta reproducibility policy §4 —
refresh together, not piecemeal):

1. The Mac's landed manifest is the **old hash
   `a488dacc50a49e21…`** (pre-terms-review). The current
   manifest is **`c11808f0…`** (SNAP terms-review update).
2. The Mac's landed `build_manifest.py` carries the **old SNAP
   reason** ("terms for the selected input need review before
   any fetch") and **no `record_sha256`** (Beta policy §1.4,
   implemented 2026-12-07 in the work dir).

## Package contents

`~/workspace/v4-work/csx-srb-dataset/mac-refresh-package/`
— mirrors the Mac layout, so each file copies straight to its
destination. All 5 payload files verified byte-identical to
their VM sources (cmp).

| Package file | Bytes | MD5 | SHA-256 |
|---|---|---|---|
| `datasets/build_manifest.py` | 12,721 | `19df565858c3f575146da401b45aab6a` | `a408bc22c9135b3bb38137715e88042bf3a7cbd41f44bd3fb8311f1d72141654` |
| `datasets/acquire_records.py` | 9,571 | `45513f03b875d378ca0a67d08adec60c` | `e50672d220b86072afbf0534a0963db9e533c5cf04c4dfc816bf0ce01c1fd5bd` |
| `datasets/manifests/dataset-manifest.json` | 12,290 | `b0fa79d61714b3591ecc2209f05f91b6` | `c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8` |
| `datasets/manifests/SHA256SUMS` | 1,196 | `984a47115c84e44a652c6fb2b6ce5aa2` | `0b50695ba070205a77accc13186d011e005ac1a7bf07ac84871a08ab9de8d20c` |
| `evidence/csx-srb/dataset-manifests/dataset-manifest.json` | 12,290 | `b0fa79d61714b3591ecc2209f05f91b6` | `c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8` |

The two `dataset-manifest.json` copies are the same file
(same bytes, same hash) for the two destinations. The
`package-SHA256SUMS` in the package root hashes all 5 payload
files + this note, so MacBook can verify the package as
received. **The shipped manifest was NOT rebuilt for this
package** — it stays `c11808f0…` until the next build (see
"Next build", below).

## Mac destinations (all under `/Users/mohit/College/ERI-v4/`)

| Package file | Mac destination |
|---|---|
| `datasets/build_manifest.py` | `datasets/build_manifest.py` (replace) |
| `datasets/acquire_records.py` | `datasets/acquire_records.py` (replace) |
| `datasets/manifests/dataset-manifest.json` | `datasets/manifests/dataset-manifest.json` (replace) |
| `datasets/manifests/SHA256SUMS` | `datasets/manifests/SHA256SUMS` (replace) |
| `evidence/csx-srb/dataset-manifests/dataset-manifest.json` | `evidence/csx-srb/dataset-manifests/dataset-manifest.json` (place; `evidence/csx-srb/` is NOT gitignored — it is the evidence) |

Also update `evidence/csx-srb/SHA256SUMS` (pins every manifest
in the evidence tree): add the line for
`dataset-manifests/dataset-manifest.json` with hash
`c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8`,
matching the existing entries' path format; if an old
`a488dacc…` entry for the same file is there, replace it
rather than adding a second line.

## Order to apply (after MacBook verifies the package)

1. **Place the two scripts** in `datasets/` (root).
2. **Place the manifest + SHA256SUMS** in
   `datasets/manifests/`.
3. **Place the evidence copy** in
   `evidence/csx-srb/dataset-manifests/` and update
   `evidence/csx-srb/SHA256SUMS` (above).
4. **Pull-back verify** (below). Only when every check passes
   does the refresh count as landed.

## Pull-back verification (run on the Mac after placement)

Per file — size + MD5 must match the table above:

```sh
cd /Users/mohit/College/ERI-v4/datasets
md5 build_manifest.py acquire_records.py
md5 manifests/dataset-manifest.json manifests/SHA256SUMS
md5 ../evidence/csx-srb/dataset-manifests/dataset-manifest.json
```

Expected MD5s: `19df5658…` (build_manifest.py),
`45513f03…` (acquire_records.py), `b0fa79d6…`
(both manifest copies), `984a4711…` (SHA256SUMS).

Manifest integrity — from `datasets/`:

```sh
cd /Users/mohit/College/ERI-v4/datasets
sha256sum -c manifests/SHA256SUMS
```

Expected: **13/13 OK** (12 artifacts + the manifest; the
paths in SHA256SUMS are relative to `datasets/`).

Record hashes — from the Mac's own raw NVD files, using the
landed helper, **without rebuilding the manifest**:

```sh
cd /Users/mohit/College/ERI-v4/datasets
python3 -c "from build_manifest import _record_sha256; from pathlib import Path; print(_record_sha256(Path('raw/nvd-CVE-2020-14343.json'))); print(_record_sha256(Path('raw/nvd-CVE-2023-32681.json')))"
```

Expected:

| File | `record_sha256` |
|---|---|
| `raw/nvd-CVE-2020-14343.json` | `ba2ef0e72c1491652cd5791b74616510fa4dbfc993444f135d19324ae1284af7` |
| `raw/nvd-CVE-2023-32681.json` | `e950643b533c11ae5c52ac4413ca5893cba75a4f77448a10345309214d3eee3a` |

(The `c11808f0…` manifest itself does not yet carry
`record_sha256` — it was built before the field existed. The
values above are verified against the raw files, which is
what the next build will pin.)

## What NOT to do in this landing

- **Do NOT copy the VM's `raw/nvd-p7-summary.json`** (or any
  VM summary) to the Mac. The Mac's summary carries the Mac's
  own fetch provenance (`fetched_at`); it is regenerated
  locally (see "Next build"). The package deliberately
  contains no summaries.
- **Do NOT rebuild the manifest as part of this landing.**
  The shipped manifest stays `c11808f0…` until the next build.
- **Do NOT touch** `datasets/raw/`, `datasets/normalized/`,
  `datasets/adapters/`, `acquire.py`, or `acquire_zoo.py` —
  unchanged, byte-identical to the Mac's copies already.
- **Do NOT touch** the frozen r6 app, `qual-final6`, or the
  private `main` branch.

## Next build (separate step, after this landing + MacBook sign-off)

1. Run `acquire_records.py` in `datasets/` (resume mode — all
   files exist, no network). It rewrites
   `raw/nvd-p7-summary.json` with `record_sha256` on the two
   NVD records. (The new `build_manifest.py` requires the
   field — a build before this step fails on the missing key.
   That dependency is by design: the summary is the claim, the
   file is the evidence.)
2. Run `build_manifest.py` in `datasets/`. The new manifest
   carries `record_sha256` on the two NVD entries; its hash
   will differ from `c11808f0…` — record the new hash then.
3. Re-place the new manifest in both destinations
   (`datasets/manifests/` and
   `evidence/csx-srb/dataset-manifests/`) and update both
   SHA256SUMS files; pull-back verify again (13/13 +
   record_sha256 values above).
