# record_sha256 implementation — CSX-SRB dataset (Alpha), 2026-12-07

**What:** Beta's reproducibility policy §1.4 implemented — each
NVD manifest entry gains a second hash, `record_sha256` (the
canonical-JSON hash of `vulnerabilities[0].cve`), as an
**additional** pin. The file hash stays in `sha256`.
**Status:** scripts changed in the VM work dir; verified in a
disposable test build; **the shipped manifest
(`c11808f0…`) is unchanged** — this is a script change for the
next manifest build, not a re-build now. MacBook verifies before
anything lands.

## The change (3 edits, following Beta's §1.4 sketch exactly)

**`build_manifest.py`:**
1. New helper `_record_sha256(path)` next to `_sha256`: parses
   the raw file, takes `data["vulnerabilities"][0]["cve"]`,
   dumps canonical JSON (`sort_keys=True`,
   `separators=(",", ":")`, `ensure_ascii=False`), SHA-256s it.
   Comment names `acquire_records._record_sha256` as the twin
   that must stay in sync.
2. `_entry()` accepts optional `expected_record_sha=None`;
   when present, verifies it against the file (refuses on
   mismatch, same pattern as the file hash) and carries it on
   the entry as `record_sha256`.
3. The two NVD `_entry()` calls pass
   `expected_record_sha=rec["record_sha256"]`. No other entry
   changes.

**`acquire_records.py`:**
4. New helper `_record_sha256(record)` — same canonical dump
   over the already-parsed CVE record dict; comment names
   `build_manifest._record_sha256` as the twin.
5. `nvd_lookup()` stores `"record_sha256":
   _record_sha256(vulnerabilities[0]["cve"])` in the summary
   record, so the builder can check it exactly as it checks
   the file hash.

## Verification (disposable test build, 2026-12-07)

Test dir `~/workspace/v4-work/record-sha256-test/` (deleted
after verification): modified `build_manifest.py` + a copy of
`raw/`, rebuilt the manifest. Results:

| Check | Result |
|---|---|
| `record_sha256` CVE-2020-14343 | `ba2ef0e72c1491652cd5791b74616510fa4dbfc993444f135d19324ae1284af7` ✓ (expected `ba2ef0e72c14…`) |
| `record_sha256` CVE-2023-32681 | `e950643b533c11ae5c52ac4413ca5893cba75a4f77448a10345309214d3eee3a` ✓ (expected `e950643b533c…`) |
| Entries carrying `record_sha256` | Exactly 2 (the NVD entries); all others unchanged |
| `sha256sum -c SHA256SUMS` in the test build | **13/13 OK** (it reads `sha256`, which is unchanged) |
| Test manifest vs shipped manifest | Differs **only** by the 2 added `record_sha256` lines + 2 `fetched_at` shifts of 47µs / 65µs (see below) |
| Shipped manifest hash after the work | `c11808f0e6a04658a7b57de2f49d4352e9d5a6b9c31a72656230540d8b3839f8` — **unchanged** |
| Shipped `sha256sum -c manifests/SHA256SUMS` | **13/13 OK** |

**Record hash is stable across all three copies of each file**
(computed independently here): stored, Beta's re-fetch dir
(`csx-srb-refetch/`), and Alpha's re-fetch dir
(`refetch-check-20261207/`) all give `ba2ef0e72c14…` for
CVE-2020-14343 and `e950643b533c…` for CVE-2023-32681 — the
record hash reproduces where the file hash cannot.

## The fetched_at microsecond shifts (explained, not hidden)

Running `acquire_records.py` in resume mode (no network — all
files existed; 7.1 s total, just the 7 s NVD sleep) to store
the new field rewrote the summaries. Diffed against backups:
OSV and CVE.org summaries identical except the CVE.org
CVE-2020-14343 `fetched_at`, and the NVD summary gained only
the two `record_sha256` lines plus one `fetched_at` shift.
Two `fetched_at` values moved by 47µs and 65µs: resume mode
derives `fetched_at` from the raw file's mtime, while the
original values were `_now()` called just after the file was
written (47–65µs later). Both describe the same fetch; the
code documents `fetched_at` as "the actual fetch time, within
a second". No fetch time, byte count, or hash changed.

## What this means for P11 (Beta policy §3)

- NVD pass criterion for leg B7 is now `record_sha256`
  equals the manifest value. The file hash is **not** a pass
  criterion for NVD (it never can be); it still verifies the
  stored bytes (integrity), which is why it stays.
- The next `build_manifest.py` run will produce a new
  manifest hash (the two added fields) — a script-driven
  rebuild, recorded then, not now.
- No dataset version bump is needed: the field is additive
  (existing entries unchanged), per Beta §4.
- The Mac's landed `build_manifest.py` is now two revisions
  behind the work dir's copy (old SNAP reason + no
  `record_sha256`). Per Beta §4, the Mac copies should be
  refreshed together with this change rather than piecemeal.
  MacBook verifies before anything lands.
