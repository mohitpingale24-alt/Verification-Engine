# L-2 fix design — cap gzip decompression (streaming, abort over the cap)

**Finding:** L-2 (security review 20261207b, §6) — `gzip.decompress`
without a streaming cap. The gz file is capped at 10 MB, but
`gzip.decompress` materialises the entire decompressed stream before
`validate()` runs — and the 50 MB decompressed cap is enforced only
*after* that. A 10 MB gz of highly compressible data expands ~1000×,
so a crafted response could allocate gigabytes before the cap is ever
consulted. The real EPSS file is 2.9 MB gz → 12.8 MB decompressed, so
this needs a compromised upstream or TLS MITM, not a normal feed — but
the cap that exists is checked in the wrong place, and a cap checked
after the allocation is not a cap.

**Design only.** No code, no decompression changes, no Mac touch.
MacBook verifies this design before any implementation.

## 1. The call sites — three `gzip.decompress`, all EPSS bulk, all the same shape

A grep over the P6 tree, the CSX-SRB dataset tree, and the app backend
mirror finds exactly three `gzip.decompress` call sites. There is no
other gzip input in the codebase (the remaining `gzip` hits are the
word inside ATT&CK descriptions and normalized records, not code).
All three decompress the same file — the FIRST EPSS bulk CSV — and all
three check the decompressed size only afterwards, inside a validator.

| # | Site | Today | Cap check today (after decompression) |
|---|---|---|---|
| 1 | `threat_intel/epss.py:78`, `fetch_bulk()` — the app module, used by the live threat-intel refresh | `text = gzip.decompress(raw).decode("utf-8")`, in `try/except (OSError, EOFError, UnicodeDecodeError)` → `SchemaError("cannot decompress EPSS file: …")` | `validate_bulk()`: `if len(text.encode("utf-8")) > MAX_DECOMPRESSED_BYTES: raise SchemaError("EPSS file over the decompressed size cap")` |
| 2 | `fetch_epss.py:133`, `main()` — the standalone prototype fetcher | `text = gzip.decompress(raw).decode()`, in `try/except (OSError, EOFError, UnicodeDecodeError)` → `_fail("cannot decompress EPSS file: …")` (SystemExit 1) | `validate()`: `if len(text.encode()) > MAX_DECOMPRESSED_BYTES: raise _fail("decompressed EPSS file over the size cap")` |
| 3 | `csx-srb-dataset/acquire.py:76`, `acquire_epss()` — the dataset acquisition script (also in the landed copy, `csx-srb-dataset-landing/datasets/acquire.py:76`) | `text = gzip.decompress(raw).decode()` — **no** `try/except` around it; a corrupt gz raises raw `OSError`/`EOFError` out of the acquisition | None of its own; relies on `fetch_epss.validate(text)` afterwards |

All three share the same constants (duplicated in `epss.py` and
`fetch_epss.py`): `MAX_GZ_BYTES = 10 MB`, `MAX_DECOMPRESSED_BYTES =
50 MB`, `MIN_ROWS = 100_000`, `MAX_ROWS = 1_000_000`.

**The reference pattern** (already in the tree, and the model for this
fix): `adapters/normalize_epss.py:59` streams with
`gzip.open(..., "rt")` and iterates line by line — it never
materialises the whole decompressed file. It is the shape §3 adopts,
with a cap added (see §6 for why the normalizer itself needs no
change).

## 2. The cap — 50 MB, unchanged, and why that number is right

**The cap stays `MAX_DECOMPRESSED_BYTES = 50 MB`.** The bug is *when*
it is checked, not *what* it is. The number is justified by the
largest legitimate file, measured 2026-12-07 from the file on disk
(`epss-all-recommendation.md` §1 — not from the feed page, not from
memory):

| Size | Measured value | Cap | Headroom |
|---|---|---|---|
| Compressed gz | 2,941,349 B (~2.9 MB) | `MAX_GZ_BYTES` 10 MB | ~3.4× |
| Decompressed CSV | 12,794,665 B (~12.2 MiB) | `MAX_DECOMPRESSED_BYTES` 50 MB | ~3.9× |
| Rows | 419,895 CVE rows (refetch: 420,485, +590) | `MAX_ROWS` 1,000,000 | ~2.4× |

- **Growth:** the file grows ~590 rows/day (~18 KB/day decompressed
  at ~30 B/row). 50 MB gives ~4× headroom — years of growth at the
  observed rate — before a legitimate feed would ever approach it.
- **Consistency:** at ~30 B/row, the 1M-row cap corresponds to ~30 MB,
  so the row cap and the byte cap are consistent — neither is absurdly
  looser than the other. The byte cap is the last line of defence
  against malformed or long-line input; the row cap is the semantic
  bound on well-formed input. Both stay.
- **The bomb math:** the gz cap (10 MB) is enforced at fetch time, so
  the worst decompressed size an attacker can present is a 10 MB gz
  of highly compressible data — ~1000× expansion, ~10 GB. The fix
  stops that at 50 MB + one chunk (§3), not at ~10 GB.

**A correction, stated explicitly:** the brief for this design says
"the EPSS bulk is ~2.9 MB compressed, ~334 MB normalized". The
~334 MB is the **normalized `--all` JSONL output** (419,895 verbose
per-record JSON objects, ~800 B each) — it is **not** the decompressed
CSV, and it is **not** the cap's basis. The decompression cap governs
the gunzipped CSV (12.8 MB real). The 334 MB output is bounded
transitively by the input caps (1M rows max) and governed
operationally by the DO NOT RUN recommendation for `--all` (no
consumer, stale-by-tomorrow) — see §6. Conflating the two would set
the cap 26× too high and defeat the fix. (Side note, a doc correction
to bundle with the fix: `normalize_epss.py`'s docstring says `--all`
produces "~60 MB JSONL"; the measured estimate is ~334 MB. The
docstring is stale.)

## 3. The mechanism — stream with a running total, abort over the cap

One shared helper, in `threat_intel/core.py` (the shared-bounds
module — it already holds the fetch bounds, the error types, and
`sha256_hex`; a decompression cap is a bound, so it lives there):

```python
def decompress_capped(data: bytes, *, max_bytes: int) -> bytes
```

- **No default for `max_bytes`.** Each caller passes its module's
  `MAX_DECOMPRESSED_BYTES` explicitly, so the cap is visible at every
  call site and the tests can pass a small cap (§7).
- **Streaming, chunked:** the helper drives a `gzip.decompressobj()`,
  feeding the compressed input in 64 KB chunks (the same chunk size
  `file_sha256` uses) and collecting the output with a running total.
  The moment the total exceeds `max_bytes`, it raises — it does not
  finish decompressing, and it does not return what it has so far.
  The worst allocation is `max_bytes` + one 64 KB chunk (~50 MB),
  never the bomb's full expansion.
- **Truncation is still an error.** `gzip.decompress` rejects a
  truncated stream internally (EOFError); a streaming helper must
  preserve that, or the rewrite would silently accept a truncated file
  as complete — violating the existing rule ("A truncated file is never
  presented as a complete score set", `epss.py` `validate_bulk`
  docstring). So after the input is exhausted the helper calls
  `.flush()` and verifies `decompressobj.eof` is True; if not, it
  raises (truncated stream) instead of returning partial output.
- **Corrupt input behaves as today.** A corrupt gz raises `OSError`
  (bad magic, bad CRC) from the decompressobj, exactly as
  `gzip.decompress` raises it today — the callers' existing
  `except (OSError, EOFError, …)` clauses cover it unchanged.
- **Returns bytes, not text.** The callers keep their own `.decode()`
  exactly as today (including their `UnicodeDecodeError` handling).
  The helper changes only the decompression step, not the decoding
  step — minimal change at each call site (one line each: replace
  `gzip.decompress(raw)` with `decompress_capped(raw, max_bytes=
  MAX_DECOMPRESSED_BYTES)`).
- **`fetch_epss.py` imports the helper.** The script is
  standalone-runnable *and* imported by `acquire.py` (which already
  inserts the P6 dir into `sys.path`). When run standalone, the
  script's own directory is `sys.path[0]` and contains the
  `threat_intel` package, so `from threat_intel.core import
  decompress_capped` works in both modes with no `sys.path` change.
  The policy is not duplicated in the script.

The three call sites after the fix:

| Site | New decompression line | Cap error path |
|---|---|---|
| `epss.py:78` (`fetch_bulk`) | `raw_bytes = decompress_capped(raw, max_bytes=MAX_DECOMPRESSED_BYTES)` then `.decode("utf-8")` as today | The helper's `SchemaError` propagates as-is (see §4) |
| `fetch_epss.py:133` (`main`) | Same replacement | The helper's `SchemaError` is caught and mapped to `_fail(...)` (see §4) |
| `acquire.py:76` (`acquire_epss`) | Same replacement | The helper's `SchemaError` propagates out of `acquire_epss` (fail-closed, non-zero exit, nothing written — see §4) |

## 4. The error — what is raised, and the partial output is discarded

**Raised:** `core.SchemaError` — a decompressed file over the cap is
"retrieved but invalid", which is exactly what `SchemaError` means in
this codebase (vs `FetchError`, which is "could not be retrieved").
The message names the cap and the bytes seen:

```
decompressed data over the 52428800-byte cap (52494336 bytes seen)
```

The byte count is the running total at the moment of abort, so the log
tells the operator how far over the cap the stream went — useful for
distinguishing "the feed grew past the cap" (a little over) from "a
bomb" (far over, stopped at the cap + one chunk).

**Per caller:**

- **`epss.py` (`fetch_bulk`):** the helper's `SchemaError` propagates
  unchanged. The existing `try/except (OSError, EOFError,
  UnicodeDecodeError)` around the decompress stays for corrupt-input
  and decode errors; the cap error is already a `SchemaError` and
  needs no wrapping. Note the message differs from the old
  post-hoc message (`"EPSS file over the decompressed size cap"`) —
  deliberately: the old message is kept for the post-hoc check in
  `validate_bulk` (which stays as a second, belt-and-braces check on
  the decoded text — see §5), and the new message says the abort
  happened *during* decompression. Two messages for two different
  moments, each naming its moment.
- **`fetch_epss.py` (`main`):** the `SchemaError` is caught and mapped
  to the script's existing failure path: `_fail("decompressed EPSS
  file over the size cap")` → `SystemExit(1)`, error on stderr, no
  summary. The script's existing message is preserved so its callers
  (and `acquire.py`, which shells nothing but imports the module's
  `validate`) see the same failure text as today.
- **`acquire.py` (`acquire_epss`):** the `SchemaError` propagates out
  of the acquisition, which exits non-zero. This is fail-closed: the
  summary is written *after* validation, and the gz artifact is
  written *after* validation too, so a cap breach writes nothing —
  no summary, no artifact, no partial file.

**Partial output is always discarded.** The helper raises before
returning, so the caller never receives partial bytes; the accumulated
chunks are locals inside the helper and are dropped when it raises.
No caller writes, stores, or validates a partial decompression — there
is no code path in which a half-decompressed file is presented as a
score set. This is the property the old code lacked: today the full
decompressed text exists in memory (and is then validated) before the
cap is consulted; after the fix, over-cap output never exists as a
value anywhere.

## 5. What does NOT change

- **The caps themselves:** `MAX_GZ_BYTES` 10 MB, `MAX_DECOMPRESSED_BYTES`
  50 MB, `MIN_ROWS` 100,000, `MAX_ROWS` 1,000,000 — all unchanged (§2).
- **The post-hoc check stays.** `validate_bulk()` / `validate()` keep
  their `len(text.encode()) > MAX_DECOMPRESSED_BYTES` check. It is now
  a second, belt-and-braces check on the decoded text (defence in
  depth: it also catches a caller that bypasses the helper), and it
  costs nothing — the text it measures is at most 50 MB, because the
  helper already aborted anything larger. The row-count checks
  (`MIN_ROWS` / `MAX_ROWS`) also stay in the validators, enforced
  after decompression: they need the full text to count lines, and
  with the byte cap enforced during decompression the text they count
  is bounded at 50 MB.
- **The fetch bounds:** timeout, attempts, gz cap, empty-body
  rejection — unchanged. The decompression cap is a second layer after
  the fetch cap, not a replacement for it.
- **Body validation:** the model header, column header, CVE-id,
  numeric-range, and row-count checks are unchanged, and still run on
  the decompressed text.
- **The scores table:** `fetch_bulk` still returns the full
  `scores` dict for all rows; the fix changes how the text is
  produced, not what is produced from it.

## 6. Out of scope, noted — the normalizer and the `--all` output

- **`adapters/normalize_epss.py:59`** streams with `gzip.open(..., "rt")`
  and iterates line by line — it never materialises the whole
  decompressed file, so it does not have the L-2 bug. It has **no byte
  cap and no row cap on the stream itself**, but it needs none from
  this fix: its input is the local `raw/epss_scores-current.csv.gz`,
  a file already fetched, validated, and hash-pinned by the dataset
  manifest — not untrusted network input. The bomb risk does not
  apply the same way to a pinned local file. No change to the
  normalizer in this fix. (Adjacent observation, not a finding: the
  normalizer takes the file's sha256 from the summary's recorded value
  rather than recomputing it from the file — the hash is trusted, not
  re-verified, at normalize time. That is a separate, smaller gap.)
- **The `--all` output (~334 MB)** is a normalization output, not a
  decompressed input. It is bounded transitively by the input caps
  (1M rows max × ~800 B/record) and governed operationally by the
  DO NOT RUN recommendation (no consumer, stale-by-tomorrow). This fix
  does not cap it, and does not need to. The docstring correction
  (§2: "~60 MB" → "~334 MB") is bundled with the fix because it is
  the same file's stale size claim, not because the output is capped.

## 7. Verification

Tests go in `tests/test_threat_intel.py`, alongside the existing EPSS
validate tests (`test_epss_validate_good_small`,
`test_epss_validate_row_count_floor`,
`test_epss_validate_bad_header_and_bad_row`) — no new test module, no
new harness. All three are unit tests (no network, run under
`-m "not live"`).

### 7.1 The bomb test — the cap aborts during decompression

Build a gzip bomb in the test (no fixture file): a small compressed
payload that expands far past a small cap — e.g. 1 MB of zeros
(compresses to ~1 KB) — and call the helper with an **explicit small
cap** (`max_bytes=1_000`):

```python
bomb = gzip.compress(b"\x00" * 1_000_000)
with pytest.raises(SchemaError, match="over the 1000-byte cap"):
    decompress_capped(bomb, max_bytes=1_000)
```

The small cap is the point: the helper takes `max_bytes` as a
parameter, so the test proves the abort logic without allocating a
50 MB bomb. Assertions:

- The helper raises `SchemaError` (not `OSError`, not a return value)
  and the message names the cap.
- The raise happens **during** decompression, not after: assert the
  elapsed time is small (a generous bound, e.g. under 2 s for a bomb
  that would expand to 1 MB — a decompress-then-check implementation
  would still pass the raise but would have materialised the full
  1 MB first; the time bound plus a code read of the chunked loop is
  the behavioural proof of streaming). A stronger variant, if the
  reviewer wants it: a bomb expanding to 200 MB with a 1 MB cap —
  a decompress-then-check implementation would allocate 200 MB and
  be visibly slow; the streaming helper allocates ~1 MB + one chunk
  and raises immediately.
- No partial output is returned or written: the test asserts the
  exception (there is no return value to inspect), and a code read
  confirms the helper raises before returning.

### 7.2 The real-file test — the legitimate file still decompresses

Two parts:

- **Synthetic legitimate input, real cap:** build a small valid EPSS
  CSV in the test (the existing `epss_text` helper already builds
  one: model header + column header + a few rows), gzip it, and call
  the helper with the real cap (`max_bytes=MAX_DECOMPRESSED_BYTES`).
  Assert it returns the full text byte-identical to the input. This
  proves the real cap does not trip on legitimate input, with no
  fixture file and no network.
- **The real file, when present:** decompress the dataset's
  `raw/epss_scores-current.csv.gz` (2,941,349 B) through the helper
  with the real cap and assert it returns 12,794,665 B and 419,895
  rows. The test reads the checked-in raw file when present and skips
  otherwise (`pytest.mark.skipif` on the file's existence) — the raw
  file is a dataset artifact, not a test fixture, so the test must not
  fail when it is absent. (The refetch moved the file to 2,945,326 B /
  420,485 rows; the test asserts the row count from the file's own
  header/summary, not a hardcoded 419,895, so a daily feed move does
  not break it spuriously.)

### 7.3 Truncation still fails, and the live test still passes

- **Truncation:** a gz cut mid-stream (valid header, truncated body)
  must raise, not return partial output. Assert `pytest.raises`
  on the helper (the `eof` check, §3) — this preserves the existing
  "truncated file is never presented as a complete score set" rule,
  which the streaming rewrite must not silently drop.
- **Live regression:** the existing test
  `test_live_epss_bulk_and_cross_check` (`@pytest.mark.live`) already
  exercises `epss.fetch_bulk()` end to end against the real feed
  (rows > 100,000, model version, `CVE-2021-44228` > 0.99, API
  cross-check agrees). After the fix it must pass with `-m live` —
  its pass proves the streaming helper handles the real 2.9 MB gz
  exactly as `gzip.decompress` did.

## 8. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to any cap value (50 MB, 10 MB, 100k/1M rows — all
  unchanged; only the *moment* the byte cap is enforced moves).
- No change to the normalizer (`normalize_epss.py`) beyond the
  docstring correction (§2); no cap on the `--all` output.
- No change to the L-1 fix (redirect policy) or the L-3 fix (CVE-id
  validation before URL interpolation): both are separate findings in
  the same files, and neither is folded in here.
- No Mac touch. No change to the app's refresh, the routes, or the
  stored EPSS data — the refresh inherits the fix through
  `epss.fetch_bulk`, and a cap breach surfaces through the failure
  audit the refresh already writes.

## 9. How MacBook checks this design

1. **The three sites are all named** (§1) with file and line:
   `epss.py:78`, `fetch_epss.py:133`, `acquire.py:76`. The test: grep
   the three files for `gzip.decompress` after implementation and
   confirm no call remains.
2. **The cap is justified, not just stated:** §2 ties 50 MB to the
   measured 12,794,665 B file and the ~590-row/day growth, and
   corrects the 334 MB conflation (normalized output, not decompressed
   input). The test: the numbers must match `epss-all-recommendation.md`
   §1.
3. **The mechanism is streaming, not decompress-then-check:** §3 names
   the chunked loop, the running total, the abort moment, and the
   `eof` truncation check. The test: read the helper and confirm there
   is no path that materialises the full output before the cap is
   consulted.
4. **Partial output is discarded:** §4 states it as a property (the
   helper raises before returning; no caller ever sees partial bytes).
   The test: the bomb test (§7.1) asserts the raise, and a code read
   confirms no return path exists on breach.
5. **The verification covers both directions:** §7.1 proves a bomb is
   stopped, §7.2 proves the legitimate file still decompresses, §7.3
   proves truncation still fails and the live feed still works. A fix
   that only does one half fails the other half's test.
