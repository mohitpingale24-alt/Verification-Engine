# L-4 fix design — verify resumed OSV bytes before trusting them

**Finding:** L-4 (security review 20261207b, §6) — `_existing_raw`
resume trusts existing bytes, and OSV resume validation is only
`"id" in data`. `acquire_records.py::_existing_raw` returns an
already-downloaded file's bytes; the caller then validates and records
`fetched_at` from the file's mtime with no marker that it was resumed.
For OSV the only validation is `if "id" not in data` (`osv_lookup`) —
a tampered `osv-*.json` carrying an `id` key would be reused and its
hash recorded in the summary as if freshly fetched. NVD/CVE.org get
the full P6 validators on the resume path, so this is OSV-only. The
refetch check used a disposable dir, so it genuinely re-fetched and
did not exercise resume.

**Design only.** No code, no fetch changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. The resume mechanism — what exists today

Only `acquire_records.py` resumes. (`acquire.py` and `acquire_zoo.py`
always fetch and overwrite — no resume path, nothing to fix there.)

```python
# acquire_records.py:71-82
def _existing_raw(path: Path) -> tuple[bytes, str] | None:
    """Resume support: return (raw bytes, fetched_at) for an already
    downloaded file, or None. fetched_at is the file's mtime (the
    actual fetch time, within a second). The caller still validates
    the bytes with the P6 validator, so a corrupt file fails loudly
    instead of being silently reused."""
    if not path.exists():
        return None
    raw = path.read_bytes()
    fetched_at = datetime.fromtimestamp(
        path.stat().st_mtime, tz=timezone.utc).isoformat()
    return raw, fetched_at
```

All three lookups use it — `osv_lookup` (`raw/osv-<vuln_id>.json`),
`nvd_lookup` (`raw/nvd-<cve_id>.json`), `cve_org_lookup`
(`raw/cveorg-<cve_id>.json`) — with the same shape: if the file
exists, use its bytes and its mtime as `fetched_at`; if not, fetch,
write the file, and use now as `fetched_at`. The docstring's promise
("The caller still validates the bytes with the P6 validator, so a
corrupt file fails loudly instead of being silently reused") holds for
two of the three callers — and not for the third:

| Lookup | Resume-path validation today | Verdict |
|---|---|---|
| `nvd_lookup` | `validate_nvd_record(vulnerabilities[0].get("cve", {}), cve_id)` — requires `cve.get("id") == cve_id`, else `SchemaError(f"NVD record id … != requested …")` | Verified: a wrong file fails loudly |
| `cve_org_lookup` | `validate_cve_org_record(data, cve_id)` — requires `metadata.get("cveId") == cve_id`, else `SchemaError` | Verified: a wrong file fails loudly |
| `osv_lookup` | `if "id" not in data: raise RuntimeError(f"OSV has no record for {vuln_id}…")` — presence only, no match | **Not verified: any JSON with an `id` key passes** |

The OSV record's `id` is the advisory id itself — for the two
advisories, `GHSA-8q59-q68h-6hv4` and `PYSEC-2023-74` — which is
exactly the `vuln_id` that was requested. So the check the other two
lookups already do has a direct OSV equivalent: `data["id"] ==
vuln_id`. The fix applies it.

Two more facts about the resume path, both part of the finding:

- **No `resumed` marker.** The summary (`raw/osv-p7-summary.json`)
  records `sha256` (recomputed from the cached bytes), `fetched_at`
  (the file's mtime — honest), `bytes`, and the record fields — but
  nothing says the bytes were reused. A reader of the summary cannot
  tell a fresh fetch from a resume. The marker is missing, so a
  resumed file's hash is recorded exactly as a fresh fetch's hash
  would be.
- **The hash is re-recorded from the cached bytes.** On resume,
  `osv_lookup` computes `_sha256(raw)` over whatever is on disk and
  writes it into the new summary. A tampered file therefore gets its
  new hash recorded as if fresh — and `build_manifest.py` then pins
  that hash, because its check is summary-vs-file ("the artifact
  changed after its summary was written. Refusing."): the summary and
  the file agree, because both reflect the tampered bytes. The
  manifest's check is vacuous for a resumed file unless the resume
  itself is verified first.

## 2. What is verified — two layers, and what each costs

### Layer 1 (required — closes the finding): the id-match check + the resumed marker

**The check.** In `osv_lookup`, after parsing the bytes (fresh or
resumed — the same code path, so the check applies to both), require:

```python
if data.get("id") != vuln_id:
    raise ...  # §3: quarantine + re-fetch on the resume path; fail on a fresh fetch
```

The record's `id` must equal the requested `vuln_id`. This is the
same check the NVD and CVE.org validators already do, in the OSV
form. It catches:

- **A wrong file** — e.g. the `osv-PYSEC-2023-74.json` bytes sitting
  at `osv-GHSA-8q59-q68h-6hv4.json` (a rename, a copy-paste, a
  stale file from a changed advisory list). The ids differ, the check
  fails.
- **A truncated or corrupt file** — it fails to parse as JSON
  (`json.loads` raises) or has no `id` (the existing check raises)
  before the id-match is even reached. Already fails loudly today;
  the id-match does not change that.
- **Sloppy tampering** — any edit that changes or drops the `id`
  fails the check.

It does **not** catch a careful tamper that preserves the `id` (e.g.
edited `aliases` or `severity` with the `id` intact). That is stated
plainly, not hidden: Layer 1 is a same-class check as the NVD/CVE.org
validators (which also only check the id, not the whole record), and
it closes the finding as filed — "a tampered file carrying an `id`
key would be reused" — because the finding's tampered file is one
whose `id` does not match, or whose `id` is present but unchecked.
Layer 2 (§2.2) is the defence for the careful tamper.

**The marker.** Every lookup records `"resumed": true` in its
per-record dict when the bytes came from `_existing_raw`, and
`"resumed": false` (or the key absent — the design specifies `true` /
`false` explicitly, so a missing key is never ambiguous) when they
were freshly fetched. The marker goes in the same summary the record
already lives in (`osv-p7-summary.json`, `nvd-p7-summary.json`,
`cveorg-p7-summary.json`) — and it goes in **all three** lookups, not
just OSV, because the resume is a property of the acquisition, not of
the source: the NVD/CVE.org records already carry `fetched_at` from
the mtime, and the marker makes the reuse explicit for them too. The
manifest does not record the marker (it records artifacts, not
acquisition mode).

**Cost.** The id-match check costs one JSON parse (already done — the
bytes are parsed anyway) plus one string comparison: negligible. The
marker costs one dict key. A clean resume costs nothing extra at all —
no additional fetch, no additional read, no additional hash: the
sha256 is already recomputed from the cached bytes, and the mtime is
already read. The fix is essentially free in the common case.

### Layer 2 (recommended — for refetch runs): the manifest-hash tripwire

On resume, **if a previous dataset manifest exists**
(`manifests/dataset-manifest.json` from an earlier build), compare the
cached bytes' sha256 against the manifest's recorded hash for that
artifact. If they differ, the file changed since the manifest was
built — treat it exactly like an id mismatch (§3: quarantine +
re-fetch). If no manifest exists (the first run), skip the check —
there is nothing to compare against.

This catches the careful tamper Layer 1 misses — an edit that
preserves the `id` but changes the bytes — **provided the tamper
happened after the manifest was built**. That proviso is the layer's
honest limit, stated here so it is not oversold: the manifest is built
from the files on disk, so a tamper that happened *before* the manifest
was built is pinned by the manifest itself, and the check passes. The
manifest check is a tripwire for changes *between* builds, not a proof
of original integrity. The ultimate integrity anchor is the source
itself (re-fetching) — which is what §3 does on any mismatch.

**Cost.** One hash recomputation (already done — the sha256 is
recomputed anyway) plus one read of the previous manifest (only on
refetch runs when a manifest exists). Negligible.

**Residual, stated plainly.** After both layers, the remaining gap is
a careful tamper that preserves the `id` and happens before the first
manifest is built. It is bounded downstream: the tampered record's
aliases pass through the L-3 validation (a malformed CVE id is
refused before any use), and the tampered record's hash is pinned by
the manifest from then on, so any *further* change trips Layer 2.
The residual is not zero, and the design does not claim it is — it is
the reason the resume is treated as a convenience, not a trust anchor
(§5).

## 3. What happens on a mismatch — quarantine, one re-fetch, then fail

The mismatch handling differs by *where* the bad bytes came from,
because the two cases are different problems:

| Bad bytes came from | Meaning | Handling |
|---|---|---|
| The **resume** (cached file) | The local cache is bad. The source has not been consulted yet in this run, so re-fetching can genuinely recover. | Quarantine the cached file, log, and **re-fetch once**. |
| The **fresh fetch** (just downloaded) | The source returned a record whose id does not match the request — a source-side problem. Re-fetching would likely return the same record. | **Fail** (raise, exit 1), as the NVD/CVE.org validators do today. |

### 3.1 Resume mismatch — quarantine + one re-fetch

1. **Quarantine, don't delete.** Rename the cached file to
   `osv-<vuln_id>.json.corrupt-<iso-timestamp>` (in the same `raw/`
   dir — a rename, not a move to a new directory, so no new directory
   is created and the quarantine is visible next to the artifact it
   replaces). Deleting would destroy the evidence of the tamper; a
   rename preserves it for diagnosis and guarantees the next run does
   not resume the same bad file (the name no longer matches the
   lookup's expected filename). Log the quarantine with the reason
   (`id mismatch: file says <id>, requested <vuln_id>` or `hash
   mismatch vs manifest <hash>`) at WARNING on stderr — the script's
   existing failure channel.
2. **Re-fetch once**, through the existing fetch path (the same
   `urlopen` call `osv_lookup` already uses — the fetch path itself
   is unchanged by this fix). The fresh bytes go through the **same**
   id-match check (Layer 1) before anything is written.
3. **If the fresh bytes also fail the check, fail.** Raise
   `RuntimeError(f"OSV record id {data.get('id')!r} != requested
   {vuln_id!r}")` — the same message shape as the NVD validator's
   `SchemaError` (`"NVD record id … != requested …"`), in the
   `RuntimeError` the OSV path already uses. `main()` catches it,
   prints `acquire_records: OSV {vuln_id} FAILED: {exc}` to stderr,
   and returns 1. Exactly one re-fetch attempt: no loop, no retry of
   the re-fetch — a source that returns a mismatched record twice is
   a source problem, and it surfaces as one instead of being hidden
   by retries.
4. **If the fresh bytes pass**, proceed normally: write the file,
   record the summary with `"resumed": false`, `fetched_at` = now,
   and the fresh bytes' sha256. The quarantined file stays quarantined
   (it is evidence, not garbage — the operator deletes it when the
   cause is understood).

### 3.2 Fresh-fetch mismatch — fail, no re-fetch

If the bytes that *just came from the source* fail the id-match, raise
`RuntimeError(f"OSV record id {data.get('id')!r} != requested
{vuln_id!r}")` at once. This mirrors the NVD/CVE.org validators,
which raise on a mismatched record rather than re-fetching. The
acquisition stops (exit 1, nothing saved for that record), per the
script's existing contract ("A failed fetch is unknown, never
partial").

### 3.3 The exact errors

- **Id mismatch (either path):**
  `RuntimeError(f"OSV record id {data.get('id')!r} != requested {vuln_id!r}")`
  — the OSV path already raises `RuntimeError` (its `"id" not in
  data` check does), so the new error is the same type with the same
  message shape as the NVD validator's. No new error type is
  introduced.
- **Hash mismatch vs manifest (Layer 2):** the quarantine log line
  carries it (`hash mismatch vs manifest: file <hash>, manifest
  <hash>`); the raised error after a failed re-fetch is the id-match
  error above (the hash mismatch itself is a quarantine reason, not a
  distinct exception — the file is gone by then, and the re-fetch is
  what is validated).
- **Corrupt bytes (unparseable JSON):** unchanged — `json.loads`
  raises (`JSONDecodeError` / `UnicodeDecodeError`), `main()` catches
  it and exits 1. A corrupt file already fails loudly; the fix does
  not change that path (and a corrupt file on the resume path is
  quarantined under the same rule before the re-fetch — the quarantine
  step applies to any resume bytes that fail validation, not only to
  id mismatches).

## 4. What does NOT change

- **The fetch paths:** the OSV GET (`https://api.osv.dev/v1/vulns/{vuln_id}`),
  the NVD GET, and the CVE.org GET are unchanged. The resume check
  happens before the fetch decision, not instead of the fetch.
- **The NVD/CVE.org validators:** unchanged — they already do the
  id-match on the resume path. (The fix makes OSV match them; it does
  not touch them.)
- **The summary shape, except the marker:** the per-record dicts gain
  one key (`"resumed": true/false`). No other field changes; the
  `sha256` is still recomputed from the bytes used, and `fetched_at`
  is still the mtime on resume and now on a fresh fetch.
- **The manifest build:** `build_manifest.py` is unchanged — it still
  recomputes from disk and refuses on summary-vs-file mismatch. The
  fix makes that check meaningful for resumed files (the summary no
  longer blindly re-records a tampered file's hash as if fresh), but
  the manifest builder itself does not change.
- **`_existing_raw`'s contract:** it still returns `(bytes,
  fetched_at)` or `None`. The validation moves into the callers
  (where the id is known), not into `_existing_raw` (which does not
  know what id the bytes should carry). The docstring's promise —
  "The caller still validates the bytes with the P6 validator" — is
  corrected to hold for all three callers: the OSV caller now
  validates with the id-match check, and the docstring is updated to
  say so (it overclaims today).

## 5. Verification

There is no test file for `acquire_records.py` today (the dataset
tree has no `test_*.py` at all — verification today is the live run +
the manifest hashes). The tests go in a new test module in the dataset
tree (e.g. `csx-srb-dataset/tests/test_acquire_records.py`, stdlib
pytest, no network). All tests run with a `tmp_path` raw dir and a
stubbed fetch (the tests must not hit the network): they call
`osv_lookup` with the raw dir pointed at `tmp_path` and the fetch
function replaced by a stub that records its calls and returns canned
bytes.

### 5.1 The corrupted-partial-file test — refused or re-fetched, never trusted

Pre-seed the `tmp_path` raw dir with a corrupt `osv-GHSA-8q59-q68h-6hv4.json`:

- **Case A (truncated JSON):** the file is cut mid-object. Assert
  `osv_lookup` does **not** return the partial data: it either raises
  (the JSON parse fails) or quarantines + re-fetches and returns the
  fresh record. Assert the quarantined file exists at the
  `.corrupt-<timestamp>` name and the returned record is the fresh
  one (with `"resumed": false`).
- **Case B (valid JSON, wrong id):** the file parses but its `id` is
  `PYSEC-2023-74` (the other advisory) while `GHSA-8q59-q68h-6hv4`
  was requested. Assert the lookup does not return it: the file is
  quarantined, the stubbed fetch is called exactly once, and the
  returned record has `id == "GHSA-8q59-q68h-6hv4"`.
- **Case C (valid JSON, correct id, tampered aliases):** the file's
  `id` matches but an alias was edited (e.g. `CVE-2020-14343`
  replaced by `CVE-2020-14344`). Assert Layer 1 **passes** it (the
  id matches — this is the stated residual, §2.1, and the test
  documents it rather than pretending otherwise) **and** Layer 2
  catches it when a previous manifest is present: pre-seed a manifest
  recording the original file's hash, assert the lookup quarantines
  + re-fetches. The test names the two layers' different coverage
  explicitly, so a future reader does not mistake Layer 1 for a
  full integrity proof.

Each case also asserts the stubbed fetch was called the expected
number of times (once for a re-fetch, zero for a clean resume — §5.2)
and that no file outside the `tmp_path` raw dir was created.

### 5.2 The clean-resume test — a good cached file still works, and says so

Pre-seed the raw dir with the recorded `osv-GHSA-8q59-q68h-6hv4.json`
(the real file, copied from `raw/` as a fixture — or a canned copy
with the same shape) and call `osv_lookup("GHSA-8q59-q68h-6hv4")` with
the fetch stubbed. Assert:

- It returns the record with `id == "GHSA-8q59-q68h-6hv4"` and the
  recorded aliases (`CVE-2020-14343` among them).
- The stubbed fetch was called **zero** times — the resume still
  avoids the network.
- The returned record has `"resumed": true` and `fetched_at` equal to
  the file's mtime (not now).
- The file was **not** quarantined and **not** rewritten (its mtime
  and bytes are unchanged).

This is the test that proves the fix does not break the resume's
purpose: a good cache is still reused, cheaply, and now honestly.

### 5.3 The fresh-fetch mismatch test — the source returning a wrong record fails

Stub the fetch to return valid JSON whose `id` differs from the
requested `vuln_id` (no cached file present). Assert `osv_lookup`
raises `RuntimeError` with the message naming both ids, and the fetch
was called exactly once (no re-fetch loop — a source problem is not
retried into a cache problem).

## 6. Adjacent site found while reading — the OSV fetch's own `urlopen`

`osv_lookup` fetches with a **direct** `urllib.request.urlopen(request,
timeout=15)` — not through `core.fetch_bytes`. That is a fourth inline
`urlopen` site, in addition to the three the L-1 design names
(`core.fetch_bytes`, `cve_org_record`, `fetch_epss.fetch_bytes`). The
L-1 redirect policy therefore does not cover the OSV fetch: a redirect
on the OSV GET would be followed silently by the default opener, with
the same weakness L-1 describes. This is **not** part of the L-4 fix
(it is a fetch-path issue, not a resume-path issue), but it is flagged
here so it is not lost: the L-1 implementation should route this call
through the restricted opener too (a one-line follow-up to the L-1
design — the OSV fetch is the same shape as `cve_org_record`'s, which
L-1 already covers). Noted, not folded in.

## 7. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to any fetch URL, fetch bound, or downstream validator.
- No change to `build_manifest.py` or to the manifest format.
- No unification of the `_existing_raw` resume logic across scripts
  (only `acquire_records.py` resumes; the other scripts do not need
  it).
- No change to the L-1 fix (redirect policy), the L-2 fix (streaming
  gzip cap), or the L-3 fix (CVE-id validation): all separate findings
  in the same files, none folded in here — except that L-3's
  validation is what bounds the residual tamper (§2.1).
- No Mac touch.

## 8. How MacBook checks this design

1. **The site is named exactly:** `acquire_records.py::osv_lookup`
   (the only lookup whose resume validation is `"id" in data`), with
   the contrast to `nvd_lookup` / `cve_org_lookup` (which already
   id-match) stated in §1. The test: after implementation, the OSV
   lookup must contain an id-equality check, and the three lookups
   must all record `"resumed"`.
2. **The mismatch handling is exact and bounded:** §3 names
   quarantine (rename, not delete) + exactly one re-fetch + fail on a
   second failure. The test: §5.1 Case B asserts the fetch stub is
   called exactly once, and §5.3 asserts a fresh-fetch mismatch is
   never re-fetched.
3. **The residual is stated, not hidden:** §2.1 and §5.1 Case C say
   plainly that Layer 1 does not catch a careful tamper preserving
   the id, and Layer 2 catches it only when a previous manifest
   exists. A design that claimed full integrity from the id-match
   alone would fail this check.
4. **The verification covers both directions:** §5.1 proves a bad
   cached file is not trusted, §5.2 proves a good cached file is
   still reused (zero fetches, `"resumed": true`). A fix that only
   does one half — always re-fetching, or never checking — fails the
   other half's test.
5. **No new error type was invented:** §3.3 reuses `RuntimeError`
   with the NVD validator's message shape. The test: the raised error
   must be the existing type with the existing shape.
