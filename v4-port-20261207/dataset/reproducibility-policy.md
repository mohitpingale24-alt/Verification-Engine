# CSX-SRB dataset reproducibility policy — Beta, 2026-12-07

**Status:** recommendation note for P11 (Phase 3 leg B7).
VM only, no Mac touch, no re-fetch in this note — the numbers
below are the measured results from the re-fetch dry run
(`refetch-reproducibility.md`, 2026-12-07 ~13:29–13:31 UTC),
plus one further live check made while writing this note
(the dated EPSS file, §2.1). MacBook verifies before anything
lands. Nothing here changes the dataset, the manifest, or any
script — this note decides what P11 should do, it does not do
it.

## §0 What the re-fetch proved, in one paragraph

9 of 12 artifacts reproduce byte-identically from the public
sources with the landed scripts. The 3 that do not are the 2
NVD files (the CVE record inside reproduces exactly; only the
response envelope's `timestamp` moves) and EPSS (a new day's
scores: 419,895 → 420,485 rows). The re-normalization confirmed
the substance: 2,530 of 2,532 normalized records are
data-identical after re-fetch; the only 2 diffs are EPSS
percentile moves of +0.00006 and +0.00011. The dataset is
reproducible. The two caveats below are about *how the
comparison is defined*, not about whether the data can be
got again — and getting the definition wrong would make P11
report false drift on every future run.

## §1 NVD pinning — hash the record, keep the file hash

### §1.1 The measurement

Both NVD files re-fetched with identical byte counts (4,823
and 6,344) but different hashes. Field-by-field comparison
showed the **only** differing bytes are the response
envelope's top-level `timestamp` (2026-12-07T12:12:49.906 →
13:30:06.053, and 12:17:11.719 → 13:30:20.844). All 12 fields
of the CVE record — affected, configurations, cveTags,
descriptions, id, lastModified, metrics, published,
references, sourceIdentifier, vulnStatus, weaknesses — are
identical in both files; `lastModified` is unchanged
(2026-06-17); CVSS 9.8 / 6.1 unchanged. NVD stamps every
response with the fetch time, so **no re-fetch of an NVD
record can ever reproduce the file hash**. A strict byte
comparison will always report drift, and that drift is
meaningless.

### §1.2 The two candidate approaches, evaluated

**A. Hash the record instead of the file.** Replace the
manifest entry's `sha256` for the two NVD files with the hash
of the CVE record object (`vulnerabilities[0].cve`,
canonical JSON). This pins exactly the content the benchmark
consumes and is immune to *any* envelope change, not just
the timestamp.

**B. Normalize the timestamp out before hashing.** Hash the
file with the top-level `timestamp` field deleted (or set to
a fixed value). This keeps a file-derived hash.

### §1.3 Recommendation: A — but as an *additional* pin, not a replacement

**Recommend hashing the record, and keep the file hash.**
Each NVD manifest entry gains a second field,
`record_sha256` — the canonical-JSON hash of the CVE record
— while `sha256` stays the raw file hash. The re-fetch check
then compares `record_sha256` for NVD (reproducibility) and
`sha256` still verifies the stored bytes (integrity).

Why not the literal version of A (replace `sha256` with the
record hash)? Three things break, and none of them is worth
it:

1. `manifests/SHA256SUMS` is built from the entries'
   `sha256` and is verified with plain `sha256sum -c`
   (13/13 today). A record hash is not the file's hash, so
   the two NVD lines would fail that check — the one-command
   integrity verification would stop working, or would need
   a carve-out that every future reader has to remember.
2. The normalized NVD records carry `sha256` = the file hash
   (from the summary), and the reproduction doc's provenance
   check asserts each record's `sha256` equals the manifest
   entry for its raw file. Replacing the manifest value
   breaks that check unless the adapter is changed too —
   and then `sha256` would mean "file hash" for 10 artifacts
   and "record hash" for 2, which is a trap for the next
   person who reads the field.
3. The file hash is still the right integrity pin for the
   stored bytes: if the stored file is ever corrupted or
   silently edited, the file hash catches it and the record
   hash does not (a corrupted file may still parse).

Why not B? It is strictly weaker than A and no simpler in
practice. It is immune only to the timestamp: if NVD
tomorrow changes another envelope field (`totalResults`,
`resultsPerPage`, a new envelope key), the comparison
breaks again and the rule has to be extended. It also
requires byte-level surgery on the file (delete the
timestamp string) whose correctness depends on the JSON
formatting staying put. The record hash needs no surgery:
parse the JSON, take the record object, hash its canonical
form. And the record is what the normalizer actually
consumes — the envelope is transport, the record is the
content, so the pin should be on the content.

### §1.4 Implementation sketch (`build_manifest.py`, plus one line in `acquire_records.py`)

The manifest builder already has the pattern: a summary is
a claim, the file is the evidence, and `_entry()` refuses
on mismatch. Extend it the same way for the record hash.

In `build_manifest.py`, add a helper next to `_sha256`:

```python
def _record_sha256(path: Path) -> str:
    """Canonical-JSON hash of the NVD CVE record inside a raw file.

    NVD stamps every response envelope with the fetch time, so the
    file hash can never reproduce. The record object is the content
    the benchmark consumes; this is the reproducibility pin for it.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    record = data["vulnerabilities"][0]["cve"]
    canonical = json.dumps(record, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
```

In `_entry()`, accept an optional expected record hash and,
when present, verify it and carry it on the entry:

```python
def _entry(filename, *, source, source_version, fetched_at,
           license_, license_url, attribution, input_class,
           expected_sha, expected_record_sha=None):
    path = RAW_DIR / filename
    actual = _sha256(path)
    if actual != expected_sha:
        raise SystemExit(...)
    entry = {"file": f"raw/{filename}", "bytes": ..., "sha256": actual, ...}
    if expected_record_sha is not None:
        actual_record = _record_sha256(path)
        if actual_record != expected_record_sha:
            raise SystemExit(
                f"build_manifest: RECORD HASH MISMATCH for {filename} ...")
        entry["record_sha256"] = actual_record
    return entry
```

In `acquire_records.py`, `nvd_lookup()` computes the same
value at fetch time (same canonical dump — the two sites must
stay in sync; the comment in each names the other) and stores
it in the summary record as `record_sha256`, so the builder
can check it exactly as it checks the file hash. The NVD
`_entry()` calls pass
`expected_record_sha=rec["record_sha256"]`.

Verification after the change:

- `sha256sum -c manifests/SHA256SUMS` still prints 13 OK —
  it reads `sha256`, which is unchanged.
- The reproduction doc's provenance check is unchanged —
  normalized records still carry the file hash.
- The re-fetch check for NVD compares `record_sha256`
  (manifest vs re-fetched file), not `sha256`. The two NVD
  entries stop being reported as drifted.
- No other artifact, adapter, or summary changes. The
  `record_sha256` field appears on exactly the two NVD
  entries; every other entry is byte-identical to today.

## §2 EPSS daily snapshot — pin the score_date

### §2.1 The measurement, plus one further check

The re-fetch of `epss_scores-current.csv.gz` returned the
same model (`v2026.06.15`) with a new score date
(2026-12-07T12:00:35Z, was 2026-12-06T12:03:03Z) and
420,485 rows (was 419,895): 590 new CVE rows appended, 0
removed. The pinned values reproduce — Log4Shell 0.99999 /
1.0 exactly, the two P7 CVEs' `epss` unchanged (0.0624,
0.02974) — but the percentiles drift as ranks (98% of shared
CVEs moved; the P7 two by +0.00006 / +0.00011).

While writing this note I checked the question that decides
the policy: **can the pinned score date be re-fetched?**
Yes. FIRST serves dated files at
`https://epss.cyentia.com/epss_scores-YYYY-MM-DD.csv.gz`
(301 to the empiricalsecurity host, urllib follows it).
The dated file for the pinned date, 2026-12-06, returns
200, is 2,941,349 bytes, and hashes to
`df26a880402215cd48a2fc63ec9c0e2b542173019d361bd56bc47a3a61aca581`
— **byte-identical to the manifest**. The pinned EPSS file
is fully reproducible, if you fetch the dated file instead
of the current one.

### §2.2 The three options, evaluated

**Pin the score_date.** The manifest already records it
(`source_version`: "model v2026.06.15, score_date
2026-12-06T12:03:03Z, 419895 rows"). The re-fetch procedure
retrieves the dated file for that score date and expects a
byte-identical match. Verified possible today (§2.1).

**Re-fetch at evaluation time.** Every evaluation fetches
the current scores and runs against them. Rejected: it
makes benchmark results day-dependent by construction —
percentiles move for 98% of CVEs between two consecutive
days, so the same benchmark run would produce different
inputs (and potentially different verdicts) depending on
the calendar. A pinned dataset exists precisely so that an
evaluation is stable and re-runnable; re-fetching at
evaluation time throws that away. If a future evaluation
needs newer scores, that is a new dataset version (v2),
built and manifested the same way — never a silent refresh
of v1's inputs.

**Accept the drift.** Compare only the pinned values and
record the new score date / row delta as a moved feed.
This is correct for the *current* file and is what the
reproduction doc already says ("a re-fetch that returns a
newer EPSS score date will produce different hashes — a
moved feed, reported as such"). But on its own it is too
weak: it gives up on verifying that the pinned file itself
can be got again, when §2.1 shows it can.

### §2.3 Recommendation: pin the score_date — and keep accepting drift for the current file

**Recommend pinning the score_date, with the dated file as
the reproducibility check.** The manifest needs no change:
it already pins the score date in `source_version`. What
changes is the re-fetch procedure (reproduction doc §1):
the EPSS step fetches the dated URL for the pinned score
date — `epss_scores-{score_date}.csv.gz`, score date taken
from the manifest — and the pass criterion for EPSS is
that file hashing to the manifest value. The dry run's
current-file fetch stays in the procedure, but as a
*different* check with a different criterion: it verifies
the fetcher still works and the pinned `epss` values are
stable (they were: Log4Shell exact, P7 `epss` unchanged);
its hash is **not** a pass criterion, and a mismatch there
is reported as "moved feed", never as a dataset failure.

Two honest caveats, recorded so P11 does not discover them
later:

1. Dated files are kept by FIRST today, but nothing in the
   EPSS terms guarantees they are kept forever. If a dated
   file ever 404s, the dataset still stands: the stored
   bytes plus the manifest hash *are* the evidence, and the
   re-fetch is an audit of the public source, not the source
   of truth. A failed dated re-fetch would be reported as
   "source no longer serves the pinned snapshot", not as
   "dataset irreproducible".
2. The dated file is the same model version only as long as
   the model does not change. If FIRST ships a new model
   version, the dated file for the pinned date is still the
   old model (the file is a snapshot), so the check still
   holds. The manifest's `source_version` already records
   the model version, so a model change is visible in the
   comparison.

Implementation is a procedure change, not a code change:
`acquire.py`'s EPSS step keeps fetching the current URL
for the initial acquisition; the reproduction doc gains
the dated URL for the re-fetch step (and the note that the
cyentia → empiricalsecurity 301 is expected and followed
by urllib). No manifest, adapter, or script change is
needed for EPSS.

## §3 What this means for P11 leg B7

Restated pass criteria for the dataset re-fetch leg:

| Artifact | Pass criterion |
|---|---|
| KEV, ATT&CK, OSV ×2, CVE.org ×2, Zoo ×3 | File hash equals the manifest value. |
| NVD ×2 | `record_sha256` equals the manifest value (after §1.4 lands). Until it lands, the criterion is the record comparison done by hand in the dry run: all 12 record fields identical, `lastModified` unchanged. The file hash is **not** a pass criterion for NVD. |
| EPSS | The dated file for the pinned score date hashes to the manifest value. The current file's hash is not a pass criterion; its pinned `epss` values (Log4Shell 0.99999 / 1.0, the P7 two) must be unchanged. |

With those criteria, the dry run's outcome reads: **11 of 12
artifacts pass, EPSS passes on the dated file, and the one
remaining item is the `record_sha256` field landing in
`build_manifest.py`** — a small, mechanical change, not a
dataset problem.

## §4 What is not decided here

- The `record_sha256` change (§1.4) is a recommendation,
  not an implementation. It needs MacBook verification, and
  the Mac's landed `build_manifest.py` is already one
  revision behind the work dir's copy (old SNAP reason —
  see the re-fetch report §5), so the Mac copies should be
  refreshed together with this change rather than piecemeal.
- No dataset version bump is needed for either change: the
  NVD field is additive (existing entries unchanged), and
  the EPSS change is procedural (the manifest already pins
  the score date).
- This note does not reopen the reference_only verdicts
  (SNAP, PRISM, BEEM, QComp) or the per-record licence
  rules. Nothing in it authorizes a bulk NVD/OSV mirror.

YAYAYAY
