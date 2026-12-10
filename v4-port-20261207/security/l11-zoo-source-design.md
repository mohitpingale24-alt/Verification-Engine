# L-11 fix design — fetch the Topology Zoo from the figshare DOI, not the GitHub mirror

**Finding:** L-11 (security review 20261207b, §6, Low) — the Topology
Zoo is fetched from the GitHub mirror, not the canonical figshare
DOI. `csx-srb-dataset/acquire_zoo.py`: `BASE_URL =
"https://raw.githubusercontent.com/mroughan/InternetTopologyZoo/master/gml"`.
The manifest pins the fetched bytes, so mirror drift is *detectable*
on re-fetch (the hash moves), but the DOI attribution
(10.25909/30153949.v1) rests on the mirror being faithful. The
register is honest about it ("The GitHub long-term mirror carries no
licence assertion; the figshare record is the licence source").

**Fix (from the review):** prefer the canonical figshare source, or
record the mirror's commit in the zoo summary so a re-fetch can
attribute what it got.

**Design only.** No code, no manifest changes, no Mac touch. MacBook
verifies this design before any implementation.

## 1. What the DOI is — resolved, not assumed

The DOI **10.25909/30153949.v1** resolves (verified live against the
figshare API, 2026-12-07) to figshare article **30153949**,
"Internet Topology Zoo (Data Set)", version 1, published
2026-02-18T23:51:23Z, licence **CC BY 4.0**, authors Matthew
Roughan, Hung Nguyen, Nickolas Falkner. Article URL:
`https://api.figshare.com/v2/articles/30153949`.

### 1.1 The DOI does NOT serve the three GML files directly — it serves archives

The article has **four files, all tar.gz archives, no individual
GML files**:

| File | Size | md5 (figshare `computed_md5`) | Download URL |
|---|---|---|---|
| `gml.tar.gz` | 348,605 B | `a94831cb81f606055b6734a6a3ea80fa` | `https://ndownloader.figshare.com/files/58057744` |
| `graphml.tar.gz` | 502,729 B | `bad498ebc81cea1e6d61b6f5c4f247d8` | `https://ndownloader.figshare.com/files/58057750` |
| `maps.tar.gz` | 20,779,467 B | `05f151cdfdb5604bd4b4368ee64b1a14` | `https://ndownloader.figshare.com/files/58057747` |
| `sources.tar.gz` | 248,321,367 B | `b3992cb086ec3fba75764d6b0491656a` | `https://ndownloader.figshare.com/files/58057753` |

The three named graphs (Noel, Cernet, Cogentco) live **inside**
`gml.tar.gz`. The fetcher must download the archive, verify it, and
extract the three files — it cannot fetch them by URL. This is the
case the brief anticipated: the DOI cannot serve the files directly,
so the design is the archive path, not a URL swap.

### 1.2 The download URL is a redirect to a 10-second presigned S3 URL — and it is not reachable from this sandbox

`https://ndownloader.figshare.com/files/58057744` returns **302
Found** to a presigned S3 URL
(`https://s3.ap-southeast-2.amazonaws.com/figshare-data-uofa/58057744/gml.tar.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256&…&X-Amz-Expires=10&…`).
Two facts about that URL, both verified live:

- **`X-Amz-Expires=10`** — the signature is valid for 10 seconds.
  The fetcher must fetch the S3 URL immediately after resolving
  the redirect (no delay between the 302 and the GET), and must
  **never log or record the presigned URL** — it is a short-lived
  signed URL, not a stable address. The summary records the
  ndownloader URL (`https://ndownloader.figshare.com/files/58057744`),
  never the S3 URL.
- **From this sandbox, the S3 URL returns 403 Forbidden** — the
  archive could not be downloaded here (the figshare API itself is
  reachable; the S3 download host is not). The archive's contents
  therefore could **not** be compared against the mirror's bytes
  from this sandbox, and the design does not claim they match. The
  implementation must verify reachability from the machine that
  runs the fetch (the Mac, where the acquisition runs) and must
  compare the extracted files' hashes against the manifest's pins
  (§4) before the switch counts as landed. If the Mac cannot reach
  the S3 URL either, the fallback in §6 applies.

### 1.3 What the mirror serves today

`acquire_zoo.py` fetches three files from the `master` branch, no
commit pinned:

| Graph | Tier | Nodes | Edges | Bytes | sha256 (manifest pin) | Mirror URL |
|---|---|---|---|---|---|---|
| Noel | small | 19 | 25 | 4,460 | `5e917850c07cdf6674af67f3b4b67cf52a6e6e9a10e0f7c5c952bbdb8ab0ffbd` | `…/master/gml/Noel.gml` |
| Cernet | medium | 41 | 59 | 13,486 | `80d08006bf0b05518fc43e9e8070e999d7f5928b86a4e9aa02fe633a2a9a6a4a` | `…/master/gml/Cernet.gml` |
| Cogentco | large | 197 | 245 | 46,885 | `7bb74d02a384ecc0eb9702a7d819c83e51c5ea2a3b7b09ed4b8157ee47877e95` | `…/master/gml/Cogentco.gml` |

The manifest records each as `source_version: "DOI
10.25909/30153949.v1, N nodes, M edges, tier T"`, verdict
**incorporate**. The README (§54) and the register (§7) carry the
same DOI + CC BY 4.0 attribution and the same "structural scale
tests only — no security semantics" note.

## 2. The switch — what changes in the fetch, and what stays the same

### 2.1 The new fetch (preferred path)

`acquire_zoo.py` is changed to fetch the figshare archive instead
of the three mirror files, in this order:

1. **Download `gml.tar.gz`** from
   `https://ndownloader.figshare.com/files/58057744` (file id
   58057744, the `gml.tar.gz` entry of article 30153949). The fetch
   goes through the existing `fetch_bytes` (timeout 30, `max_bytes`
   5 MB — the archive is 348,605 B, well inside the cap).
2. **Verify the archive before extracting.** Compare the
   downloaded bytes' md5 against figshare's `computed_md5`
   (`a94831cb81f606055b6734a6a3ea80fa`). A mismatch fails the run
   (exit 1, nothing written) — the archive is not the one the DOI
   points at.
3. **Extract the three named files** (`Noel.gml`, `Cernet.gml`,
   `Cogentco.gml`) from the archive with `tarfile`, into a
   temporary directory, with the standard tar-slip guard (no
   absolute paths, no `..` members, and a per-member size cap of
   5 MB — matching the existing fetch cap; the three files total
   ~65 KB). The archive is 348,605 B; the extraction must not
   write outside the target directory.
4. **Verify each extracted file against the manifest's pinned
   hash** (Noel `5e917850…`, Cernet `80d08006…`, Cogentco
   `7bb74d02…`) and count its nodes/edges with the existing regexes.
   A hash or count mismatch fails the run (§4) — it does not
   silently replace the record.
5. **Write the files** to `raw/zoo-<name>.gml` and rewrite
   `zoo-summary.json` (§3), then return 0. A failed fetch is
   unknown, never partial — as today, no file is written on failure.

### 2.2 The L-1 interaction — the figshare download needs a named redirect exception

The download is a **cross-host redirect**: `ndownloader.figshare.com`
→ `s3.ap-southeast-2.amazonaws.com`. The L-1 fix (redirect policy)
will refuse cross-host redirects by default, with one named EPSS
exception. The L-11 switch therefore **requires a second named
exception in the L-1 policy**, in the same form as the EPSS one:

- exact from-URL `https://ndownloader.figshare.com/files/58057744`,
- to-host `s3.ap-southeast-2.amazonaws.com` (and subdomains),
- path pattern `/figshare-data-uofa/58057744/gml.tar.gz`,
- 1 hop, no retry.

Without that exception, the L-1 implementation would refuse the
figshare download and the switch would fail. The design states this
dependency plainly: **L-11 cannot land before (or without) the
figshare exception in the L-1 policy.** The alternative — the
fetcher resolving the 302 itself (GET the ndownloader URL with
redirects disabled, read `Location`, GET the S3 URL) — is the same
permission by another name, and the design does not prefer it: the
named exception keeps the redirect policy in one place (L-1), and
the fetcher keeps using `fetch_bytes`.

### 2.3 What stays the same

- **The three graphs:** same names (Noel, Cernet, Cogentco), same
  tiers (small, medium, large), same node/edge counts — *if* the
  archive's files are byte-identical to the mirror's (§4). The
  switch is a source change, not a dataset change.
- **The adapter:** `adapters/normalize_zoo.py` reads
  `raw/zoo-*.gml` + `zoo-summary.json` (`fetched_at`, per-network
  `sha256`) and writes `normalized/zoo.jsonl`. It does not read the
  source URL, so it needs **no change**. (The L-5 pins cover the
  normalized `zoo.jsonl` and the adapter — both unchanged by this
  switch.)
- **The attribution:** DOI `10.25909/30153949.v1`, CC BY 4.0, Knight
  et al. IEEE JSAC 29(9):1765–1775, 2011 — unchanged in the README,
  the register, and the summary.
- **The re-fetch procedure:** the same disposable-dir re-run (§5).
- **The failure discipline:** a failed fetch is unknown, never
  partial; exit 1; nothing written — as today.

## 3. How the manifest records the new source

`zoo-summary.json` gains an `archive` block and the per-network
`url` changes from the mirror URL to the figshare download URL:

```json
{
  "source": "Internet Topology Zoo",
  "fetched_at": "<new fetch time>",
  "dataset_doi": "10.25909/30153949.v1",
  "dataset_url": "https://topology-zoo.org/",
  "archive": {
    "file": "gml.tar.gz",
    "figshare_file_id": 58057744,
    "download_url": "https://ndownloader.figshare.com/files/58057744",
    "size": 348605,
    "md5": "a94831cb81f606055b6734a6a3ea80fa",
    "article_id": 30153949,
    "article_url": "https://figshare.com/articles/dataset/Internet_Topology_Zoo_Data_Set/30153949"
  },
  "mirror": "https://github.com/mroughan/InternetTopologyZoo",
  "license": "CC BY 4.0",
  "license_url": "https://creativecommons.org/licenses/by/4.0/",
  "attribution": "Cite Knight, Nguyen, Falkner, Bowden & Roughan, ...",
  "note": "Real backbone topologies for structural scale tests ONLY. ...",
  "networks": {
    "Noel": {
      "file": "zoo-Noel.gml", "tier": "small",
      "nodes": 19, "edges": 25, "bytes": 4460,
      "sha256": "5e917850c07cdf6674af67f3b4b67cf52a6e6e9a10e0f7c5c952bbdb8ab0ffbd",
      "url": "https://ndownloader.figshare.com/files/58057744",
      "extracted_from": "gml.tar.gz"
    },
    ...
  }
}
```

Rules:

- The per-network `url` is the **ndownloader URL** (the stable
  address), never the presigned S3 URL (§1.2). The `archive` block
  records the file id, size, and md5, so a re-fetch can verify the
  archive before extracting (§5).
- The `mirror` field is **kept** (it records where the bytes came
  from before the switch, for the provenance history) — but the
  per-network `url` no longer points at it.
- The manifest's three Zoo entries keep their `source_version`
  form (`"DOI 10.25909/30153949.v1, N nodes, M edges, tier T"`)
  and gain the archive md5: `"DOI 10.25909/30153949.v1, archive
  gml.tar.gz md5 a94831cb…, N nodes, M edges, tier T"`. The
  `manifest_id` (`csx-srb-dataset-v1`) is unchanged — the dataset
  is the same dataset, fetched from its canonical source. (If the
  hashes change under §4, the manifest is rebuilt by
  `build_manifest.py` with the new hashes — the manifest version
  does not change, because the *dataset* did not change, only the
  source of its bytes did. The summary records both hashes, §4.)
- The README's Zoo row (§54) and the register's §7 are updated to
  name the figshare archive as the fetch source (replacing the
  mirror URL) and to keep the licence note — the note now reads
  that the fetch *is* from the figshare record, so the licence
  source and the fetch source are the same.

## 4. What breaks if the mirror and the DOI disagree — and which one wins

**The DOI wins. It is canonical.** The mirror is an unlicensed copy;
the figshare record is the licensed source (the register says so).
If the archive's extracted files differ from the mirror's bytes,
the archive's bytes are the record — the mirror's bytes are not
kept as the record, and the discrepancy is not papered over.

The two cases, and what happens in each:

| Case | How it is detected | What happens |
|---|---|---|
| **(a) Byte-identical** — each extracted file's sha256 equals the manifest's pin (Noel `5e917850…`, Cernet `80d08006…`, Cogentco `7bb74d02…`) and the node/edge counts match | The §2.1 step-4 check passes | The switch is a pure source change. The manifest's pins are unchanged; only the `url` + `archive` fields change (§3). The re-fetch check re-runs and must be byte-identical (§5). This is the expected case — the mirror is a faithful copy of the figshare archive — but it is **not assumed**: the implementation must measure it. |
| **(b) Different** — any extracted file's sha256 or count differs from the mirror's | The §2.1 step-4 check fails | The run **fails** (exit 1, nothing written) and the discrepancy is reported, naming the file, the mirror hash, and the DOI hash. The implementer then rebuilds the record from the DOI bytes: `build_manifest.py` recomputes the manifest + SHA256SUMS with the new hashes, the summary records **both** hashes (`mirror_sha256` + `doi_sha256`) and the discrepancy, and the re-fetch check re-runs against the new pins. The dataset's *content* has changed (the canonical bytes differ from the mirror's), so the change is recorded as a dataset correction, not a silent source swap — and the normalized `zoo.jsonl` is regenerated (its records carry the new sha256) and re-pinned under L-5. |

What does **not** happen in either case: the fetcher does not fall
back to the mirror silently when the DOI fetch fails (§6 is the
explicit fallback, and it is recorded as such); the manifest is
never hand-edited to match new hashes (the L-5/L-6 rule — a manifest
is a record, not a living document); and a disagreement is never
resolved by keeping the mirror's bytes (the mirror is not the
authority).

## 5. How the re-fetch reproducibility check re-runs against the new source

The existing check (`refetch-check-20261207.md`) copies the
acquisition scripts (`acquire.py`, `acquire_records.py`,
`acquire_zoo.py`, `build_manifest.py`, `adapters/`) into a
disposable directory — no `raw/`, no `normalized/`, no `manifests/`,
no data carried over — and runs them in order:

```bash
python3 acquire_zoo.py        # now fetches gml.tar.gz from figshare
python3 build_manifest.py
python3 adapters/normalize_zoo.py
```

After the switch, the same procedure re-runs **unchanged in form,
changed in source**: `acquire_zoo.py` fetches the figshare archive
(§2.1), `build_manifest.py` recomputes every hash from disk and
refuses on mismatch, and the per-artifact comparison must show the
three Zoo files byte-identical to the manifest's pins (case (a)) or
to the rebuilt pins (case (b)). The check's result is recorded in
the refetch note, naming the fetch source (figshare archive, file id
58057744) and the archive md5 — so a later reader can tell the
re-fetch used the DOI, not the mirror.

Two additions to the check, specific to the archive:

- **Archive verification:** the check asserts the downloaded
  archive's md5 equals `a94831cb…` before extraction (the §2.1
  step-2 check). A re-fetch that cannot verify the archive fails
  the check — it does not fall back to the mirror.
- **Reachability:** the check is run from the machine that runs
  the acquisition (the Mac). If that machine cannot reach the S3
  download URL (as this sandbox cannot, §1.2), the check records
  the failure and the fallback in §6 applies — the check does not
  pretend the fetch succeeded.

## 6. The fallback — if the DOI cannot serve the files

If the figshare archive is unreachable from the machine that runs
the fetch (the S3 download URL returns 403, as it does from this
sandbox — or the archive's md5 does not verify, or the archive does
not contain the three named files), the switch does **not** happen
silently and the mirror is **not** kept as-is. The fallback is the
review's second option, made concrete: **record the mirror's commit
in the zoo summary so a re-fetch can attribute what it got.**

Concretely:

1. Resolve the `master` branch to a commit SHA at fetch time (via
   the GitHub API `https://api.github.com/repos/mroughan/InternetTopologyZoo/commits/master`
   — the `sha` of the returned commit), and record it in the
   summary as `mirror_commit` (full SHA), `mirror_commit_short`
   (first 7), and `mirror_commit_url`
   (`https://github.com/mroughan/InternetTopologyZoo/commit/<sha>`).
2. Pin the fetch URLs to that commit:
   `https://raw.githubusercontent.com/mroughan/InternetTopologyZoo/<commit>/gml/<name>.gml`
   — so a re-fetch fetches the same bytes, and drift is
   attributable (the commit is the version, not "master").
3. The per-network `url` becomes the commit-pinned URL, and the
   manifest's `source_version` gains the commit:
   `"DOI 10.25909/30153949.v1, mirror commit <short>, N nodes, M
   edges, tier T"`.
4. The summary records the reason the fallback is in force
   (`"figshare archive unreachable: <reason>"`) and the date — so a
   later reader knows the mirror is a *recorded* fallback, not the
   preferred source, and the figshare switch is still owed.

The fallback is **not** a permanent alternative to the switch: it
is the recorded state while the DOI is unreachable, and the switch
is re-attempted whenever the fetch machine changes or the DOI
becomes reachable. The design does not choose between the two
options in the review — it orders them: figshare first (§2), the
commit-pinned mirror second (§6), and never the unpinned `master`
branch again.

## 7. What this design does NOT do

- No code changes (design only; MacBook verifies before implementation).
- No change to the three graphs' content, tiers, or counts (unless
  case (b) in §4 measures a difference — and then the change is
  recorded as a dataset correction, not a silent swap).
- No change to the adapter (`normalize_zoo.py`), the L-5 pins'
  format, or the manifest's `manifest_id`.
- No fetch of the other three archives (`graphml.tar.gz`,
  `maps.tar.gz`, `sources.tar.gz`) — the benchmark needs the GML
  files only, and `sources.tar.gz` (248 MB) is never fetched.
- No change to the L-1 fix except the named figshare exception
  (§2.2) — the redirect policy itself is L-1's design, not this
  one's.
- No change to the L-2 fix (the archive extraction uses
  `tarfile`, not `gzip.decompress`, so the L-2 cap does not apply —
  but the extraction has its own 5 MB per-member cap, §2.1).
- No change to the L-3, L-4, L-5, L-6, L-8, L-9, or L-10 fixes:
  all separate findings, none folded in here.
- No Mac touch.

## 8. How MacBook checks this design

1. **The DOI is resolved, not assumed:** §1 names the article
   (30153949, version 1, published 2026-02-18, CC BY 4.0) and the
   four files with sizes, md5s, and download URLs — all verified
   live against the figshare API. The test: after implementation,
   the fetcher downloads `gml.tar.gz` from the ndownloader URL and
   its md5 is `a94831cb…`.
2. **The DOI cannot serve the files directly, and the design says
   so:** §1.1 states the article has no individual GML files, and
   §2.1 is the archive path (download → verify md5 → extract →
   verify each file → write). A design that swapped the base URL
   to a figshare file URL would fail this check — no such URL
   exists.
3. **The S3 reachability gap is stated, not hidden:** §1.2 records
   the 302, the 10-second presigned URL, the 403 from this
   sandbox, and the rule that the presigned URL is never logged
   or recorded. The test: the implementation confirms reachability
   from the Mac before the switch counts as landed; if the Mac
   cannot reach it, §6 applies.
4. **The mirror-vs-DOI rule is explicit, and the DOI wins:** §4
   gives the two cases (byte-identical vs different) and the
   exact outcome of each — including the both-hashes record and
   the normalized-file regeneration in case (b). A design that
   kept the mirror's bytes on a disagreement would fail this check.
5. **The L-1 dependency is named:** §2.2 states the switch
   requires the named figshare exception in the L-1 redirect
   policy, in the same form as the EPSS exception. A switch that
   landed without it would be refused by the L-1 policy — MacBook
   checks the exception exists before the fetch is run.
6. **The fallback is the review's second option, made concrete:**
   §6 names the commit resolution (GitHub API), the commit-pinned
   URLs, and the summary/manifest fields that record it — and
   states the fallback is temporary, not a permanent alternative.
   The test: a re-fetch under the fallback fetches the
   commit-pinned URLs and the hashes match.
7. **The re-fetch check re-runs against the new source:** §5 names
   the disposable-dir procedure, the archive-md5 assertion, and
   the reachability rule. The test: the refetch note records the
   figshare file id and archive md5, and the three Zoo files are
   byte-identical to the pins.
