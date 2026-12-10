# CSX-SRB Dataset Register — Alpha (dataset worker), 2026-12-07

The dataset side of the CloudSentinel-X Security and Recoverability
Benchmark Dataset (CSX-SRB). Definition accepted by Mohit 2026-12-07:
the checkpoint starter (benchmark runner over generated finite models
+ graph controls). This register covers the **public dataset**
inputs only. Work dir `~/workspace/v4-work/csx-srb-dataset/`.

## Input classes — what is what

Every artifact in this work dir is a **real-world public dataset**.
Nothing else lives here. The other four classes are pinned elsewhere,
and the distinction is load-bearing — never present a synthetic
scenario as a real-world observation:

| Input class | Where it lives | Status |
|---|---|---|
| Real-world public datasets | This work dir (`raw/`, `normalized/`, `manifests/`) | Done — 12 artifacts, 2,532 normalized records |
| Genuine locally collected data | Mac + Docker collection evidence, operations qualification log | Exists; not duplicated here |
| Laboratory observations | P9 operational lab (design done, build not started) | Not yet — P9 collects it |
| Generated benchmark models | `backend/validation` + `scripts/benchmark_csx_srb.py` | Exists; Beta owns the benchmark side |
| Independently established reference verdicts | 42 PRISM reference cases + 33 extended models, `backend/validation` | Preserved; the implementation under test never generates its own expected answers |

## Work dir layout

| Path | What it holds | Size |
|---|---|---|
| `raw/` | Raw downloaded bytes, one file per artifact, plus a JSON summary per source | 52 MB (49 MB is the ATT&CK bundle) |
| `normalized/` | Normalized JSONL, one record per item, common shape + provenance | 4.3 MB, 2,532 records |
| `manifests/dataset-manifest.json` | One entry per artifact: file, bytes, SHA-256, source, source version, fetched_at, licence, attribution | 12 artifacts |
| `manifests/SHA256SUMS` | sha256sum format — `sha256sum -c` verifies all 13 | 13 OK |
| `adapters/` | `common.py` + one normalizer per incorporated source | 7 adapters |
| `acquire.py`, `acquire_records.py`, `acquire_zoo.py` | Reproducible acquisition (P6 fetchers/validators reused) | — |
| `build_manifest.py` | Recomputes every SHA-256 from disk; refuses on mismatch | — |
| `notes/acquisition-log.md` | What was fetched, the cross-checks, the failures and the discrepancies | — |

Raw data and bulk downloads are **never committed to the repo**:
manifests + hashes are the evidence; the files live in this work dir
(and, after landing, under a gitignored path). Nothing here touches
the app DB or the production runtime data.

## Source evaluations — all 10

### 1. OSV — INCORPORATE (per-record API only)

- **Relevance:** package advisories — the exposure dimension's ground
  truth. The two P7 advisories (GHSA-8q59-q68h-6hv4, PYSEC-2023-74)
  are the benchmark's real exposure case.
- **Compatibility:** JSON API, join key is the advisory id / CVE alias;
  per-record GET `/v1/vulns/{id}` works. POST `/v1/query` with a
  `vuln_id` body returns HTTP 400 `{"code":3,"message":"invalid query"}`
  (tested live 2026-12-07 by urllib and curl) — use GET.
- **Licensing:** NO single licence. Each record remains under its
  source database's licence (OSV data page): GHSA / PyPI / Go /
  OSS-Fuzz / PSF / Erlang = CC BY 4.0; RustSec / GSD / Haskell /
  opam = CC0; Ubuntu = CC BY-SA 4.0; R Consortium / OpenSSF Malicious
  Packages / Bitnami = Apache 2.0; Drupal / AlmaLinux = MIT; Rocky =
  BSD; converted Debian / Alpine / NVD data = no licence stated.
  The OSV code itself is Apache-2.0; the data is not one licence.
  **Rule: carry the per-record licence; never redistribute a record
  without it. Records with no stated licence are reference-only.**
- **Acquired:** 2 records (the P7 advisories), 2,647 + 2,473 bytes.
  No bulk mirror — per-record lookups only, by design.

### 2. NIST NVD — INCORPORATE (per-record API only)

- **Relevance:** CVE enrichment — CVSS, CWE, CPE applicability. The
  corroborating severity source for the exposure dimension.
- **Compatibility:** API 2.0 JSON, join key CVE id; per-record GET.
  Unauthenticated 5 req / 30 s. Slow/flaky through this VM's proxy
  path (measured 6–8 s per 2.5 kB response; 3× 30 s timeouts on
  CVE-2023-32681 on 2026-12-07, then success — the same flakiness P6
  documented). 30 s timeout, fail-closed.
- **Licensing:** US Government work, public domain (17 U.S.C. §105).
  NVD API terms ask to display: "This product uses the NVD API but
  is not endorsed or certified by the NVD." Modified content must not
  be attributed to NVD.
- **Acquired:** 2 records (CVE-2020-14343: CVSS 3.1 base 9.8 Primary;
  CVE-2023-32681: CVSS 3.1 base 6.1 Secondary). No bulk mirror.

### 3. CISA KEV — INCORPORATE (bulk catalog)

- **Relevance:** known-exploited status — the "is this being exploited
  in the wild" input for exposure prioritization. Membership is a fact
  about the catalog, never a measurement against our assets.
- **Compatibility:** one JSON file, join key CVE id; count must equal
  len(vulnerabilities), validated by the P6 validator.
- **Licensing:** CC0 1.0 (license file at
  cisa.gov/sites/default/files/licenses/kev/license.txt). No credit
  required; credit CISA anyway. No CISA logo or DHS seal; use is not
  an endorsement. Third-party links in the catalog keep their own terms.
- **Acquired:** catalog 2026.12.04, 1,814 entries, 1,915,270 bytes,
  SHA-256 `ae395f25…` — **byte-identical to P6's verified value**.

### 4. FIRST EPSS — INCORPORATE (bulk scores)

- **Relevance:** exploitation-probability input for the exposure and
  policy dimensions. A model probability, not an observation.
- **Compatibility:** daily CSV.gz, join key CVE id; model header
  `#model_version:<v>,score_date:<ts>` + `cve,epss,percentile`.
- **Licensing:** FIRST EPSS Usage Agreement — scores granted freely
  to the public, attribution requested ("See EPSS at
  https://www.first.org/epss", or cite Jacobs et al. 2021). No
  formal licence, no registration. Treat attribution as required.
- **Acquired:** model v2026.06.15, score_date 2026-12-06, 419,895
  rows, 2,941,349 gz bytes, SHA-256 `df26a880…` — **byte-identical
  to P6's verified value**. The decompressed CSV is NOT stored; the
  gz is the artifact, adapters read it streaming.
- **Cross-check:** the adapter reproduces P6's verified Log4Shell
  value exactly — CVE-2021-44228 EPSS 0.99999, percentile 1.0.

### 5. MITRE ATT&CK — INCORPORATE (STIX bundle)

- **Relevance:** technique context for the identity/network/exposure
  dimensions. Techniques attach only where a technique id is already
  named — never name-matched to a CVE.
- **Compatibility:** STIX 2.0 JSON bundle, join key the T-number;
  revoked (157) and deprecated (289) objects excluded at load, counts
  recorded. No Last-Modified header — freshness is the bundle SHA-256.
- **Licensing:** MITRE ATT&CK Terms of Use — non-exclusive,
  royalty-free licence for research, development and commercial use,
  provided every copy reproduces MITRE's copyright designation and
  the licence. First reference must read "MITRE ATT&CK®". Never use
  ATT&CK in a product/company name; nothing may imply MITRE
  endorsement. ATT&CK does not enumerate all adversary behaviours.
- **Acquired:** 49,257,997 bytes, 26,698 objects (867 attack-pattern,
  21,822 relationship), SHA-256 `f92e8ec8…` — **byte-identical to
  P6's verified value**. 706 techniques indexed.

### 6. Stanford SNAP — REFERENCE-ONLY (do not fetch yet)

- **Relevance:** structural scale tests only — graph shape/scale for
  the correlator and graph-control dimensions. Establishes no
  reachability, permissions or recovery.
- **Compatibility:** plain edge-list / adjacency formats; join key is
  the node id. Usable as pure graph input, nothing else.
- **Licensing:** NO explicit licence on the dataset collection.
  The SNAP *library* is BSD-licensed (free academic + commercial),
  but the *datasets* publish no licence; citation is required
  (Leskovec & Krevl, "SNAP Datasets: Stanford Large Network Dataset
  Collection", 2014) and each dataset carries its own reference.
  **Terms for the selected input need review before any fetch —
  that review has not happened, so nothing was downloaded.**
- **Candidate subsets (named, not downloaded):** one graph per scale
  tier from the collection index, e.g. a small ego-network, a medium
  collaboration network, a large web/social graph — the exact three
  are Beta's choice at benchmark design time, with per-dataset
  citation recorded in the benchmark manifest. Until the terms review
  is done, SNAP contributes nothing but this paragraph.

### 7. Internet Topology Zoo — INCORPORATE (3 named graphs)

- **Relevance:** structural scale tests on REAL backbone topologies
  (not generated graphs) — the scale dimension's honest input.
  No security semantics: no reachability, no permissions, no recovery.
- **Compatibility:** GML / GraphML; join key is the node id. Parsed
  with the adapter's own small GML parser; node/edge counts verified
  against the acquisition summary.
- **Licensing:** CC BY 4.0 (figshare record, DOI
  10.25909/30153949.v1, Adelaide University). Cite Knight et al.,
  "The Internet Topology Zoo", IEEE JSAC 29(9):1765–1775, 2011.
  (The GitHub long-term mirror carries no licence assertion; the
  figshare record is the licence source.)
- **Acquired:** Noel (small, 19 nodes / 25 edges), Cernet (medium,
  41 / 59), Cogentco (large, 197 / 245). Three tiers, 65,831 bytes
  total. The full collection (250+ networks) is NOT mirrored.

### 8. PRISM Benchmark Suite — REFERENCE-ONLY

- **Relevance:** formal model checking — the historical comparison
  reference for the 42 PRISM reference cases the project already
  holds. Different semantics from the project's recovery fragment
  (DTMC / CTMC / MDP / PTA in the PRISM language).
- **Compatibility:** PRISM language models; 24 examples. Direct
  comparison requires matching model semantics and bounds — the
  project's recovery fragment is not a PRISM model.
- **Licensing:** CC BY 4.0 ("free to copy, edit and redistribute,
  give appropriate credit"), hosted at
  github.com/prismmodelchecker/prism-benchmarks.
- **Verdict:** reference-only. **No third-party model is copied
  into this project.** The 42 PRISM reference cases are the
  project's own independently established verdicts (analytical
  conditions + hand-built expected outcomes in the two reference
  drivers); the suite is the comparison reference, not an input.

### 9. BEEM — REFERENCE-ONLY (effectively excluded)

- **Relevance:** historical explicit-state model checking suite
  (56 parametrized models, 276 instances, DVE language). Comparison
  reference only, and a weak one: the project's checker is Z3-based,
  not an explicit-state DVE checker.
- **Compatibility:** DVE models require a compatible toolchain
  (DIVINE 3.3.3 or older). No such toolchain is in the project, and
  adding one is out of scope.
- **Licensing:** NO licence statement found for the models. The FI MU
  report (FIMU-RS-2006-03) permits reproduction of the *report* for
  educational/research use with its copyright notice. The models
  themselves are "publicly available" for download with no licence
  attached. **The BEEM database has been discontinued** (DIVINE 4 no
  longer supports DVE models).
- **Verdict:** reference-only — cite Pelánek, "BEEM: Benchmarks for
  Explicit Model Checkers", SPIN 2007. Do not download the tarball,
  do not copy models in, do not add a DVE toolchain.

### 10. QComp — REFERENCE-ONLY

- **Relevance:** quantitative verification benchmark set — the
  comparison reference for the formal dimension's external validity.
  72 models in JANI format (DTMC / CTMC / MDP / MA / PTA), including
  all 24 PRISM suite models.
- **Compatibility:** JANI exchange format; models are parameterised
  (state spaces from hundreds to billions of states). The project's
  recovery fragment is not a JANI model — direct comparison requires
  a semantics match that does not exist yet.
- **Licensing:** CC-BY 4.0 ("all models and data are open-access and
  may be used subject to the terms of the CC-BY 4.0 license"),
  GitHub github.com/ahartmanns/qcomp.
- **Verdict:** reference-only. No models copied in. A QComp
  comparison is a P10 evaluation-design decision (D3 primary
  benchmark), not a dataset acquisition.

## Verdict summary

| Source | Verdict | License | What landed here |
|---|---|---|---|
| OSV | Incorporate (per-record) | Per source (GHSA/PyPI CC BY 4.0; others vary) | 2 records |
| NVD | Incorporate (per-record) | Public domain (17 U.S.C. §105) | 2 records |
| CISA KEV | Incorporate (bulk) | CC0 1.0 | 1,814 entries |
| FIRST EPSS | Incorporate (bulk) | Usage agreement, attribution requested | 419,895 rows |
| MITRE ATT&CK | Incorporate (bundle) | Royalty-free, attribution required | 706 techniques |
| Stanford SNAP | Reference-only | No explicit licence; citation required | Nothing (terms review pending) |
| Topology Zoo | Incorporate (3 graphs) | CC BY 4.0 | 3 networks |
| PRISM suite | Reference-only | CC BY 4.0 | Nothing (no models copied in) |
| BEEM | Reference-only | None found; database discontinued | Nothing |
| QComp | Reference-only | CC-BY 4.0 | Nothing (no models copied in) |

## Coordination contract with Beta (benchmark side) — aligned 2026-12-07

Beta's contract is `~/workspace/v4-work/csx-srb-benchmark/
provenance-versioning.md` (§2 provenance record, §4 verdicts, §6
contract) + `manifest-scheme.md`. This side was aligned to it after
Beta's handoff; the alignment changed field names, not facts:

- **Record shape (§2):** every normalized record now carries
  `kind` (was `record_kind`), `input_class` =
  `real_public_dataset` (was the human string "real-world public
  dataset"), and `source` as a slug (`cisa-kev`, `first-epss`,
  `mitre-attack`, `osv`, `nvd`, `cve-org`,
  `internet-topology-zoo`). `license_url` and `attribution` ride
  along because the licence rule requires them. `sha256` is the
  hash of the raw bytes as read, recomputed from disk by
  `build_manifest.py` — never copied from feed metadata.
- **Manifest id:** `manifests/dataset-manifest.json` carries
  `manifest_id: "csx-srb-dataset-v1"`. A run manifest references it
  by that id + its SHA-256 (dependency id
  `manifest:csx-srb-dataset-v1`). The manifest does NOT pin itself:
  its own SHA-256 lives in `manifests/SHA256SUMS` next to it
  (`sha256sum -c` verifies 13 lines: 12 artifacts + the manifest).
- **Verdicts structured (§4):** the manifest's `sources` section
  records one verdict per source (7 incorporate, 4 reference_only)
  with reasons; the register below keeps the same verdicts in prose.
  A source with no verdict is not a benchmark input.
- **Bulk data:** stays out of the repo (`datasets/`, gitignored —
  Beta's `gitignore-and-evidence.md`). Only manifests + hashes are
  committed as evidence. This work dir is VM-only staging; nothing
  here is in the repo yet.

## Normalized records (2,532)

| File | Records | Provenance check |
|---|---|---|
| `normalized/kev.jsonl` | 1,814 | sha256 matches `raw/kev.json` |
| `normalized/epss.jsonl` | 3 (named CVEs; `--all` normalizes all 419,895) | sha256 matches the gz |
| `normalized/attack.jsonl` | 706 | sha256 matches the bundle |
| `normalized/osv.jsonl` | 2 | sha256 matches per-record files |
| `normalized/nvd.jsonl` | 2 | sha256 matches per-record files |
| `normalized/cveorg.jsonl` | 2 | sha256 matches per-record files |
| `normalized/zoo.jsonl` | 3 | sha256 matches per-record GMLs |

Every record carries the common provenance (kind, id, source,
source_version, fetched_at, sha256 of the raw file, licence,
licence_url, attribution, input_class). A verification pass re-checked
all 2,532 records: complete provenance, sha256 matching the manifest.

## Honest discrepancies (recorded, not fixed by editing)

1. **Stored P7 severity vs live NVD.** The stored P7 graph says the
   GHSA finding is severity **high**. Live NVD scores CVE-2020-14343
   at CVSS 3.1 base **9.8** (critical range), Primary. The benchmark's
   P7 exposure case is pinned to the stored graph (schema 7 fixture)
   — that is what the correlator ran on. The live NVD record is
   provenance for the advisory identity, NOT a replacement severity.
2. **OSV record moved.** GHSA-8q59-q68h-6hv4 was modified 2026-02-04
   and now lists a related CVE-2026-24009. The stored fixture does
   not carry it. Same rule: the fixture is pinned; the live record
   is provenance.
3. **ATT&CK version note.** The P6 wiring pins ATT&CK 20.1
   (2026-11-05); a third-party datasheet lists v20.0 as current
   since 2026-10-13. The bundle fetched here is byte-identical to
   P6's verified bundle (SHA-256 `f92e8ec8…`, 26,698 objects), so
   whatever the version naming, the bytes are the ones P6 verified.
   The version string in the manifest is the bundle's own
   spec_version (2.0) + object count, not a release number claim.

## What Beta consumes from here

- `manifests/dataset-manifest.json` — the pinned input list for any
  benchmark run that uses public datasets.
- `normalized/*.jsonl` — the normalized records, each with provenance.
- `raw/` — the raw bytes behind every normalized record.
- The P7 exposure case: OSV + NVD + CVE.org records for
  GHSA-8q59-q68h-6hv4 (CVE-2020-14343) and PYSEC-2023-74
  (CVE-2023-32681), plus their EPSS scores — the real advisories
  behind the stored fixture.
- The scale inputs: Zoo Noel / Cernet / Cogentco (real topologies),
  with SNAP as a named-but-unfetched candidate pending terms review.

## Open items (not defects)

- SNAP terms review for the selected input — the one acquisition
  still gated. No fetch until it is done.
- EPSS `--all` normalization (419,895 records, ~60 MB JSONL) has not
  been run — the adapter supports it; the full dump is Beta's call
  at benchmark design time, not a dataset deliverable.
- CVE.org is a separate record source in this register (2 records);
  the directive's 10-source list does not name it, but the P6
  implementation already treats it as a first-class source and the
  CNA record is the authoritative affected-range source. Kept.
- The 42 PRISM reference cases + 33 extended models are NOT in this
  work dir by design — they are reference verdicts, and the dataset
  side must never generate expected answers.

## Verification

MacBook verifies before anything lands. Reproduce this work with:
`python3 acquire.py`, `python3 acquire_records.py`,
`python3 acquire_zoo.py`, `python3 build_manifest.py`, then each
`python3 adapters/normalize_*.py`. `sha256sum -c manifests/SHA256SUMS`
must print 13 OK. Note: re-running the acquisition re-fetches live
feeds — hashes may move if the sources update; the manifest records
the 2026-12-07 values.
