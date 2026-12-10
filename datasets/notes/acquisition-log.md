# CSX-SRB dataset acquisition log — Alpha, 2026-12-07

All times UTC. Work dir `~/workspace/v4-work/csx-srb-dataset/`. Raw bytes under
`raw/`, one JSON summary per source beside its file. Nothing here touches the
app, the app DB, or the Mac. Standard library only; P6 fetchers/validators
reused, not duplicated.

## What was acquired

| Artifact | Bytes | SHA-256 (first 16) | Source version | Fetched at |
|---|---|---|---|---|
| `raw/kev.json` | 1,915,270 | `ae395f250f83324e` | catalog 2026.12.04, released 2026-12-04T18:49:17Z, 1,814 entries | 2026-12-07T12:11:42Z |
| `raw/epss_scores-current.csv.gz` | 2,941,349 | `df26a880402215cd` | model v2026.06.15, score_date 2026-12-06T12:03:03Z, 419,895 rows | 2026-12-07T12:11:45Z |
| `raw/enterprise-attack.json` | 49,257,997 | `f92e8ec8b0e6f56f` | STIX 2.0 bundle, 26,698 objects (867 attack-pattern, 21,822 relationship), 157 revoked + 289 deprecated excluded | 2026-12-07T12:11:54Z |
| `raw/osv-GHSA-8q59-q68h-6hv4.json` | 2,647 | (see summary) | published 2021-03-25, modified 2026-02-04; aliases CVE-2020-14343, PYSEC-2021-142 | 2026-12-07T12:12Z |
| `raw/osv-PYSEC-2023-74.json` | 2,473 | (see summary) | published 2023-05-26, modified 2023-11-08; aliases CVE-2023-32681, GHSA-j8r2-6x86-q33q | 2026-12-07T12:12Z |
| `raw/nvd-CVE-2020-14343.json` | 4,823 | (see summary) | CVSS 3.1 base 9.8, Primary, nvd@nist.gov | 2026-12-07T12:12Z |
| `raw/nvd-CVE-2023-32681.json` | 6,344 | (see summary) | CVSS 3.1 base 6.1, Secondary, security-advisories@github.com | 2026-12-07T12:13Z |
| `raw/cveorg-CVE-2020-14343.json` | 2,149 | (see summary) | state PUBLISHED | 2026-12-07T12:12Z |
| `raw/cveorg-CVE-2023-32681.json` | 4,782 | (see summary) | state PUBLISHED | 2026-12-07T12:13Z |
| `raw/zoo-Noel.gml` | 4,460 | `5e917850c07cdf66` | 19 nodes, 25 edges, tier small | 2026-12-07T12:13Z |
| `raw/zoo-Cernet.gml` | 13,486 | `80d08006bf0b0551` | 41 nodes, 59 edges, tier medium | 2026-12-07T12:13Z |
| `raw/zoo-Cogentco.gml` | 46,885 | `7bb74d02a384ecc0` | 197 nodes, 245 edges, tier large | 2026-12-07T12:13Z |

Full hashes, fetched_at timestamps, licenses and attributions are in the
per-source summary JSONs beside each file and in
`manifests/dataset-manifest.json`.

## Integrity cross-checks (measured, not asserted)

- KEV, EPSS and ATT&CK hashes are **byte-identical to the values P6
  verified on 2026-12-07** (implementation note): KEV `ae395f25…`,
  EPSS `df26a880…`, ATT&CK `f92e8ec8…`. The feeds have not moved since
  P6's verification this morning. The P6 validators re-ran clean on the
  fresh downloads (KEV count == len, EPSS header + 419,895 rows,
  ATT&CK 26,698 objects).
- EPSS: the full decompressed CSV is NOT stored here. The gz file is
  the artifact; adapters read it on demand.
- OSV/NVD/CVE.org records are the two advisories behind the real P7
  exposure case only. No bulk mirror of NVD or OSV exists anywhere
  in this work dir.

## Honest discrepancies found (recorded, not fixed by editing)

1. **Stored P7 severity vs live NVD.** The stored P7 graph says the
   GHSA finding (PyYAML, fixed 5.4) is severity **high**. Live NVD
   scores CVE-2020-14343 at CVSS 3.1 base **9.8** (critical range),
   Primary, from nvd@nist.gov. The stored fixture predates / differs
   from the live record. The benchmark's P7 exposure case is pinned
   to the **stored graph** (schema 7 fixture) — that is what the
   correlator ran on. The live NVD record is provenance for the
   advisory identity (CVE-2020-14343), NOT a replacement severity.
   Do not silently "correct" the fixture.
2. **OSV record moved.** GHSA-8q59-q68h-6hv4 was modified
   2026-02-04 and now lists a related CVE-2026-24009. The stored
   fixture does not carry it. Same rule: the fixture is pinned; the
   live record is provenance.

## Failures during acquisition and how they were resolved

1. **KEV urllib timeout (15 s).** First run failed: cisa.gov took
   19.7 s for a 200 (measured by curl the same minute) while the P6
   15 s bound timed out after 3 attempts. Resolution: `acquire.py`
   passes `timeout=60` for KEV only, with the measurement recorded
   in a code comment. Attempts stay 3, byte cap stays 5 MB. The
   bound is still hard and fail-closed, only matched to measured
   latency. Re-measure before changing it again.
2. **OSV POST /v1/query returned HTTP 400** (`{"code":3,"message":
   "invalid query"}`) for a `{"vuln_id": ...}` body — tested by
   both urllib and curl the same minute. Resolution: `acquire_records.py`
   uses GET /v1/vulns/{id} instead, which returns the full record.
   Recorded in a code comment.
3. **NVD CVE-2023-32681 timed out 3× at 30 s.** Same flakiness P6
   documented on 2026-12-07 (7 consecutive 15 s timeouts, then
   successes at 6.26 s / 7.75 s). The script exited non-zero and
   saved nothing for that CVE — fail-closed, correct. Resolution:
   resume support added (`_existing_raw`: an already-downloaded raw
   file is re-validated with the P6 validator instead of re-fetched;
   `fetched_at` comes from the file mtime). The re-run fetched only
   the missing NVD + CVE.org records for CVE-2023-32681 and passed.
4. **EPSS 301.** `curl` to the cyentia.com URL returns 301 (redirect
   to the empiricalsecurity.com host). urllib follows redirects, so
   the P6 fetcher was unaffected. Noted here so a later reader does
   not mistake the 301 for a failure.

## What was NOT fetched (deliberate)

- **SNAP:** no data fetched. The SNAP *library* is BSD-licensed, but
  the *dataset collection* publishes no explicit licence; citation is
  required (Leskovec & Krevl 2014) and each dataset carries its own
  reference. Terms for the selected input need review first — see
  `dataset-register.md`. Candidate scale-test subsets are named
  there, not downloaded.
- **PRISM Benchmark Suite / QComp / BEEM:** no models fetched. All
  three are reference-only: PRISM suite CC BY 4.0, QComp CC-BY 4.0,
  BEEM no licence statement found and the database is discontinued
  (DIVINE 4 no longer supports DVE; use DIVINE 3.3.3). No third-party
  model is copied into this project. The project's own 42 PRISM
  reference cases + 33 extended models are the independent reference
  verdicts; the suites are comparison references with different
  semantics (Markov chains / DVE), not inputs.
- **NVD / OSV bulk:** never. Per-record API lookups only, for the
  two P7 advisories.
