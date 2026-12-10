# P6 threat intelligence — implementation note

Design: `p6-threat-intel-design.md` (VERIFIED PASS, Addendum 323).
Work dir: `~/workspace/v4-work/p6-threat-intel/`. VM only, no Mac touch,
no live AWS. Standard library only, following the OSV conventions in
`backend/app/data_collection/sbom.py` (urllib, 15 s timeout, bounded
attempts with backoff, byte caps, fail-closed to unknown).

## What was built

`threat_intel/` — the implementation package:

| file | bytes | sha256 (first 16) | what it does |
|---|---|---|---|
| `core.py` | 4,463 | `884b7c02908d0829` | bounded fetch (timeout/attempts/byte cap, 429 → rate_limited), freshness fresh/stale/unknown |
| `epss.py` | 6,116 | `ff33fa2ef3c0b569` | EPSS bulk download + validation, per-CVE API lookup, bulk↔API cross-check |
| `kev.py` | 4,354 | `e765f3c6e0a8257` | KEV catalog download + validation (count must equal len, required fields, date/CVE formats), lookup |
| `attack.py` | 4,855 | `ae5f672c6a0d895` | ATT&CK STIX bundle download + parse/index; revoked/deprecated excluded with counts; technique lookup by T-id, tactics, mitigations |
| `cve_records.py` | 8,527 | `3cba905248ef17f4` | NVD API 2.0 record + validation (CVSS 3.1→3.0→2.0, CWE, CPE criteria); CVE.org API record + validation (affected ranges verbatim, computability flag) |
| `cache.py` | 4,626 | `04e8f5f2557b754` | `threat_intel_cache` SQLite table mirroring the AdvisoryCache shape (source, key, payload, fetched_at, source_version, sha256); store only after validation, so a failed refresh keeps last-good data and freshness() reports it stale |
| `enrich.py` | 6,378 | `99ae69455531c00d` | advisory enrichment by CVE id (KEV/EPSS/NVD/CVE.org/ATT&CK blocks, each with freshness + source version, or an explicit unknown block); dedupe by CVE id |
| `__init__.py` | 721 | `44e328c7f5dafe3` | package exports |

Standalone prototype fetchers (same style as `fetch_epss.py`):

| file | bytes | sha256 (first 16) |
|---|---|---|
| `fetch_epss.py` | 6,534 | `740761bb59973358` (unchanged) |
| `fetch_kev.py` | 2,849 | `34c831196a76df6f5` |
| `fetch_nvd.py` | 3,154 | `3ff6e2261a81c015` |

Design change applied (Addendum 323): **§6 corrected** — KEV and NVD
are reachable from the exec shell now (verified 2026-12-07 13:26 IST:
urllib 200 + curl 200 for both). The original timeout measurements are
kept in §6 for the record. The KEV and NVD prototype fetchers exist
because of this correction.

## What was verified live (2026-12-07, this VM)

- **EPSS** — bulk file re-downloaded a fourth time, byte-identical:
  sha256 `df26a880…`, 2,941,349 gz bytes, model v2026.06.15,
  score_date 2026-12-06T12:03:03Z, 419,895 rows. CVE-2021-44228 →
  epss 0.99999, percentile 1.0, and the bulk↔API cross-check agrees.
- **KEV** — catalog 2026.12.04, released 2026-12-04T18:49:17Z,
  count **1,814** (was 1,810 in the design — the catalog moved on
  2026-12-04, as catalogs do), 1,915,270 bytes, sha256 `ae395f25…`.
  CVE-2021-44228 listed: Apache Log4j2, added 2021-12-10, due
  2021-12-24, knownRansomwareCampaignUse Known, CWEs 20/400/502.
- **NVD** — CVE-2021-44228: Analyzed, published 2021-12-10,
  lastModified 2026-08-11, CVSS 3.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`
  base 10.0, CWEs 20/400/502/917, 103 references.
- **CVE.org** — CVE-2021-44228: PUBLISHED, assigner apache,
  affected ranges `versionType: "custom"` → `affected_ranges_computable: false`
  (correctly not machine-comparable).
- **ATT&CK** — bundle 49,257,997 bytes, sha256 `f92e8ec8…`,
  26,698 objects (attack-pattern 867, relationship 21,822), revoked
  157 and deprecated 289 excluded, T1055.011 resolves.

**NVD latency finding (new, measured, not in the design):** NVD is
slow through the urllib+proxy path here — 6–8 s for a 2.5 kB response
(vs <1 s via curl in the same minute), and 7 consecutive urllib
attempts timed out at the 15 s bound before two later attempts
completed at 6.26 s and 7.75 s. The proxy hostname resolves to IPv6
only (`fd8b:4f84:7d32:99::1`). The NVD fetcher therefore uses a 30 s
per-source timeout (`cve_records.py`), matched to the measured
latency; it still fails closed past it. The other sources are fast
through urllib and keep 15 s (ATT&CK 180 s, as designed).

## Tests

`tests/test_threat_intel.py` — **26 passed in 20.99 s**
(21 unit with hand-built fixtures + 5 live against the real feeds).
Run: `python -m pytest tests/ -v` (dev-venv python; system python3
has no pytest). Live tests are marked `live`; `pytest.ini` registers
the mark. The suite failed once during the run on the NVD live test
(7 urllib timeouts at 15 s) — that failure is what produced the 30 s
NVD timeout above; the full suite then passed 26/26.

Design positions held in code, with tests: EPSS is a model
probability — no merged/combined score exists anywhere in the
enrichment (asserted); KEV absence renders as "not in the catalog",
never "not exploited"; ATT&CK has no CVE lookup and no name matching
(asserted: no public name in `attack.py` mentions CVE); a failed
refresh keeps last-good data marked stale (cache test backdates a row
and confirms the payload survives).

## Still unknown / not done

- **No app integration.** The `threat_intel_cache` table, the
  fetchers and the enrichment live only in this work dir. No
  migration, no refresh job, no route and no UI exist yet — wiring
  into the 4.0 app (migration 0024 per the design's §8 sketch) is a
  later increment, and it must re-run the reachability check on the
  deployment host first.
- **NVD on the deployment host.** Its urllib-path latency here
  (6–8 s, occasional >15 s spikes) may not hold elsewhere; the
  implementation's 30 s bound and fail-closed behaviour are the
  mitigation, not a guarantee.
- **No NVD API key.** Unauthenticated (5 req / 30 s) is enough for
  one-off lookups; a refresh job over many CVEs will want the free
  key (50 / 30 s), stored as a secret, never hardcoded.
- **ATT&CK freshness** relies on the repo commit sha (no
  Last-Modified header) — the fetcher records the bundle sha256;
  pinning a commit sha is the integration increment's job.
