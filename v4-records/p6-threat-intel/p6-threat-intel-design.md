# P6 threat intelligence design — CISA KEV, EPSS, MITRE ATT&CK, public CVE records

**Status: DESIGN ONLY (VM research + prototype). No source file in any app
tree was edited, no migration, no route, no Mac touch.** Work lives in
`~/workspace/v4-work/p6-threat-intel/` only. Base: branch
`codex/cloudsentinel-v4`, commit `17524095`. OSV is already integrated
(genuine live retrieval with TLS, advisory attribution, freshness) and is
the pattern the new sources follow — it is not redesigned here.

**Ground rules (from the brief and from the 2.0/4.0 discipline):** no
invented exploitation observations, no invented risk scores, no compliance
certifications, no paid services, no live AWS. Every claim below is either
measured in this session (with the numbers) or marked as a design decision
to be verified at implementation. A source that cannot be fetched is
`unknown`, never silently stale and never clean. A source that is absent
from a record (KEV non-membership, no EPSS row, no CVE record) is a fact
about that source's coverage, not a fact about the vulnerability.

## 0. What exists today (the pattern to follow)

- **OSV** (`backend/app/data_collection/sbom.py`): `urllib.request`, 15 s
  timeout, `OSV_URL = https://api.osv.dev/v1/querybatch`,
  `OSV_VULN_URL = https://api.osv.dev/v1/vulns/{vuln_id}`, bounded batches
  (`OSV_MAX_QUERIES_PER_BATCH = 100`), detail budget
  (`MAX_OSV_DETAIL_FETCHES = 500`), `safe_json_loads`, fail-closed — a
  scan that cannot obtain advisory data reports `unknown`, never clean.
  CVSS comes as a vector string and is computed from the vector
  (`_cvss3_base_score`), never `float(vector)`.
- **Cache** (`AdvisoryCache`, `database.py:489`): `advisory_id`
  (indexed), `ecosystem`, `package`, `version`, `payload` (JSON),
  `fetched_at` (indexed), `created_at`; unique on
  (advisory_id, ecosystem, package, version).
- **Freshness bound:** `ADVISORY_MAX_AGE_SECONDS = 7 * 24 * 3600`.
- **Graph:** `ADVISORY —AFFECTS→ COMPONENT` edges (producer
  `scan_completion` / `advisory_refresh`), provenance class
  `derived_fact`. The genuine Grype run recorded in the resume brief
  reported **56 advisory matches across four components** and verified
  the advisory database build timestamp.
- **Attribution key everywhere is the CVE id.** All four new sources key
  on it, except ATT&CK (see §4), which keys on technique ids.

## 1. CISA Known Exploited Vulnerabilities (KEV)

**What it is:** CISA's catalog of vulnerabilities with confirmed
in-the-wild exploitation, with a remediation due date per entry.
Membership is a fact about the catalog ("CISA lists this CVE as known
exploited"), not a measurement of exploitation against our assets.

### Retrieval (verified)

- Canonical URL: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- Method: single unauthenticated HTTPS GET, no key, no pagination.
  Whole-catalog download, then local lookup by `cveID`.
- **Measured 2026-12-07 (browser path):** `catalogVersion "2026.11.30"`,
  `dateReleased "2026-11-30T19:44:39.2733Z"`, `count 1810`. The crawled
  copy was 4 days old (crawled 2026-12-03) — see the freshness note.
- **Measured 2026-12-07 (VM exec shell): UNREACHABLE.** Three timeouts
  (curl HEAD 30 s, urllib GET 30 s, urllib GET 12 s) at the proxy
  CONNECT stage. The canonical host is blocked or blackholed from this
  sandbox's exec egress, while the browser path reaches it. See §6.

### Schema (verified from the fetched catalog)

Top level: `title`, `catalogVersion`, `dateReleased`, `count`,
`vulnerabilities[]`. Per entry (all strings unless noted):

| field | meaning | required? |
|---|---|---|
| `cveID` | `CVE-YYYY-NNNNN` | yes — the join key |
| `vendorProject`, `product` | affected vendor / product, free text | yes |
| `vulnerabilityName` | short name | yes |
| `dateAdded` | `YYYY-MM-DD`, when CISA added it | yes |
| `shortDescription` | what the vulnerability is | yes |
| `requiredAction` | remediation instruction (references BOD 26-04) | yes |
| `dueDate` | `YYYY-MM-DD`, CISA remediation deadline | yes |
| `knownRansomwareCampaignUse` | `Known` / `Unknown` (three-valued already) | yes |
| `forensicTriage` | `Yes` / `No` (newer field — BOD 26-04 era) | **no — tolerate absence** |
| `notes` | URLs (vendor advisory, BOD 26-04, NVD) | yes |
| `cwes` | list, e.g. `["CWE-209"]` | yes (may be empty) |

Validation must accept unknown extra fields and the optional
`forensicTriage` (older catalog copies lack it); it must reject a
missing `cveID`, a non-`CVE-` id, a missing `dueDate`, or a `count`
that does not equal `len(vulnerabilities)`.

### Cadence and freshness

- CISA updates the catalog as entries are added — typically several
  times a week, no fixed schedule. **Check daily; refresh when
  `dateReleased` changes.** `dateReleased` (not the HTTP
  `Last-Modified`, which the feed may or may not send) is the
  freshness signal; store it with the cached copy and show it.
- A cached catalog older than 7 days (the existing advisory bound) is
  `stale` and must be labelled stale with its `dateReleased`; a
  catalog that has never been fetched is `unknown`.

### Caching

- One cache row per catalog version: key `kev-catalog`, payload = the
  whole JSON (about 1–2 MB), `fetched_at`, `catalog_version`,
  `date_released`, `sha256`. Per-CVE lookups are local (dict by
  `cveID`), never a request per CVE.
- Do not cache per-CVE KEV rows separately: an entry can gain a
  `dueDate` change or a `knownRansomwareCampaignUse` flip in a later
  catalog version, and a per-CVE row would hide that.

### Retry / failure

- OSV conventions: 15 s timeout, 3 attempts with backoff, byte cap
  (5 MB — the catalog is ~1–2 MB; anything larger is corrupt or a
  wrong URL). On failure: keep the last good catalog, mark it `stale`,
  and report the failed refresh with its error — never present the
  stale catalog as current, never delete it on a transient failure.

### Attribution and enrichment

- Join: `ADVISORY.cve_id == KEV.cveID`. The enrichment is three fields
  on the advisory/finding: `kev_listed` (boolean),
  `kev_date_added`, `kev_due_date`, plus
  `kev_known_ransomware_campaign_use`. The due date is CISA's
  remediation deadline for federal agencies — it is **not** a risk
  score and must be labelled as the catalog's deadline, not ours.
- **Non-membership means "not in the catalog".** It must never be
  rendered as "not exploited". KEV covers a small subset of CVEs by
  design (1,810 of ~440,000); absence is the common case and means
  nothing on its own.

## 2. EPSS (FIRST Exploit Prediction Scoring System)

**What it is:** a model output — the probability (0–1) that a CVE is
exploited in the wild in the next 30 days, from FIRST's EPSS model.
It is a probability from a published model, not an observation of
exploitation and not a risk score.

### Retrieval (verified)

- Bulk file: `https://epss.cyentia.com/epss_scores-current.csv.gz`
  (unauthenticated, whole-file download, gzip).
- Per-CVE API: `https://api.first.org/data/v1/epss?cve=CVE-...`
  (unauthenticated, up to 100 CVEs per call, JSON). The API is the
  on-demand path; the bulk file is the refresh path.
- **Measured 2026-12-07 (VM exec shell, twice, same hash):** gz
  2,941,349 bytes, sha256
  `df26a880402215cd48a2fc63ec9c0e2b542173019d361bd56bc47a3a61aca581`,
  `Last-Modified: Sun, 06 Dec 2026 13:30:34 GMT`,
  `ETag: "a9f2171119107d922358c9aae88dae4f"`. Downloaded in ~3 s.
- **Measured:** decompressed 12,794,665 bytes, **419,895 CVE rows**;
  `epss` range 0.00046–0.99999, `percentile` range 0.0–1.0.
- **Cross-check (bulk vs API):** CVE-2021-44228 scores 0.99999 /
  percentile 1.0 in the bulk file and 0.999990000 / 1.000000000 via the
  API — the two paths agree.

### Schema (verified from the fetched file)

- Line 0 (model header):
  `#model_version:v2026.06.15,score_date:2026-12-06T12:03:03Z`
- Line 1 (column header): exactly `cve,epss,percentile`
- Rows: `CVE-1999-0001,0.04753,0.92141` — CVE id, epss float [0,1],
  percentile float [0,1].
- **The current file has no per-row date column.** Older documentation
  shows a 4th `date` column; the file actually served has three
  columns and the score date lives only in the model header. Validation
  must require exactly the 3-column header and parse `score_date`
  from the model header — a 4-column file is a different schema
  version and must fail validation, not be silently accepted.
- API record: `{"status":"OK","status-code":200,"version":"1.0",
  "access":"public","total":1,"offset":0,"limit":100,"data":
  [{"cve":"CVE-2021-44228","epss":"0.999990000",
  "percentile":"1.000000000","date":"2026-12-06"}]}` — note the API
  returns strings, and its `date` is the score date.

### Cadence and freshness

- FIRST publishes new scores **daily**. Refresh daily; the freshness
  signal is `score_date` from the model header (bulk) or `date` (API).
  A cached score whose `score_date` is more than 7 days old is `stale`
  (same bound as advisories); never fetched is `unknown`.
- `model_version` must be stored with the scores. If the model version
  changes, the scores are a new model run — the UI must show the
  version, and any comparison across versions must say so.

### Caching

- Bulk: one cache row per model run — key `epss-bulk`, payload =
  the gz bytes (or the parsed rows in a table), `fetched_at`,
  `model_version`, `score_date`, `sha256`, `rows`. Per-CVE lookups
  are local after one bulk fetch.
- API: cache per-CVE rows keyed by CVE id with `score_date` and
  `model_version`; a row is valid only while its `score_date` is
  current — an API row from an older score date must not be mixed
  with a newer bulk run without labelling the dates.

### Retry / failure

- OSV conventions: 15 s timeout, 3 attempts, byte caps (10 MB gz,
  50 MB decompressed, 1,000,000 rows). Schema failure (bad model
  header, wrong column header, a row outside [0,1], a row count far
  below the expected ~400k) fails the whole refresh — a truncated
  EPSS file must never be presented as a complete score set.
- On failure: keep the last good scores, mark them `stale`, report
  the failed refresh.

### Attribution and enrichment

- Join: `ADVISORY.cve_id == EPSS.cve`. Enrichment is two numbers plus
  their provenance: `epss`, `epss_percentile`, `epss_model_version`,
  `epss_score_date`.
- **Forbidden:** presenting EPSS as "the likelihood this asset is
  exploited" (it is a population probability for the CVE, not a
  per-asset likelihood); combining EPSS with CVSS, KEV, or severity
  into a single invented risk score; sorting or triaging findings by
  EPSS alone without showing the model version and score date. EPSS
  may order a *review queue* only when the queue shows the score,
  the model version, and the score date next to each entry.

## 3. Public CVE records — NVD API 2.0 and CVE.org API

**What they are:** the authoritative public record for a CVE. NVD
enriches the record (CVSS, CWE, CPE applicability); CVE.org holds the
CNA-assigned record. Neither is a verdict about our assets.

### Retrieval (verified)

- NVD API 2.0: `https://services.nvd.nist.gov/rest/json/cves/2.0`
  (unauthenticated, paginated `resultsPerPage` / `startIndex`,
  `cveId` filter for single records). **Rate limit without a key: 5
  requests per 30 s; with a free NVD API key: 50 per 30 s.** A key is
  optional, requested from NVD, and stored like any other secret —
  never hardcoded, never in a file.
- CVE.org API: `https://cveawg.mitre.org/api/cve/{CVE-ID}`
  (unauthenticated, one record per call, no key).
- **Measured 2026-12-07 (browser path):** NVD
  `totalResults 439,899`, `format "NVD_CVE"`, `version "2.0"`,
  `timestamp "2026-12-07T06:34:45.529"`.
- **Measured 2026-12-07 (VM exec shell):** CVE.org 200, CVE-2021-44228,
  18,335 bytes. NVD timed out from the exec shell — same split as
  KEV (see §6).

### Schema (verified from fetched records)

NVD record (`vulnerabilities[].cve`):

| field | meaning |
|---|---|
| `id`, `sourceIdentifier` | CVE id, assigning org |
| `published`, `lastModified` | timestamps — `lastModified` is the freshness signal |
| `vulnStatus` | e.g. `Modified`, `Analyzed` |
| `descriptions[]` | `lang` + `value` (en + others) |
| `metrics.cvssMetricV2[]` / `cvssMetricV31[]` | `cvssData` with `vectorString` + `baseScore`, `baseSeverity`, `exploitabilityScore`, `impactScore`, `type: Primary` |
| `weaknesses[]` | CWE descriptions |
| `configurations[].nodes[].cpeMatch[]` | `criteria` (CPE 2.3 URI), `vulnerable: true/false`, `matchCriteriaId` — the only machine-readable affected-version range in this design |
| `references[]` | `url` + `source` |

CVE.org record (CVE 5.0 format, CVE-2021-44228):

| field | meaning |
|---|---|
| `cveMetadata` | `state: PUBLISHED`, `cveId`, `assignerShortName: apache`, `datePublished 2021-12-10`, `dateUpdated 2025-10-21` |
| `containers.cna.affected[]` | `vendor`, `product`, `versions[]` with `version`, `status: affected`, `lessThan`, `versionType: custom` |
| `containers.cna.descriptions[]`, `problemTypes[]` | text + CWE-502 |
| `containers.cna.metrics[]` | here `other: {type: "unknown"}` — **no CVSS number is guaranteed** |
| `containers.cna.references[]` | 53 references |
| `containers.adp[]` | ADP enrichments (may be absent) |

**Version-range caution:** CVE.org's `affected.versions` frequently
uses `versionType: "custom"` with a `lessThan` string — that range is
**not machine-comparable** in general. Only NVD's CPE
`matchCriteriaId` ranges are machine-usable, and only against a CPE
inventory. Where no computable range exists, applicability stays
`unknown` — never guessed from a version string.

### Cadence and freshness

- NVD: continuous (records change as analysis lands).
  `lastModified` is the freshness signal per record.
- CVE.org: changes when the CNA updates the record; `dateUpdated`
  is the freshness signal.
- Cache per CVE with a 7-day TTL (the advisory bound). A record
  whose `lastModified`/`dateUpdated` is newer than the cached copy
  is a new version — refetch on demand, never serve the older one
  as current.

### Caching

- One cache row per CVE id per source: key `(source, cve_id)`,
  payload = the record JSON, `fetched_at`, `last_modified`,
  `sha256`. NVD and CVE.org rows are stored separately — they are
  different records about the same CVE, and one must never
  overwrite the other.

### Retry / failure

- OSV conventions (15 s, 3 attempts, byte caps: 5 MB per record).
  NVD additionally needs rate-limit handling: on HTTP 429 or 403,
  stop and mark the source `rate_limited` with a retry-after — never
  hammer the API, never fall back to scraping the NVD website.
- On failure: keep the last good record, mark it `stale`, report
  the failed refresh.

### Attribution and enrichment

- Join: `ADVISORY.cve_id == record id`. Enrichment: CVSS vector +
  base score (NVD, computed from the vector where the app already
  computes it — see sbom.py `_cvss3_base_score`), CWE, description,
  references, and CPE applicability where computable.
- Where OSV already supplies severity, the CVE record is
  corroboration, not a replacement: if NVD and OSV disagree on a
  CVSS score, show both with their sources, never silently pick one.

## 4. MITRE ATT&CK (Enterprise)

**What it is:** the ATT&CK knowledge base as STIX 2.0 — tactics,
techniques/sub-techniques, mitigations, groups, software, and the
relationships between them. It describes adversary behaviour, not
vulnerabilities. It does **not** attribute to CVEs by itself.

### Retrieval (verified)

- Canonical bundle:
  `https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json`
  (unauthenticated, whole-file download; also available via the
  MITRE TAXII 2.1 server, which the design does not require).
- **Measured 2026-12-07 (VM exec shell):** 200, **49,257,997 bytes**,
  sha256 `f92e8ec8b0e6f56fa310063332ba8f7524330ef51286c1b7e5315f4d2ee0b042`,
  downloaded in ~4 s. GitHub API reports the same size
  (49,257,997) and sha `0feac2401e1d83840fbf495eb2eb556ce1ee9121`.
- **No `Last-Modified` header** is sent by raw.githubusercontent.com
  — freshness cannot come from HTTP headers (see below).

### Schema (verified from the fetched bundle)

- STIX 2.0 bundle: top keys `id`, `type: "bundle"`,
  `spec_version: "2.0"`, `objects[]` — **26,698 objects**.
- By type: `attack-pattern` 867, `relationship` 21,822, `malware`
  750, `intrusion-set` 193, `campaign` 57, `tool` 95,
  `course-of-action` 268, `x-mitre-tactic` 15, `x-mitre-matrix` 1,
  `x-mitre-analytic` 1773, `x-mitre-data-component` 109,
  `x-mitre-data-source` 38, `x-mitre-detection-strategy` 708,
  `identity` 1, `marking-definition` 1.
- **Revoked 157, deprecated 289** — both must be honoured (see below).
- Technique (`attack-pattern`) fields: `id` (STIX id), `name`,
  `description`, `external_references[]` with
  `source_name: "mitre-attack"` and `external_id` e.g. `T1055.011`,
  `kill_chain_phases[]` (tactic names), `x_mitre_platforms[]`,
  `x_mitre_is_subtechnique`, `x_mitre_version`, `created`,
  `modified`, `revoked`, `x_mitre_deprecated`, `x_mitre_domains`.
- Relationship fields: `relationship_type` (`uses`, `mitigates`,
  `detects`, …), `source_ref`, `target_ref`, `created`, `modified`,
  `revoked`.

### Cadence and freshness

- ATT&CK releases are infrequent (roughly quarterly, versioned —
  the bundle carries `x_mitre_attack_spec_version` and per-object
  `modified`). **Check weekly; refresh when the repo commit sha
  changes** (GitHub contents API gives the sha) or when any cached
  object's `modified` is older than the bundle's. There is no daily
  freshness signal to chase.
- A cached bundle older than 30 days is `stale` and must be labelled
  so; never fetched is `unknown`.

### Caching

- One cache row per bundle version: key `attack-enterprise`,
  payload = the bundle bytes (49 MB — store the file, not the parsed
  objects, in the cache row's payload reference; parse on load),
  `fetched_at`, `commit_sha`, `sha256`, `object_count`.
- Parse into indexed tables by STIX id and by `external_id`
  (T-number) at load time; never re-parse the 49 MB file per query.
- **Revoked and deprecated objects are excluded at load time.**
  A revoked technique must never be projected, and a deprecated one
  must be labelled deprecated or excluded — the design decision is
  exclusion at load, with the counts (`revoked: 157`,
  `deprecated: 289`) recorded in the cache row so the exclusion is
  auditable.

### Retry / failure

- OSV conventions (15 s per attempt is too short for a 49 MB file —
  use a 180 s timeout for this one source, 3 attempts, byte cap
  100 MB). A truncated bundle fails validation (JSON parse + object
  count sanity: fewer than 20,000 objects is corrupt) and the last
  good bundle stays, marked `stale`.

### Attribution and enrichment — the honest limit

- **ATT&CK does not attribute to CVEs.** Techniques carry no CVE
  ids. The only CVE→technique links are the ones other records
  cite (an OSV or CVE record whose references mention a technique,
  which is rare). The design therefore forbids attributing a
  technique to an advisory by name matching, keyword matching, or
  "this CVE sounds like that technique".
- Enrichment runs the other way: an exposure finding that already
  names a technique (from a scan, a detection, or a cited reference)
  gains the technique's tactic(s), platforms, mitigations
  (`course-of-action` via `mitigates` relationships), and detection
  guidance. Where no technique is named, ATT&CK contributes nothing
  to that finding — and the finding says so (`attack_context:
  unknown`), rather than showing a generic technique list.
- The graph use is explicit: ATT&CK `relationship` objects map onto
  the security graph's relationship vocabulary only where a matching
  stored edge exists (e.g. a `uses` relationship between a named
  intrusion-set and a named technique is a *reference* fact, not a
  stored edge in our data — it must never be written as a
  `DomainRelationship` row, which requires an evidence row behind it).

## 5. What must stay explicitly unknown or stale

Per source, the unknown/stale states (three-valued, as in the 2.0
verdicts):

| source | unknown (never fetched / no record) | stale (fetched, too old) | absent ≠ negative |
|---|---|---|---|
| KEV | never fetched | `dateReleased` > 7 days old | not listed ≠ not exploited |
| EPSS | never fetched | `score_date` > 7 days old | no row ≠ low probability (a missing CVE simply has no score) |
| ATT&CK | never fetched | bundle > 30 days old | no technique named ≠ no adversary behaviour |
| CVE records | never fetched | `lastModified`/`dateUpdated` > 7 days old, or a newer version exists | no NVD record ≠ no vulnerability (CVE.org may still hold it, and vice versa) |
| OSV (existing) | scan cannot reach OSV | advisory cache older than 7 days | no OSV match ≠ clean (the scan already reports `unknown`) |

Cross-cutting rules:

- **A failed refresh never deletes the last good data**, and never
  presents it as current. The response carries `fetched_at`,
  `freshness: fresh | stale | unknown`, and the source's own
  version/date (`catalogVersion`, `model_version` + `score_date`,
  `commit_sha`, `lastModified`) on every enriched finding.
- **No merged score.** KEV membership, EPSS probability, CVSS base
  score, and ATT&CK technique context are four different kinds of
  fact. They are displayed side by side with their sources. Any
  single number combining them is an invented risk score and is
  forbidden.
- **No exploitation observation is ever invented.** KEV membership
  is the only "known exploited" signal in this design, and it means
  "CISA lists this CVE" — not "this asset was exploited", not "this
  CVE was exploited in our environment". EPSS is a model probability,
  not an observation. ATT&CK describes behaviour, not incidents.
- **No compliance certification.** Nothing in this design certifies
  BOD 26-04 compliance, or any framework. The KEV `dueDate` is
  CISA's deadline; whether our remediation meets it is a separate
  workflow decision, not a property of the data.
- **Applicability stays unknown where the data cannot decide it.**
  A CVE record without a computable version range, a component
  without a CPE, or a KEV entry whose product string does not match
  a collected inventory name — all stay `unknown`, with the reason
  recorded (`would_need`, as the impact query already does).

## 6. Reachability findings from this sandbox

**Correction (Addendum 323, verified 2026-12-07 ~13:26 IST): the split
below is OUTDATED.** KEV and NVD are reachable from the exec shell now
— curl and urllib both return HTTP 200. The table is corrected; the
original measurements are kept below it for the record.

| host | VM exec shell (urllib/curl) | browser path |
|---|---|---|
| `api.osv.dev` | 200 | — (not tested; OSV already integrated) |
| `epss.cyentia.com` | 200 | — |
| `raw.githubusercontent.com` | 200 | — |
| `api.github.com` | 200 | — |
| `cveawg.mitre.org` | 200 | — |
| `api.first.org` | 200 | — |
| `www.cisa.gov` | **200 (corrected)** — urllib 200, curl 200, 1,915,270 B in 1.39 s | 200 (crawled 2026-12-03) |
| `services.nvd.nist.gov` | **200 (corrected)** — urllib 200, curl 200, 2,517 B in 0.44 s | 200 (crawled 2026-12-07 06:34 UTC) |

Consequences (updated):

1. **KEV and NVD fetchers are verifiable from the exec shell here** —
   the implementation increment includes prototype fetchers for KEV
   and NVD too, not just EPSS (Addendum 323). The deployment host
   must still run the same reachability check and record the result
   before relying on a source — no host allow-list is assumed, and
   reachability evidently changes over time.
2. A fetcher that cannot reach its host must fail fast with a
   clear error (`unknown`, with the host and the timeout recorded),
   never hang a scan or a refresh job. The 15 s timeout (180 s for
   ATT&CK) is a hard bound.

Original (2026-12-07 ~06:30 UTC) measurements, superseded: `www.cisa.gov`
timed out 3× from the exec shell (curl HEAD 30 s, urllib GET 30 s,
urllib GET 12 s) at the proxy CONNECT stage, and
`services.nvd.nist.gov` timed out once, while the browser path reached
both. The egress policy evidently changed (or the earlier timeouts were
transient) — either way, the fetchers for KEV and NVD are verifiable
from the exec shell here, and the implementation increment includes
prototype fetchers for KEV and NVD too, not just EPSS.

## 7. Prototype fetcher — EPSS (`fetch_epss.py`)

Picked EPSS because it is reachable from this sandbox's exec shell,
so the retrieval can be proven here end to end (KEV and NVD cannot
be, per §6).

Standalone, standard library only (`urllib`, `gzip`, `hashlib`,
`json`, `re`). Bounds: 15 s timeout, 3 attempts with 2 s / 4 s
backoff, 10 MB gz cap, 50 MB decompressed cap, 100,000–1,000,000
row sanity window. Schema validation: model-header regex
`#model_version:<v>,score_date:<ts>`, exact column header
`cve,epss,percentile`, per-row CVE regex, epss/percentile floats in
[0,1]. Any failure exits non-zero with no summary.

### Verified run (2026-12-07 06:35 UTC)

```
$ python3 fetch_epss.py --out epss-summary.json --cve CVE-2021-44228
{
  "source": "FIRST EPSS bulk scores",
  "url": "https://epss.cyentia.com/epss_scores-current.csv.gz",
  "fetched_at": "2026-12-07T06:35:34.485040+00:00",
  "model_version": "v2026.06.15",
  "score_date": "2026-12-06T12:03:03Z",
  "rows": 419895,
  "gz_bytes": 2941349,
  "sha256": "df26a880402215cd48a2fc63ec9c0e2b542173019d361bd56bc47a3a61aca581",
  "lookup": {"cve": "CVE-2021-44228", "epss": 0.99999, "percentile": 1.0}
}
exit: 0
```

- The sha256 matches an independent download made earlier in this
  session (same bytes, same hash) — the retrieval is reproducible,
  not a one-off.
- The lookup (0.99999 / 1.0) matches the FIRST API value for the
  same CVE (0.999990000 / 1.000000000) — bulk and API agree.
- Failure paths verified: bad CVE id → exit 2; unknown argument →
  exit 2; CVE with no score in the file (`CVE-1999-9999`) → exit 1
  with the model version and score date in the message (so a miss
  is attributable, not silent).

## 8. Integration sketch (for the implementation increment — not built here)

- **New table `threat_intel_cache`** (mirroring `AdvisoryCache`):
  `source` (kev / epss / attack / nvd / cve_org), `key` (catalog
  version / model run / commit sha / CVE id), `payload` (JSON, or a
  file reference for the 49 MB ATT&CK bundle), `fetched_at`,
  `source_version` (catalogVersion / model_version / commit sha /
  lastModified), `sha256`. No change to `AdvisoryCache` or to the
  OSV path.
- **Refresh jobs:** one bounded job per source (daily KEV/EPSS/CVE,
  weekly ATT&CK), reusing the worker/job-admission and audit
  conventions; a failed refresh writes an audit event and marks the
  source `stale`, it never blocks a scan.
- **Read path:** enrichment is a read-time join on CVE id at the
  advisory/finding render — no new `DomainRelationship` rows, no new
  node types, no new edge types. ATT&CK context attaches only where
  a technique is already named.
- **API shape (to be pinned by the implementer):** a per-advisory
  `threat_intel` block carrying, per source, the values plus
  `fetched_at`, `freshness`, and the source version/date — and
  `unknown` where a source has no data for that advisory.
- **Verification the implementer owes:** the same reachability
  check from the deployment host (§6); a refresh run per source
  with the real counts recorded; the failure-path tests (host down,
  truncated file, wrong schema, rate limit) asserting `unknown` /
  `stale`, never a fabricated value.
