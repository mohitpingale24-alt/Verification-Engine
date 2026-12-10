"""Public CVE records — NVD API 2.0 and CVE.org API.

NVD enriches the record (CVSS, CWE, CPE applicability); CVE.org holds
the CNA-assigned record. Neither is a verdict about our assets. Where
OSV already supplies severity, the CVE record is corroboration, not a
replacement: disagreements are shown with their sources, never
silently resolved. Standard library only.
"""

from __future__ import annotations

import re

from .core import FetchError, SchemaError, fetch_json, fetched_now

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
MAX_BYTES = 5 * 1024 * 1024

_CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")


def _check_cve_id(cve_id: str) -> None:
    if not _CVE_RE.fullmatch(cve_id):
        raise ValueError(f"bad CVE id {cve_id!r}")


def validate_nvd_record(cve: dict, cve_id: str) -> dict:
    """Validate one NVD cve object; return the extracted enrichment.

    Required: id (matching the query), published, lastModified,
    descriptions. CVSS, weaknesses and configurations are optional —
    a record without them is still a record, and the absence is
    reported, not filled in.
    """
    if not isinstance(cve, dict):
        raise SchemaError(f"NVD record for {cve_id} is not an object")
    if cve.get("id") != cve_id:
        raise SchemaError(f"NVD record id {cve.get('id')!r} != requested {cve_id!r}")
    for field in ("published", "lastModified"):
        if not isinstance(cve.get(field), str) or not cve[field]:
            raise SchemaError(f"NVD {cve_id}: missing {field}")
    descriptions = cve.get("descriptions", [])
    description = next((d.get("value", "") for d in descriptions
                        if isinstance(d, dict) and d.get("lang") == "en"), "")
    cvss = _cvss_from_nvd(cve)
    cwes = sorted({d.get("value", "") for w in cve.get("weaknesses", [])
                   if isinstance(w, dict)
                   for d in w.get("description", [])
                   if isinstance(d, dict) and d.get("lang") == "en"
                   and d.get("value", "").startswith("CWE-")})
    cpe_matches = [m.get("criteria", "") for cfg in cve.get("configurations", [])
                   if isinstance(cfg, dict)
                   for node in cfg.get("nodes", [])
                   if isinstance(node, dict)
                   for m in node.get("cpeMatch", [])
                   if isinstance(m, dict) and m.get("vulnerable")]
    return {
        "id": cve_id,
        "source_identifier": cve.get("sourceIdentifier"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
        "description": description,
        "cvss": cvss,
        "cwes": cwes,
        "cpe_vulnerable_criteria": cpe_matches,
        "references": [r.get("url", "") for r in cve.get("references", [])
                       if isinstance(r, dict) and r.get("url")],
    }


def _cvss_from_nvd(cve: dict) -> dict | None:
    """Best CVSS from an NVD record: 3.1, then 3.0, then 2.0.

    Returns NVD's recorded vector + score + severity, with the metric
    family named. None when the record carries no CVSS at all.
    """
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, [])
        if isinstance(entries, list) and entries:
            entry = entries[0]
            data = entry.get("cvssData", {}) if isinstance(entry, dict) else {}
            return {
                "family": key,
                "version": data.get("version"),
                "vector": data.get("vectorString"),
                "base_score": data.get("baseScore"),
                "base_severity": entry.get("baseSeverity"),
                "source": entry.get("source"),
                "type": entry.get("type"),
            }
    return None


def nvd_record(cve_id: str, api_key: str | None = None) -> dict | None:
    """One NVD record by CVE id, or None when NVD has no such record.

    Unauthenticated: 5 requests / 30 s. With a free NVD API key:
    50 / 30 s. The key is passed in by the caller (stored like any
    other secret) — never hardcoded, never read from a file here.
    A 429 raises FetchError('rate_limited...') via core.fetch_bytes.
    """
    _check_cve_id(cve_id)
    url = f"{NVD_URL}?cveId={cve_id}"
    headers = {"apiKey": api_key} if api_key else None
    # NVD is slow through the urllib+proxy path here (measured 6-8 s
    # for a 2.5 kB response, vs <1 s via curl, and 7 consecutive 15 s
    # timeouts on 2026-12-07). 30 s is matched to the measured
    # latency; the fetcher still fails closed past it. See the
    # implementation note.
    data = fetch_json(url, max_bytes=MAX_BYTES, headers=headers, timeout=30)
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise SchemaError(f"NVD response for {cve_id} has no vulnerabilities list")
    if data.get("totalResults", 0) == 0 or not vulnerabilities:
        return None
    record = validate_nvd_record(vulnerabilities[0].get("cve", {}), cve_id)
    record.update({
        "source": "NVD API 2.0",
        "fetched_at": fetched_now(),
        "total_results": data.get("totalResults"),
    })
    return record


def validate_cve_org_record(data: dict, cve_id: str) -> dict:
    """Validate one CVE.org (CVE 5.0) record; return the extracted parts.

    Required: cveMetadata with matching cveId, containers.cna.
    The CNA 'affected' versions are returned verbatim with a
    computability flag: versionType 'custom' ranges are NOT
    machine-comparable, so applicability from them stays unknown.
    """
    if not isinstance(data, dict):
        raise SchemaError(f"CVE.org record for {cve_id} is not an object")
    metadata = data.get("cveMetadata", {})
    if metadata.get("cveId") != cve_id:
        raise SchemaError(f"CVE.org record cveId {metadata.get('cveId')!r} != requested {cve_id!r}")
    containers = data.get("containers", {})
    cna = containers.get("cna")
    if not isinstance(cna, dict):
        raise SchemaError(f"CVE.org {cve_id}: no containers.cna")
    affected = cna.get("affected", [])
    ranges_computable = all(
        isinstance(a, dict) and all(
            isinstance(v, dict) and v.get("versionType") not in ("custom", None)
            for v in a.get("versions", []))
        for a in affected) if affected else False
    descriptions = cna.get("descriptions", [])
    description = next((d.get("value", "") for d in descriptions
                        if isinstance(d, dict) and d.get("lang") == "en"), "")
    return {
        "id": cve_id,
        "state": metadata.get("state"),
        "assigner": metadata.get("assignerShortName"),
        "date_published": metadata.get("datePublished"),
        "date_updated": metadata.get("dateUpdated"),
        "title": cna.get("title"),
        "description": description,
        "affected": affected,
        "affected_ranges_computable": ranges_computable,
        "references": [r.get("url", "") for r in cna.get("references", [])
                       if isinstance(r, dict) and r.get("url")],
        "source": "CVE.org API",
        "fetched_at": fetched_now(),
    }


def cve_org_record(cve_id: str) -> dict | None:
    """One CVE.org record by CVE id, or None when the API has no record.

    The API returns HTTP 404 for an unknown id; that is 'no record',
    not an error — the caller renders it as unknown.
    """
    _check_cve_id(cve_id)
    import urllib.error
    import urllib.request

    from .core import USER_AGENT, open_feed

    request = urllib.request.Request(
        CVE_ORG_URL.format(cve_id=cve_id), headers={"User-Agent": USER_AGENT})
    try:
        with open_feed(request, timeout=15) as handle:
            raw = handle.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise FetchError(f"CVE.org request for {cve_id} returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise FetchError(f"CVE.org request for {cve_id} failed: {exc}") from exc
    if len(raw) > MAX_BYTES:
        raise FetchError("CVE.org response over the size cap")
    import json
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise SchemaError(f"CVE.org response is not valid JSON: {exc}") from exc
    return validate_cve_org_record(data, cve_id)
