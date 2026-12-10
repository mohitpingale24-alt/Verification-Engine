"""CISA Known Exploited Vulnerabilities (KEV) catalog.

Membership is a fact about the catalog ("CISA lists this CVE as known
exploited"), not a measurement of exploitation against our assets.
Non-membership means "not in the catalog" — never "not exploited".
Standard library only.
"""

from __future__ import annotations

import re

from .core import SchemaError, fetch_bytes, fetched_now, sha256_hex

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_BYTES = 5 * 1024 * 1024

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# Required per-entry fields (design §1). forensicTriage is optional:
# older catalog copies lack it.
_REQUIRED = ("cveID", "vendorProject", "product", "vulnerabilityName",
             "dateAdded", "shortDescription", "requiredAction", "dueDate",
             "knownRansomwareCampaignUse", "notes", "cwes")


def validate_catalog(data: dict) -> dict:
    """Validate a parsed KEV catalog; return the catalog + lookup table.

    Raises SchemaError when count != len(vulnerabilities), when a
    required field is missing, when a CVE id or date is malformed, or
    when knownRansomwareCampaignUse is outside {Known, Unknown}.
    Unknown extra fields are tolerated; a missing forensicTriage is
    tolerated (older catalog copies lack it).
    """
    if not isinstance(data, dict):
        raise SchemaError("KEV catalog is not a JSON object")
    catalog_version = data.get("catalogVersion")
    date_released = data.get("dateReleased")
    count = data.get("count")
    entries = data.get("vulnerabilities")
    if not isinstance(catalog_version, str) or not catalog_version:
        raise SchemaError("KEV catalog has no catalogVersion")
    if not isinstance(date_released, str) or not date_released:
        raise SchemaError("KEV catalog has no dateReleased")
    if not isinstance(entries, list):
        raise SchemaError("KEV catalog has no vulnerabilities list")
    if count != len(entries):
        raise SchemaError(f"KEV count {count!r} != len(vulnerabilities) {len(entries)}")
    table: dict[str, dict] = {}
    for number, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise SchemaError(f"KEV entry {number} is not an object")
        for field in _REQUIRED:
            if field not in entry:
                raise SchemaError(f"KEV entry {number} ({entry.get('cveID')!r}) lacks {field!r}")
        cve_id = entry["cveID"]
        if not isinstance(cve_id, str) or not _CVE_RE.match(cve_id):
            raise SchemaError(f"KEV entry {number}: bad cveID {cve_id!r}")
        for field in ("dateAdded", "dueDate"):
            if not isinstance(entry[field], str) or not _DATE_RE.match(entry[field]):
                raise SchemaError(f"KEV {cve_id}: bad {field} {entry[field]!r}")
        if entry["knownRansomwareCampaignUse"] not in ("Known", "Unknown"):
            raise SchemaError(
                f"KEV {cve_id}: knownRansomwareCampaignUse "
                f"{entry['knownRansomwareCampaignUse']!r} not in {{Known, Unknown}}")
        if not isinstance(entry["cwes"], list):
            raise SchemaError(f"KEV {cve_id}: cwes is not a list")
        table[cve_id] = entry
    return {
        "catalog_version": catalog_version,
        "date_released": date_released,
        "count": len(entries),
        "entries": table,
    }


def fetch_catalog() -> dict:
    """Download and validate the KEV catalog (whole-file, local lookup)."""
    import json

    raw = fetch_bytes(KEV_URL, max_bytes=MAX_BYTES)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SchemaError(f"KEV catalog is not valid JSON: {exc}") from exc
    parsed = validate_catalog(data)
    return {
        "source": "CISA KEV",
        "url": KEV_URL,
        "fetched_at": fetched_now(),
        "catalog_version": parsed["catalog_version"],
        "date_released": parsed["date_released"],
        "count": parsed["count"],
        "bytes": len(raw),
        "sha256": sha256_hex(raw),
        "entries": parsed["entries"],
    }


def lookup(catalog: dict, cve_id: str) -> dict | None:
    """One CVE's KEV entry, or None = not in the catalog (never 'not exploited')."""
    return catalog["entries"].get(cve_id)
