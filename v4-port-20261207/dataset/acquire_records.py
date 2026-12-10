"""CSX-SRB per-record acquisition — Alpha (dataset worker), 2026-12-07.

OSV + NVD + CVE.org records for the two advisories behind the real P7
exposure case (GHSA-8q59-q68h-6hv4, PYSEC-2023-74). These ground the
benchmark's exposure dimension in real advisories instead of invented
ones. Per-record API lookups only — NO bulk mirror of NVD or OSV.

OSV: POST https://api.osv.dev/v1/query {"vuln_id": ...}.
NVD:  GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=...
      unauthenticated 5 req / 30 s — a 7 s sleep separates the two calls.
CVE.org: GET https://cveawg.mitre.org/api/cve/{cve_id}.

Raw bytes are saved under raw/ with SHA-256 in the summary; validation
uses the P6 validators (reused, not duplicated). A failed fetch is
unknown, never partial: the script exits non-zero and saves nothing
for that record.

Usage: python3 acquire_records.py   (run from this work dir)
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

P6_DIR = Path.home() / "workspace/v4-work/p6-threat-intel"
WORK_DIR = Path(__file__).resolve().parent
RAW_DIR = WORK_DIR / "raw"

sys.path.insert(0, str(P6_DIR))

from threat_intel import cve_records  # noqa: E402
from threat_intel.core import USER_AGENT, fetch_bytes  # noqa: E402

OSV_URL = "https://api.osv.dev/v1/query"
P7_ADVISORIES = ("GHSA-8q59-q68h-6hv4", "PYSEC-2023-74")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record_sha256(record: dict) -> str:
    """Canonical-JSON hash of one NVD CVE record object.

    Same canonical form as build_manifest._record_sha256 (sort_keys,
    separators (",", ":"), ensure_ascii=False); the two sites must
    stay in sync. Stored in the summary as `record_sha256` so the
    manifest builder can check the record exactly as it checks the
    file hash — the file hash can never reproduce (NVD stamps the
    response envelope with the fetch time), the record hash can.
    """
    canonical = json.dumps(record, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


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


def osv_lookup(vuln_id: str) -> dict:
    """One OSV record by advisory id; returns the parsed record + raw sha.

    Uses GET /v1/vulns/{id}, not POST /v1/query: the query endpoint
    answered {"code":3,"message":"invalid query"} (HTTP 400) for a
    vuln_id body on 2026-12-07, while the GET endpoint returns the
    full record. Both were tested live the same minute.
    """
    raw_path = RAW_DIR / f"osv-{vuln_id}.json"
    existing = _existing_raw(raw_path)
    if existing is None:
        url = f"https://api.osv.dev/v1/vulns/{vuln_id}"
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=15) as handle:
            if handle.status != 200:
                raise RuntimeError(f"OSV returned HTTP {handle.status} for {vuln_id}")
            raw = handle.read(5 * 1024 * 1024 + 1)
        if len(raw) > 5 * 1024 * 1024:
            raise RuntimeError(f"OSV response for {vuln_id} over the size cap")
        raw_path.write_bytes(raw)
        fetched_at = _now()
    else:
        raw, fetched_at = existing
    data = json.loads(raw.decode("utf-8"))
    if "id" not in data:
        raise RuntimeError(f"OSV has no record for {vuln_id}: {str(data)[:200]}")
    return {
        "vuln_id": vuln_id,
        "id": data["id"],
        "aliases": data.get("aliases", []),
        "summary": data.get("summary", ""),
        "severity": data.get("severity", []),
        "affected": data.get("affected", []),
        "references": data.get("references", []),
        "published": data.get("published"),
        "modified": data.get("modified"),
        "bytes": len(raw),
        "sha256": _sha256(raw),
        "fetched_at": fetched_at,
        "license": "Per OSV source table — GHSA (GitHub Advisory Database) CC BY 4.0; "
                   "PyPI Advisory Database CC BY 4.0. Each record remains under its "
                   "source database's licence; no single OSV licence exists.",
        "license_url": "https://google.github.io/osv.dev/data/",
    }


def nvd_lookup(cve_id: str) -> dict:
    """One NVD record by CVE id; raw bytes saved, P6 validator applied."""
    raw_path = RAW_DIR / f"nvd-{cve_id}.json"
    existing = _existing_raw(raw_path)
    if existing is None:
        url = f"{cve_records.NVD_URL}?cveId={cve_id}"
        raw = fetch_bytes(url, timeout=30, max_bytes=cve_records.MAX_BYTES)
        raw_path.write_bytes(raw)
        fetched_at = _now()
    else:
        raw, fetched_at = existing
    data = json.loads(raw.decode("utf-8"))
    vulnerabilities = data.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        raise RuntimeError(f"NVD has no record for {cve_id}")
    record = cve_records.validate_nvd_record(vulnerabilities[0].get("cve", {}), cve_id)
    record.update({
        "source": "NVD API 2.0",
        "fetched_at": fetched_at,
        "bytes": len(raw),
        "sha256": _sha256(raw),
        "record_sha256": _record_sha256(vulnerabilities[0]["cve"]),
        "license": "US Government work, public domain (17 U.S.C. §105). "
                   "NVD API terms ask to display: 'This product uses the NVD API "
                   "but is not endorsed or certified by the NVD.'",
        "license_url": "https://www.nist.gov/open/license",
    })
    return record


def cve_org_lookup(cve_id: str) -> dict:
    """One CVE.org record by CVE id; raw bytes saved, P6 validator applied."""
    raw_path = RAW_DIR / f"cveorg-{cve_id}.json"
    existing = _existing_raw(raw_path)
    if existing is None:
        url = cve_records.CVE_ORG_URL.format(cve_id=cve_id)
        raw = fetch_bytes(url, timeout=15, max_bytes=cve_records.MAX_BYTES)
        raw_path.write_bytes(raw)
        fetched_at = _now()
    else:
        raw, fetched_at = existing
    data = json.loads(raw.decode("utf-8"))
    record = cve_records.validate_cve_org_record(data, cve_id)
    record.update({
        "fetched_at": fetched_at,
        "bytes": len(raw),
        "sha256": _sha256(raw),
        "license": "CVE Program Terms of Use: perpetual, worldwide, irrevocable licence "
                   "to reproduce, prepare derivative works of, sublicense and distribute "
                   "CVE content, provided every copy reproduces MITRE's copyright "
                   "designation and the licence itself.",
        "license_url": "https://www.cve.org/Legal/TermsOfUse",
    })
    return record


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    osv_records = {}
    for vuln_id in P7_ADVISORIES:
        try:
            osv_records[vuln_id] = osv_lookup(vuln_id)
        except Exception as exc:  # noqa: BLE001
            print(f"acquire_records: OSV {vuln_id} FAILED: {exc}", file=sys.stderr)
            return 1
        print(f"acquire_records: OSV {vuln_id} OK — {osv_records[vuln_id]['bytes']} bytes, "
              f"aliases {osv_records[vuln_id]['aliases']}")
    _write_json(RAW_DIR / "osv-p7-summary.json", osv_records)

    cve_ids = sorted({alias for rec in osv_records.values()
                      for alias in rec["aliases"] if alias.startswith("CVE-")})
    if not cve_ids:
        print("acquire_records: no CVE aliases behind the P7 advisories — stopping "
              "before NVD/CVE.org (nothing to look up)", file=sys.stderr)
        return 1
    print(f"acquire_records: CVE ids behind the P7 advisories: {cve_ids}")

    nvd_records = {}
    cveorg_records = {}
    for i, cve_id in enumerate(cve_ids):
        if i:
            time.sleep(7)  # NVD unauthenticated limit: 5 requests / 30 s
        try:
            nvd_records[cve_id] = nvd_lookup(cve_id)
        except Exception as exc:  # noqa: BLE001
            print(f"acquire_records: NVD {cve_id} FAILED: {exc}", file=sys.stderr)
            return 1
        print(f"acquire_records: NVD {cve_id} OK — {nvd_records[cve_id]['bytes']} bytes, "
              f"CVSS {nvd_records[cve_id]['cvss']}")
        try:
            cveorg_records[cve_id] = cve_org_lookup(cve_id)
        except Exception as exc:  # noqa: BLE001
            print(f"acquire_records: CVE.org {cve_id} FAILED: {exc}", file=sys.stderr)
            return 1
        print(f"acquire_records: CVE.org {cve_id} OK — {cveorg_records[cve_id]['bytes']} bytes, "
              f"state {cveorg_records[cve_id]['state']}")
    _write_json(RAW_DIR / "nvd-p7-summary.json", nvd_records)
    _write_json(RAW_DIR / "cveorg-p7-summary.json", cveorg_records)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
