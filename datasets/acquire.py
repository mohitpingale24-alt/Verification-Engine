"""CSX-SRB dataset acquisition — Alpha (dataset worker), 2026-12-07.

Downloads the freely acquirable sources with the P6 fetchers (reused, not
duplicated), saves the RAW bytes under raw/, validates each file with the
P6 validators, and writes a JSON summary per source. Nothing here writes
to the app, the app DB, or the Mac. Standard library only.

Sources acquired in this script: KEV, EPSS bulk, ATT&CK Enterprise bundle.
OSV/NVD per-record fetches and Topology Zoo named files are separate steps
(see notes/acquisition-log.md) because they depend on the OSV lookups.

Usage: python3 acquire.py   (run from this work dir)
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

P6_DIR = Path.home() / "workspace/v4-work/p6-threat-intel"
WORK_DIR = Path(__file__).resolve().parent
RAW_DIR = WORK_DIR / "raw"

sys.path.insert(0, str(P6_DIR))

from threat_intel import attack, kev  # noqa: E402
from threat_intel.core import decompress_capped, fetch_bytes  # noqa: E402
import fetch_epss  # noqa: E402  (P6 prototype fetcher, same dir)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def acquire_kev() -> dict:
    # KEV timeout 60 s (not P6's 15 s): measured 2026-12-07 ~17:40 IST,
    # curl took 19.7 s for a 200 on this URL while urllib's 15 s bound
    # timed out after 3 attempts. Attempts stay 3, byte cap stays 5 MB;
    # the bound is still hard and fail-closed, only matched to the
    # measured latency. Recorded here so a later reader can re-measure.
    raw = fetch_bytes(kev.KEV_URL, timeout=60, max_bytes=kev.MAX_BYTES)
    data = json.loads(raw.decode("utf-8"))
    parsed = kev.validate_catalog(data)
    (RAW_DIR / "kev.json").write_bytes(raw)
    summary = {
        "source": "CISA KEV",
        "url": kev.KEV_URL,
        "fetched_at": _now(),
        "catalog_version": parsed["catalog_version"],
        "date_released": parsed["date_released"],
        "count": parsed["count"],
        "bytes": len(raw),
        "sha256": _sha256(raw),
        "license": "CC0 1.0",
        "license_url": "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
        "attribution": "Credit CISA (not required by CC0, done anyway). No CISA logo or DHS seal; no implied endorsement.",
    }
    _write_json(RAW_DIR / "kev-summary.json", summary)
    return summary


def acquire_epss() -> dict:
    raw = fetch_epss.fetch_bytes()
    text = decompress_capped(raw, max_bytes=fetch_epss.MAX_DECOMPRESSED_BYTES).decode()
    parsed = fetch_epss.validate(text)
    (RAW_DIR / "epss_scores-current.csv.gz").write_bytes(raw)
    summary = {
        "source": "FIRST EPSS bulk scores",
        "url": fetch_epss.EPSS_URL,
        "fetched_at": _now(),
        "model_version": parsed["model_version"],
        "score_date": parsed["score_date"],
        "rows": parsed["rows"],
        "gz_bytes": len(raw),
        "sha256": _sha256(raw),
        "license": "FIRST EPSS Usage Agreement (scores granted freely to the public; attribution requested)",
        "license_url": "https://www.first.org/epss/#Usage-Agreement",
        "attribution": "See EPSS at https://www.first.org/epss",
        "note": "EPSS is a model probability, not an exploitation observation and not a risk score. "
                "The full decompressed CSV is NOT stored here; the gz file is the artifact and "
                "adapters read it on demand.",
    }
    _write_json(RAW_DIR / "epss-summary.json", summary)
    return summary


def acquire_attack() -> dict:
    raw = fetch_bytes(attack.ATTACK_URL, timeout=attack.TIMEOUT_SECONDS,
                      max_bytes=attack.MAX_BYTES)
    parsed = attack.parse_bundle(raw)
    (RAW_DIR / "enterprise-attack.json").write_bytes(raw)
    summary = {
        "source": "MITRE ATT&CK Enterprise",
        "url": attack.ATTACK_URL,
        "fetched_at": _now(),
        "spec_version": parsed["spec_version"],
        "bundle_id": parsed["bundle_id"],
        "objects": parsed["objects"],
        "by_type": parsed["by_type"],
        "revoked_excluded": parsed["revoked_excluded"],
        "deprecated_excluded": parsed["deprecated_excluded"],
        "techniques_indexed": len(parsed["techniques"]),
        "bytes": len(raw),
        "sha256": _sha256(raw),
        "license": "MITRE ATT&CK Terms of Use (non-exclusive, royalty-free, research/development/commercial; reproduce MITRE copyright designation + license in each copy)",
        "license_url": "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
        "attribution": "© <year> The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. First reference must read 'MITRE ATT&CK®'. Never use ATT&CK in a product/company name; nothing may imply MITRE endorsement.",
        "note": "ATT&CK describes adversary behaviour, not vulnerabilities. It does NOT attribute to CVEs: techniques carry no CVE ids. No CVE lookup, no name matching.",
    }
    _write_json(RAW_DIR / "attack-summary.json", summary)
    return summary


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for name, fn in (("KEV", acquire_kev), ("EPSS", acquire_epss), ("ATT&CK", acquire_attack)):
        try:
            summary = fn()
        except Exception as exc:  # noqa: BLE001 - report and stop; a failed fetch is unknown, never partial
            print(f"acquire: {name} FAILED: {exc}", file=sys.stderr)
            return 1
        print(f"acquire: {name} OK — {summary['bytes'] if 'bytes' in summary else summary.get('gz_bytes')} bytes, "
              f"sha256 {summary['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
