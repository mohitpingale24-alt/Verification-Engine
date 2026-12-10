"""Normalize the CISA KEV catalog — CSX-SRB dataset adapter (Alpha).

Reads raw/kev.json (the catalog) and writes one normalized record per
catalog entry (1,814 at catalog 2026.12.04). KEV membership is a fact
about the catalog ("CISA lists this CVE as known exploited"), never a
measurement of exploitation against our assets. Non-membership is
"not in the catalog" — never "not exploited".

Usage: python3 adapters/normalize_kev.py [--out normalized/kev.jsonl]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import build_record, load_summary, write_jsonl  # noqa: E402

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = WORK_DIR / "raw"
DEFAULT_OUT = WORK_DIR / "normalized" / "kev.jsonl"


def normalize(raw_dir: Path = RAW_DIR) -> list[dict]:
    summary = load_summary(raw_dir, "kev-summary.json")
    catalog = json.loads((raw_dir / "kev.json").read_text(encoding="utf-8"))
    entries = catalog["vulnerabilities"]
    if summary["count"] != len(entries):
        raise ValueError(
            f"KEV count {summary['count']} != len(vulnerabilities) {len(entries)}")
    source_version = (
        f"catalog {summary['catalog_version']}, released "
        f"{summary['date_released']}, {summary['count']} entries")
    records = []
    for entry in entries:
        records.append(build_record(
            kind="kev_entry", record_id=entry["cveID"],
            source="cisa-kev", source_version=source_version,
            fetched_at=summary["fetched_at"], sha256=summary["sha256"],
            license_=summary["license"], license_url=summary["license_url"],
            attribution=summary["attribution"],
            data={
                "cve_id": entry["cveID"],
                "vendor_project": entry["vendorProject"],
                "product": entry["product"],
                "vulnerability_name": entry["vulnerabilityName"],
                "date_added": entry["dateAdded"],
                "due_date": entry["dueDate"],
                "known_ransomware_campaign_use": entry["knownRansomwareCampaignUse"],
                "cwes": entry["cwes"],
                "required_action": entry["requiredAction"],
                "short_description": entry["shortDescription"],
                "notes": entry["notes"],
            }))
    return records


def main(argv: list[str]) -> int:
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else DEFAULT_OUT
    records = normalize()
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, records)
    print(f"normalize_kev: {len(records)} records -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
