"""Normalize NVD + CVE.org records — CSX-SRB dataset adapter (Alpha).

Reads the raw/nvd-*.json and raw/cveorg-*.json records fetched for the
P7 exposure case and writes one normalized record per CVE per source.
NVD and CVE.org are SEPARATE records for the same CVE: NVD carries
CVSS/CWE/CPE enrichment, CVE.org carries the CNA-assigned affected
ranges verbatim with a computability flag. Where they disagree, both
values stand with their own provenance — disagreements are shown,
never silently resolved.

Usage: python3 adapters/normalize_nvd.py [--out normalized/nvd.jsonl]
       python3 adapters/normalize_nvd.py --cveorg [--out normalized/cveorg.jsonl]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import build_record, load_summary, write_jsonl  # noqa: E402

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = WORK_DIR / "raw"
DEFAULT_NVD_OUT = WORK_DIR / "normalized" / "nvd.jsonl"
DEFAULT_CVEORG_OUT = WORK_DIR / "normalized" / "cveorg.jsonl"


def normalize_nvd(raw_dir: Path = RAW_DIR) -> list[dict]:
    summary = load_summary(raw_dir, "nvd-p7-summary.json")
    records = []
    for cve_id, rec in summary.items():
        records.append(build_record(
            kind="cve_record", record_id=cve_id,
            source="nvd",
            source_version=(f"published {rec['published']}, last_modified {rec['last_modified']}, "
                            f"CVSS {(rec['cvss'] or {}).get('family')} base {(rec['cvss'] or {}).get('base_score')}"),
            fetched_at=rec["fetched_at"], sha256=rec["sha256"],
            license_=rec["license"], license_url=rec["license_url"],
            attribution="This product uses the NVD API but is not endorsed or certified by the NVD.",
            data={
                "cve_id": cve_id,
                "vuln_status": rec["vuln_status"],
                "description": rec["description"],
                "cvss": rec["cvss"],
                "cwes": rec["cwes"],
                "cpe_vulnerable_criteria": rec["cpe_vulnerable_criteria"],
                "references": rec["references"],
                "published": rec["published"],
                "last_modified": rec["last_modified"],
            }))
    return records


def normalize_cveorg(raw_dir: Path = RAW_DIR) -> list[dict]:
    summary = load_summary(raw_dir, "cveorg-p7-summary.json")
    records = []
    for cve_id, rec in summary.items():
        records.append(build_record(
            kind="cve_record", record_id=cve_id,
            source="cve-org",
            source_version=(f"state {rec['state']}, assigner {rec['assigner']}, "
                            f"published {rec['date_published']}"),
            fetched_at=rec["fetched_at"], sha256=rec["sha256"],
            license_=rec["license"], license_url=rec["license_url"],
            attribution="CVE® records © The MITRE Corporation, reproduced under the CVE Program Terms of Use.",
            data={
                "cve_id": cve_id,
                "state": rec["state"],
                "assigner": rec["assigner"],
                "title": rec["title"],
                "description": rec["description"],
                "affected": rec["affected"],
                "affected_ranges_computable": rec["affected_ranges_computable"],
                "references": rec["references"],
                "date_published": rec["date_published"],
                "date_updated": rec["date_updated"],
            }))
    return records


def main(argv: list[str]) -> int:
    cveorg = "--cveorg" in argv
    rest = [a for a in argv if a != "--cveorg"]
    out = Path(rest[rest.index("--out") + 1]) if "--out" in rest else (
        DEFAULT_CVEORG_OUT if cveorg else DEFAULT_NVD_OUT)
    records = normalize_cveorg() if cveorg else normalize_nvd()
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, records)
    print(f"normalize_{'cveorg' if cveorg else 'nvd'}: {len(records)} records -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
