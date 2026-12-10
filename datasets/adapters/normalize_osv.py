"""Normalize OSV advisories — CSX-SRB dataset adapter (Alpha).

Reads the raw/osv-*.json records fetched for the P7 exposure case and
writes one normalized record per advisory. Severity and affected ranges
are carried VERBATIM from the OSV record; they are OSV's, not ours.
OSV has no single licence: each record remains under its source
database's licence (GHSA CC BY 4.0; PyPI Advisory Database CC BY 4.0),
carried per record.

The stored P7 fixture's severity (high for the GHSA finding) differs
from live sources and is NOT overwritten here: the benchmark's P7 case
is pinned to the stored graph, and these live records are provenance
for the advisory identity, not replacement severities. See
notes/acquisition-log.md.

Usage: python3 adapters/normalize_osv.py [--out normalized/osv.jsonl]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import build_record, load_summary, write_jsonl  # noqa: E402

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = WORK_DIR / "raw"
DEFAULT_OUT = WORK_DIR / "normalized" / "osv.jsonl"


def normalize(raw_dir: Path = RAW_DIR) -> list[dict]:
    summary = load_summary(raw_dir, "osv-p7-summary.json")
    records = []
    for vuln_id, rec in summary.items():
        raw = json.loads((raw_dir / f"osv-{vuln_id}.json").read_text(encoding="utf-8"))
        if raw.get("id") != vuln_id:
            raise ValueError(f"OSV file id {raw.get('id')!r} != {vuln_id!r}")
        records.append(build_record(
            kind="advisory", record_id=vuln_id,
            source="osv",
            source_version=(f"published {rec['published']}, modified {rec['modified']}, "
                            f"aliases {rec['aliases']}"),
            fetched_at=rec["fetched_at"], sha256=rec["sha256"],
            license_=rec["license"], license_url=rec["license_url"],
            attribution=f"OSV record {vuln_id}; per-source licence carried in the record.",
            data={
                "advisory_id": vuln_id,
                "aliases": rec["aliases"],
                "summary": rec["summary"],
                "severity": rec["severity"],
                "affected": rec["affected"],
                "references": rec["references"],
                "published": rec["published"],
                "modified": rec["modified"],
            }))
    return records


def main(argv: list[str]) -> int:
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else DEFAULT_OUT
    records = normalize()
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, records)
    print(f"normalize_osv: {len(records)} records -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
