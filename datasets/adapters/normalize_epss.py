"""Normalize FIRST EPSS scores — CSX-SRB dataset adapter (Alpha).

Reads raw/epss_scores-current.csv.gz (the bulk file) streaming, one
row at a time. EPSS is a model probability (0-1) that a CVE is exploited
in the wild in the next 30 days. It is a model output, not an
exploitation observation and not a risk score; the normalized record
says so and carries the model version + score date.

The full file has ~420k rows. By default only the CVEs named on the
command line are normalized (--cve, repeatable) or listed in a file
(--cve-file, one CVE per line). Use --all to normalize the whole file
(expect a ~60 MB JSONL). A lookup of a CVE with no row is "no EPSS
score in this file" — never zero.

Usage:
    python3 adapters/normalize_epss.py --cve CVE-2021-44228 --cve CVE-2020-14343
    python3 adapters/normalize_epss.py --cve-file cves.txt [--out normalized/epss.jsonl]
    python3 adapters/normalize_epss.py --all [--out normalized/epss.jsonl]
"""

from __future__ import annotations

import gzip
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import build_record, load_summary, write_jsonl  # noqa: E402

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = WORK_DIR / "raw"
DEFAULT_OUT = WORK_DIR / "normalized" / "epss.jsonl"

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_MODEL_RE = re.compile(r"^#model_version:(?P<version>[^,]+),score_date:(?P<date>\S+)$")


def _provenance(raw_dir: Path) -> dict:
    summary = load_summary(raw_dir, "epss-summary.json")
    return {
        "source": "first-epss",
        "source_version": (f"model {summary['model_version']}, score_date "
                           f"{summary['score_date']}, {summary['rows']} rows"),
        "fetched_at": summary["fetched_at"],
        "sha256": summary["sha256"],
        "license": summary["license"],
        "license_url": summary["license_url"],
        "attribution": summary["attribution"],
    }


def normalize(*, wanted: set[str] | None, raw_dir: Path = RAW_DIR) -> list[dict]:
    """Stream the gz file; normalize rows whose CVE is in `wanted`, or
    all rows when wanted is None. Returns records in file order."""
    prov = _provenance(raw_dir)
    records: list[dict] = []
    with gzip.open(raw_dir / "epss_scores-current.csv.gz", "rt", encoding="utf-8") as handle:
        header = handle.readline()
        model = _MODEL_RE.match(header.strip())
        if not model:
            raise ValueError(f"EPSS model header does not match: {header[:120]!r}")
        columns = handle.readline().strip()
        if columns != "cve,epss,percentile":
            raise ValueError(f"EPSS column header is not 'cve,epss,percentile': {columns[:120]!r}")
        for line in handle:
            parts = line.strip().split(",")
            if len(parts) != 3:
                raise ValueError(f"EPSS line has {len(parts)} fields, expected 3: {line[:120]!r}")
            cve_id, epss_raw, percentile_raw = parts
            if wanted is not None and cve_id not in wanted:
                continue
            if not _CVE_RE.match(cve_id):
                raise ValueError(f"EPSS bad CVE id {cve_id!r}")
            epss = float(epss_raw)
            percentile = float(percentile_raw)
            if not (0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0):
                raise ValueError(f"EPSS score out of [0, 1] for {cve_id}")
            records.append(build_record(
                kind="epss_score", record_id=cve_id,
                source=prov["source"], source_version=prov["source_version"],
                fetched_at=prov["fetched_at"], sha256=prov["sha256"],
                license_=prov["license"], license_url=prov["license_url"],
                attribution=prov["attribution"],
                data={
                    "cve_id": cve_id,
                    "epss": epss,
                    "percentile": percentile,
                    "model_probability_note": "EPSS is a model probability that the CVE is exploited in the wild in the next 30 days. It is not an exploitation observation and not a risk score.",
                }))
    return records


def main(argv: list[str]) -> int:
    wanted: set[str] | None = set()
    out = DEFAULT_OUT
    i = 0
    while i < len(argv):
        if argv[i] == "--cve" and i + 1 < len(argv):
            wanted.add(argv[i + 1])
            i += 2
        elif argv[i] == "--cve-file" and i + 1 < len(argv):
            wanted.update(line.strip() for line in
                          Path(argv[i + 1]).read_text(encoding="utf-8").splitlines()
                          if line.strip())
            i += 2
        elif argv[i] == "--all":
            wanted = None
            i += 1
        elif argv[i] == "--out" and i + 1 < len(argv):
            out = Path(argv[i + 1])
            i += 2
        else:
            print(f"normalize_epss: unknown argument {argv[i]!r}", file=sys.stderr)
            return 2
    if wanted is not None:
        for cve_id in sorted(wanted):
            if not _CVE_RE.match(cve_id):
                print(f"normalize_epss: bad CVE id {cve_id!r}", file=sys.stderr)
                return 2
    records = normalize(wanted=wanted)
    if wanted is not None:
        found = {r["id"] for r in records}
        for cve_id in sorted(wanted - found):
            print(f"normalize_epss: {cve_id} has no EPSS score in this file "
                  f"(no score, not zero)", file=sys.stderr)
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, records)
    print(f"normalize_epss: {len(records)} records -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
