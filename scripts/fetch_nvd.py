"""NVD prototype fetcher — CloudSentinel-X 4.0, P6 threat intelligence.

Standalone, standard library only. Fetches one public CVE record from
the NVD API 2.0, validates its schema, and prints a JSON summary.

NVD is the enriched record (CVSS, CWE, CPE applicability). Where OSV
already supplies severity, the NVD record is corroboration, not a
replacement. Unauthenticated rate limit: 5 requests / 30 s; a free NVD
API key (50 / 30 s) can be passed with --api-key — it is passed on the
command line for this prototype only and is never written to a file.

Failure behaviour (OSV conventions in
backend/app/data_collection/sbom.py, except the timeout): 30 s timeout, at most 3 attempts
with backoff, 5 MB byte cap. Any failure exits non-zero with the error
on stderr and no summary. A 404 is "no record", not an error — the
fetcher reports it as unknown and exits 1.

Usage:
    python3 fetch_nvd.py --cve CVE-2021-44228 [--out summary.json] [--api-key KEY]
"""

from __future__ import annotations

import json
import re
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])

from threat_intel import cve_records  # noqa: E402
from threat_intel.core import FetchError, SchemaError  # noqa: E402


def main(argv: list[str]) -> int:
    out_path: str | None = None
    lookup: str | None = None
    api_key: str | None = None
    i = 0
    while i < len(argv):
        if argv[i] == "--out" and i + 1 < len(argv):
            out_path, i = argv[i + 1], i + 2
        elif argv[i] == "--cve" and i + 1 < len(argv):
            lookup, i = argv[i + 1], i + 2
        elif argv[i] == "--api-key" and i + 1 < len(argv):
            api_key, i = argv[i + 1], i + 2
        else:
            print(f"fetch_nvd: unknown argument {argv[i]!r}", file=sys.stderr)
            return 2
    if lookup is None:
        print("fetch_nvd: --cve CVE-... is required", file=sys.stderr)
        return 2
    if not re.match(r"^CVE-\d{4}-\d{4,7}$", lookup):
        print(f"fetch_nvd: bad CVE id {lookup!r}", file=sys.stderr)
        return 2
    try:
        record = cve_records.nvd_record(lookup, api_key=api_key)
    except (FetchError, SchemaError) as exc:
        print(f"fetch_nvd: FAILED: {exc}", file=sys.stderr)
        return 1
    if record is None:
        print(f"fetch_nvd: {lookup} has no NVD record (unknown, not absent)",
              file=sys.stderr)
        return 1
    summary = {
        "source": "NVD API 2.0",
        "fetched_at": record["fetched_at"],
        "id": record["id"],
        "published": record["published"],
        "last_modified": record["last_modified"],
        "vuln_status": record["vuln_status"],
        "description": record["description"][:300],
        "cvss": record["cvss"],
        "cwes": record["cwes"],
        "cpe_vulnerable_criteria": record["cpe_vulnerable_criteria"][:5],
        "references": len(record["references"]),
    }
    text_out = json.dumps(summary, indent=2)
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(text_out + "\n")
    print(text_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
