"""KEV prototype fetcher — CloudSentinel-X 4.0, P6 threat intelligence.

Standalone, standard library only. Fetches the CISA Known Exploited
Vulnerabilities catalog, validates its schema, and prints a JSON
summary. A `--cve CVE-...` lookup prints that CVE's catalog entry.

Membership means "CISA lists this CVE as known exploited". A CVE with
no entry is "not in the catalog" — never "not exploited".

Failure behaviour (matches the OSV conventions in
backend/app/data_collection/sbom.py): 15 s timeout, at most 3 attempts
with backoff, 5 MB byte cap. Any failure exits non-zero with the error
on stderr and no summary. A failed fetch is "unknown", never a stale
catalog presented as current.

Usage:
    python3 fetch_kev.py [--out summary.json] [--cve CVE-2021-44228]
"""

from __future__ import annotations

import json
import sys

sys.path.insert(0, __file__.rsplit("/", 1)[0])

from threat_intel import kev  # noqa: E402
from threat_intel.core import FetchError, SchemaError  # noqa: E402


def main(argv: list[str]) -> int:
    out_path: str | None = None
    lookup: str | None = None
    i = 0
    while i < len(argv):
        if argv[i] == "--out" and i + 1 < len(argv):
            out_path, i = argv[i + 1], i + 2
        elif argv[i] == "--cve" and i + 1 < len(argv):
            lookup, i = argv[i + 1], i + 2
        else:
            print(f"fetch_kev: unknown argument {argv[i]!r}", file=sys.stderr)
            return 2
    if lookup is not None:
        import re

        if not re.match(r"^CVE-\d{4}-\d{4,7}$", lookup):
            print(f"fetch_kev: bad CVE id {lookup!r}", file=sys.stderr)
            return 2
    try:
        catalog = kev.fetch_catalog()
    except (FetchError, SchemaError) as exc:
        print(f"fetch_kev: FAILED: {exc}", file=sys.stderr)
        return 1
    summary = {
        "source": "CISA KEV",
        "url": kev.KEV_URL,
        "fetched_at": catalog["fetched_at"],
        "catalog_version": catalog["catalog_version"],
        "date_released": catalog["date_released"],
        "count": catalog["count"],
        "bytes": catalog["bytes"],
        "sha256": catalog["sha256"],
    }
    if lookup is not None:
        entry = kev.lookup(catalog, lookup)
        if entry is None:
            print(f"fetch_kev: {lookup} is not in the KEV catalog "
                  f"(catalog {catalog['catalog_version']}, released "
                  f"{catalog['date_released']}) — not in the catalog, "
                  f"not 'not exploited'", file=sys.stderr)
            return 1
        summary["lookup"] = entry
    text_out = json.dumps(summary, indent=2)
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(text_out + "\n")
    print(text_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
