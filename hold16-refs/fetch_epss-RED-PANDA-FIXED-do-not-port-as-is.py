"""EPSS prototype fetcher — CloudSentinel-X 4.0, P6 threat intelligence.

Standalone, standard library only. Fetches the FIRST EPSS bulk score file
(https://epss.cyentia.com/epss_scores-current.csv.gz), validates its schema,
and prints a JSON summary. A `--cve CVE-...` lookup prints that CVE's EPSS
score and percentile from the fetched file.

What EPSS is: a probability (0-1) from FIRST's model that a CVE is exploited
in the wild in the next 30 days. It is a model output, not an exploitation
observation and not a risk score. This script reports the model's numbers
verbatim with the model version and score date; it never combines them into
a risk score and never claims a CVE "will" or "will not" be exploited.

Failure behaviour (matches the OSV conventions in
backend/app/data_collection/sbom.py): 15 s timeout, at most 3 attempts with
backoff, hard byte caps. Any failure — network, timeout, oversize, schema —
exits non-zero with the error on stderr and no summary. A failed fetch is
"unknown", never a stale score presented as current.

Usage:
    python3 fetch_epss.py [--out summary.json] [--cve CVE-2021-44228]
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# The redirect policy and the decompression cap live in one place,
# threat_intel.core — this script does not duplicate them. When run
# standalone, the script's own directory is sys.path[0] and contains
# the threat_intel package; when imported by acquire.py, the P6 dir
# is already on sys.path. Either way this import works with no
# sys.path change here.
from threat_intel.core import (FetchError, SchemaError,
                               build_restricted_opener, decompress_capped)

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
USER_AGENT = "CloudSentinel-X/4.0 P6-prototype"
TIMEOUT_SECONDS = 15
MAX_ATTEMPTS = 3
BACKOFF_SECONDS = (2, 4)
MAX_GZ_BYTES = 10 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024
MIN_ROWS = 100_000
MAX_ROWS = 1_000_000

_MODEL_RE = re.compile(r"^#model_version:(?P<version>[^,]+),score_date:(?P<date>\S+)$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _fail(message: str) -> "SystemExit":
    print(f"fetch_epss: FAILED: {message}", file=sys.stderr)
    return SystemExit(1)


# Redirect decisions from the shared policy go to stderr in this
# script's format (the script has no logger of its own). Only the
# redirect lines are re-emitted; nothing else from the core logger.
_redirect_handler = logging.StreamHandler(sys.stderr)
_redirect_handler.setFormatter(logging.Formatter("fetch_epss: %(message)s"))
_redirect_handler.addFilter(
    lambda record: record.getMessage().startswith("redirect "))
_core_logger = logging.getLogger("threat_intel.core")
_core_logger.addHandler(_redirect_handler)
_core_logger.setLevel(logging.INFO)


def fetch_bytes() -> bytes:
    """GET the EPSS bulk file inside the attempt/timeout/size bounds."""
    last_error: Exception | None = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            request = urllib.request.Request(EPSS_URL, headers={"User-Agent": USER_AGENT})
            with build_restricted_opener().open(request, timeout=TIMEOUT_SECONDS) as handle:
                if handle.status != 200:
                    raise ConnectionError(f"EPSS returned HTTP {handle.status}")
                raw = handle.read(MAX_GZ_BYTES + 1)
            if len(raw) > MAX_GZ_BYTES:
                raise ValueError(f"EPSS file over the {MAX_GZ_BYTES}-byte cap")
            if not raw:
                raise ValueError("EPSS returned an empty body")
            return raw
        except FetchError as exc:
            # A refused redirect is not transient: fail at once, no retry.
            raise _fail(str(exc))
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as exc:
            last_error = exc
            if attempt < MAX_ATTEMPTS:
                time.sleep(BACKOFF_SECONDS[attempt - 1])
    raise _fail(f"after {MAX_ATTEMPTS} attempts: {last_error}")


def validate(text: str) -> dict:
    """Validate the decompressed CSV schema; return the parsed summary data."""
    if len(text.encode()) > MAX_DECOMPRESSED_BYTES:
        raise _fail("decompressed EPSS file over the size cap")
    lines = text.splitlines()
    if len(lines) < MIN_ROWS + 2:
        raise _fail(f"only {len(lines)} lines; expected at least {MIN_ROWS + 2}")
    if len(lines) > MAX_ROWS + 2:
        raise _fail(f"{len(lines)} lines; over the {MAX_ROWS}-row cap")
    model = _MODEL_RE.match(lines[0])
    if not model:
        raise _fail(f"model header does not match '#model_version:<v>,score_date:<ts>': {lines[0][:120]!r}")
    if lines[1] != "cve,epss,percentile":
        raise _fail(f"column header is not 'cve,epss,percentile': {lines[1][:120]!r}")
    scores: dict[str, dict[str, float]] = {}
    for number, line in enumerate(lines[2:], start=3):
        parts = line.split(",")
        if len(parts) != 3:
            raise _fail(f"line {number}: expected 3 fields, got {len(parts)}")
        cve_id, epss_raw, percentile_raw = parts
        if not _CVE_RE.match(cve_id):
            raise _fail(f"line {number}: bad CVE id {cve_id!r}")
        try:
            epss = float(epss_raw)
            percentile = float(percentile_raw)
        except ValueError:
            raise _fail(f"line {number}: non-numeric score for {cve_id}")
        if not (0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0):
            raise _fail(f"line {number}: score out of [0, 1] for {cve_id}")
        scores[cve_id] = {"epss": epss, "percentile": percentile}
    return {
        "model_version": model.group("version"),
        "score_date": model.group("date"),
        "rows": len(scores),
        "scores": scores,
    }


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
            print(f"fetch_epss: unknown argument {argv[i]!r}", file=sys.stderr)
            return 2
    if lookup is not None and not _CVE_RE.match(lookup):
        print(f"fetch_epss: bad CVE id {lookup!r}", file=sys.stderr)
        return 2
    fetched_at = datetime.now(timezone.utc).isoformat()
    raw = fetch_bytes()
    try:
        text = decompress_capped(raw, max_bytes=MAX_DECOMPRESSED_BYTES).decode()
    except SchemaError:
        # The cap error keeps the script's existing failure text.
        raise _fail("decompressed EPSS file over the size cap")
    except (OSError, EOFError, UnicodeDecodeError) as exc:
        raise _fail(f"cannot decompress EPSS file: {exc}")
    parsed = validate(text)
    summary = {
        "source": "FIRST EPSS bulk scores",
        "url": EPSS_URL,
        "fetched_at": fetched_at,
        "model_version": parsed["model_version"],
        "score_date": parsed["score_date"],
        "rows": parsed["rows"],
        "gz_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    if lookup is not None:
        entry = parsed["scores"].get(lookup)
        if entry is None:
            print(f"fetch_epss: {lookup} has no EPSS score in this file "
                  f"(model {parsed['model_version']}, score date {parsed['score_date']})",
                  file=sys.stderr)
            return 1
        summary["lookup"] = {"cve": lookup, **entry}
    text_out = json.dumps(summary, indent=2)
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(text_out + "\n")
    print(text_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
