"""FIRST EPSS — bulk scores file + per-CVE API.

EPSS is a model probability (0-1) that a CVE is exploited in the wild in
the next 30 days. It is a model output, not an exploitation observation
and not a risk score. This module reports the model's numbers verbatim
with the model version and score date; it never combines them into a
risk score. Standard library only.
"""

from __future__ import annotations

import gzip
from io import BytesIO
import re

from .core import (FetchError, SchemaError, fetch_bytes, fetch_json,
                   fetched_now, sha256_hex)

EPSS_BULK_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
MAX_GZ_BYTES = 10 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 50 * 1024 * 1024
MIN_ROWS = 100_000
MAX_ROWS = 1_000_000

_MODEL_RE = re.compile(r"^#model_version:(?P<version>[^,]+),score_date:(?P<date>\S+)$")
_CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}")


def validate_bulk(text: str, *, min_rows: int = MIN_ROWS,
                  max_rows: int = MAX_ROWS) -> dict:
    """Validate a decompressed EPSS CSV; return model info + score table.

    Raises SchemaError on any violation: bad model header, wrong column
    header, a malformed CVE id, a non-numeric or out-of-[0,1] score, or
    a row count outside the sanity window. A truncated file is never
    presented as a complete score set.
    """
    if len(text.encode("utf-8")) > MAX_DECOMPRESSED_BYTES:
        raise SchemaError("EPSS file over the decompressed size cap")
    lines = text.splitlines()
    if len(lines) < min_rows + 2:
        raise SchemaError(f"EPSS file has only {len(lines)} lines; expected at least {min_rows + 2}")
    if len(lines) > max_rows + 2:
        raise SchemaError(f"EPSS file has {len(lines)} lines; over the {max_rows}-row cap")
    model = _MODEL_RE.match(lines[0])
    if not model:
        raise SchemaError(f"EPSS model header does not match '#model_version:<v>,score_date:<ts>': {lines[0][:120]!r}")
    if lines[1] != "cve,epss,percentile":
        raise SchemaError(f"EPSS column header is not 'cve,epss,percentile': {lines[1][:120]!r}")
    scores: dict[str, dict[str, float]] = {}
    for number, line in enumerate(lines[2:], start=3):
        parts = line.split(",")
        if len(parts) != 3:
            raise SchemaError(f"EPSS line {number}: expected 3 fields, got {len(parts)}")
        cve_id, epss_raw, percentile_raw = parts
        if not _CVE_RE.fullmatch(cve_id):
            raise SchemaError(f"EPSS line {number}: bad CVE id {cve_id!r}")
        try:
            epss = float(epss_raw)
            percentile = float(percentile_raw)
        except ValueError:
            raise SchemaError(f"EPSS line {number}: non-numeric score for {cve_id}") from None
        if not (0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0):
            raise SchemaError(f"EPSS line {number}: score out of [0, 1] for {cve_id}")
        scores[cve_id] = {"epss": epss, "percentile": percentile}
    return {
        "model_version": model.group("version"),
        "score_date": model.group("date"),
        "rows": len(scores),
        "scores": scores,
    }


def fetch_bulk() -> dict:
    """Download, decompress and validate the EPSS bulk file."""
    raw = fetch_bytes(EPSS_BULK_URL, max_bytes=MAX_GZ_BYTES)
    try:
        with gzip.GzipFile(fileobj=BytesIO(raw)) as zipped:
            body = zipped.read(MAX_DECOMPRESSED_BYTES + 1)
        if len(body) > MAX_DECOMPRESSED_BYTES:
            raise SchemaError("EPSS file over the decompressed size cap")
        text = body.decode("utf-8")
    except (OSError, EOFError, UnicodeDecodeError) as exc:
        raise SchemaError(f"cannot decompress EPSS file: {exc}") from exc
    parsed = validate_bulk(text)
    return {
        "source": "FIRST EPSS bulk scores",
        "url": EPSS_BULK_URL,
        "fetched_at": fetched_now(),
        "model_version": parsed["model_version"],
        "score_date": parsed["score_date"],
        "rows": parsed["rows"],
        "gz_bytes": len(raw),
        "sha256": sha256_hex(raw),
        "scores": parsed["scores"],
    }


def fetch_one(cve_id: str) -> dict | None:
    """Per-CVE lookup via the FIRST EPSS API. None = no score for the CVE.

    The API returns scores as strings; they are parsed to floats and
    range-checked exactly like the bulk rows.
    """
    if not _CVE_RE.fullmatch(cve_id):
        raise ValueError(f"bad CVE id {cve_id!r}")
    data = fetch_json(f"{EPSS_API_URL}?cve={cve_id}")
    if data.get("status") != "OK":
        raise FetchError(f"EPSS API returned status {data.get('status')!r}")
    rows = data.get("data")
    if not isinstance(rows, list):
        raise SchemaError("EPSS API 'data' is not a list")
    if not rows:
        return None
    row = rows[0]
    try:
        epss = float(row["epss"])
        percentile = float(row["percentile"])
    except (KeyError, TypeError, ValueError) as exc:
        raise SchemaError(f"EPSS API row for {cve_id} is malformed: {row!r}") from exc
    if not (0.0 <= epss <= 1.0 and 0.0 <= percentile <= 1.0):
        raise SchemaError(f"EPSS API score out of [0, 1] for {cve_id}")
    return {"cve": cve_id, "epss": epss, "percentile": percentile,
            "date": str(row.get("date", "")), "model": "FIRST EPSS API"}


def cross_check(cve_id: str, bulk: dict) -> dict:
    """Compare the bulk score and the API score for one CVE.

    Returns both values and whether they agree (exact float equality —
    both come from the same model run, so they must match). A
    disagreement is reported, never silently resolved in favour of
    either side.
    """
    bulk_entry = bulk["scores"].get(cve_id)
    api_entry = fetch_one(cve_id)
    if bulk_entry is None and api_entry is None:
        return {"cve": cve_id, "bulk": None, "api": None, "agree": True,
                "note": "no EPSS score for this CVE in either path"}
    if bulk_entry is None or api_entry is None:
        return {"cve": cve_id, "bulk": bulk_entry, "api": api_entry, "agree": False,
                "note": "score present in one path only"}
    agree = (bulk_entry["epss"] == api_entry["epss"]
             and bulk_entry["percentile"] == api_entry["percentile"])
    return {"cve": cve_id, "bulk": bulk_entry, "api": api_entry, "agree": agree,
            "note": "match" if agree else "MISMATCH between bulk file and API"}
