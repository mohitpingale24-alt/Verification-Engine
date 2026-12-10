"""CSX-SRB normalized record — common shape (Alpha, dataset worker).

Every normalized record carries the same provenance, whatever its
source. The `data` field holds the source-specific fields verbatim
where possible; nothing in `data` is ever silently resolved against
another source. When two sources disagree (e.g. NVD severity vs the
stored P7 fixture severity), both values are present in their own
records with their own provenance — the disagreement is visible, never
merged away.

Field names, the input-class enum, and the hash rule follow Beta's
coordination contract (`~/workspace/v4-work/csx-srb-benchmark/
provenance-versioning.md` §2, §6): `input_class` is one of the five
contract classes (`real_public_dataset` here — every record in this
work dir is class 1), `source` is the slug-form origin, `kind` is the
free-form subtype, `sha256` is the SHA-256 of the raw file's bytes as
read (never copied from feed metadata). `license_url` and
`attribution` ride along because the licence rule requires them:
attribution is a licence obligation for CC BY 4.0 and ATT&CK, so it
is carried on the record, not just in the register.

Record shape:
    kind:          kev_entry | epss_score | technique | advisory |
                   cve_record | topology
    id:            stable id (CVE id, advisory id, T-number, network name)
    source:        slug origin (cisa-kev, first-epss, mitre-attack, osv,
                   nvd, cve-org, internet-topology-zoo)
    source_version: version string of the source file (catalog version,
                    model version + score date, bundle object count, ...)
    fetched_at:    ISO timestamp of the raw download
    sha256:        SHA-256 of the RAW file the record came from
    license:       licence/terms string for this record's source
    license_url:   where the terms were read
    attribution:   the attribution string to carry with the record
    input_class:   always "real_public_dataset" in this work dir
    data:          source-specific fields (verbatim where possible)

Standard library only. No network access: adapters read raw/ files.
"""

from __future__ import annotations

import json
from pathlib import Path

INPUT_CLASS = "real_public_dataset"

REQUIRED = (
    "kind", "id", "source", "source_version", "fetched_at",
    "sha256", "license", "license_url", "attribution", "input_class",
    "data",
)


def build_record(*, kind: str, record_id: str, source: str,
                 source_version: str, fetched_at: str, sha256: str,
                 license_: str, license_url: str, attribution: str,
                 data: dict) -> dict:
    """Build one normalized record; raises ValueError on a missing field."""
    record = {
        "kind": kind,
        "id": record_id,
        "source": source,
        "source_version": source_version,
        "fetched_at": fetched_at,
        "sha256": sha256,
        "license": license_,
        "license_url": license_url,
        "attribution": attribution,
        "input_class": INPUT_CLASS,
        "data": data,
    }
    for field in REQUIRED:
        if record.get(field) in (None, ""):
            raise ValueError(f"normalized record {record_id!r} lacks {field!r}")
    if not isinstance(data, dict):
        raise ValueError(f"normalized record {record_id!r}: data is not an object")
    return record


def write_jsonl(path: Path, records: list[dict]) -> None:
    """Write records as JSONL (one JSON object per line)."""
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record) + "\n")


def load_summary(raw_dir: Path, name: str) -> dict:
    return json.loads((raw_dir / name).read_text(encoding="utf-8"))
