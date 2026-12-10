"""Normalize MITRE ATT&CK techniques — CSX-SRB dataset adapter (Alpha).

Reads raw/enterprise-attack.json (the STIX 2.0 Enterprise bundle) and
writes one normalized record per indexed technique (706 at the
2026-12-07 fetch; 867 attack-pattern objects in the bundle, the rest
are sub-techniques and patterns without a mitre-attack external id).
Revoked and deprecated objects are excluded, with the counts carried
in the provenance note.

ATT&CK describes adversary behaviour, not vulnerabilities. It does NOT
attribute to CVEs: techniques carry no CVE ids. No CVE lookup, no name
matching — a technique attaches only where a technique id is already
named by a scan, a detection, or a cited reference.

Usage: python3 adapters/normalize_attack.py [--out normalized/attack.jsonl]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import build_record, load_summary, write_jsonl  # noqa: E402

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = WORK_DIR / "raw"
DEFAULT_OUT = WORK_DIR / "normalized" / "attack.jsonl"


def normalize(raw_dir: Path = RAW_DIR) -> list[dict]:
    summary = load_summary(raw_dir, "attack-summary.json")
    bundle = json.loads((raw_dir / "enterprise-attack.json").read_text(encoding="utf-8"))
    if bundle.get("type") != "bundle":
        raise ValueError("ATT&CK top level is not a STIX bundle")
    objects = bundle["objects"]
    if len(objects) != summary["objects"]:
        raise ValueError(
            f"ATT&CK object count {len(objects)} != summary {summary['objects']}")
    source_version = (f"STIX {summary['spec_version']}, {summary['objects']} objects, "
                      f"{summary['revoked_excluded']} revoked + {summary['deprecated_excluded']} deprecated excluded")
    by_stix_id: dict[str, dict] = {}
    techniques: dict[str, dict] = {}
    relationships: list[dict] = []
    for obj in objects:
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        by_stix_id[obj.get("id", "")] = obj
        if obj.get("type") == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    techniques[ref["external_id"]] = obj
        elif obj.get("type") == "relationship":
            relationships.append(obj)
    records = []
    for external_id in sorted(techniques):
        obj = techniques[external_id]
        tactics = sorted({phase.get("phase_name", "")
                          for phase in obj.get("kill_chain_phases", [])
                          if phase.get("kill_chain_name") == "mitre-attack"
                          and phase.get("phase_name")})
        mitigations = sorted({by_stix_id[rel["source_ref"]]["external_references"][0]["external_id"]
                              for rel in relationships
                              if rel.get("relationship_type") == "mitigates"
                              and rel.get("target_ref") == obj.get("id")
                              and rel.get("source_ref") in by_stix_id
                              and by_stix_id[rel["source_ref"]].get("type") == "course-of-action"
                              and by_stix_id[rel["source_ref"]].get("external_references")})
        records.append(build_record(
            kind="technique", record_id=external_id,
            source="mitre-attack", source_version=source_version,
            fetched_at=summary["fetched_at"], sha256=summary["sha256"],
            license_=summary["license"], license_url=summary["license_url"],
            attribution=summary["attribution"],
            data={
                "technique_id": external_id,
                "name": obj.get("name"),
                "tactics": tactics,
                "platforms": obj.get("x_mitre_platforms", []),
                "description": obj.get("description", ""),
                "mitigations": mitigations,
                "stix_id": obj.get("id"),
            }))
    return records


def main(argv: list[str]) -> int:
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else DEFAULT_OUT
    records = normalize()
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, records)
    print(f"normalize_attack: {len(records)} records -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
