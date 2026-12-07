"""MITRE ATT&CK (Enterprise) STIX 2.0 bundle.

ATT&CK describes adversary behaviour, not vulnerabilities. It does NOT
attribute to CVEs: techniques carry no CVE ids, and this module offers
no CVE lookup and no name matching. Enrichment attaches only where a
technique id (T-number) is already named by a scan, a detection, or a
cited reference. Revoked and deprecated objects are excluded at load
time, with the counts recorded so the exclusion is auditable.
Standard library only.
"""

from __future__ import annotations

import json

from .core import SchemaError, fetch_bytes, fetched_now, sha256_hex

ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
MAX_BYTES = 100 * 1024 * 1024
TIMEOUT_SECONDS = 180
MIN_OBJECTS = 20_000


def parse_bundle(raw: bytes, *, min_objects: int = MIN_OBJECTS) -> dict:
    """Parse and index a STIX bundle; return the index + counts.

    Raises SchemaError on a non-JSON body, a non-bundle top level, a
    wrong spec_version, or an object count below the sanity floor.
    Revoked/deprecated objects are counted and excluded from the index.
    """
    try:
        bundle = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise SchemaError(f"ATT&CK bundle is not valid JSON: {exc}") from exc
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise SchemaError("ATT&CK top level is not a STIX bundle")
    if bundle.get("spec_version") not in ("2.0", "2.1"):
        raise SchemaError(f"ATT&CK spec_version {bundle.get('spec_version')!r} not in {{2.0, 2.1}}")
    objects = bundle.get("objects")
    if not isinstance(objects, list) or len(objects) < min_objects:
        raise SchemaError(f"ATT&CK bundle has {len(objects) if isinstance(objects, list) else 'no'} objects; "
                          f"expected at least {min_objects}")
    by_type: dict[str, int] = {}
    techniques: dict[str, dict] = {}   # external_id (T-number) -> object
    by_stix_id: dict[str, dict] = {}
    relationships: list[dict] = []
    revoked = 0
    deprecated = 0
    for obj in objects:
        if not isinstance(obj, dict):
            raise SchemaError("ATT&CK bundle contains a non-object entry")
        obj_type = obj.get("type")
        by_type[obj_type] = by_type.get(obj_type, 0) + 1
        if obj.get("revoked"):
            revoked += 1
            continue
        if obj.get("x_mitre_deprecated"):
            deprecated += 1
            continue
        by_stix_id[obj.get("id", "")] = obj
        if obj_type == "attack-pattern":
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    techniques[ref["external_id"]] = obj
        elif obj_type == "relationship":
            relationships.append(obj)
    return {
        "spec_version": bundle.get("spec_version"),
        "bundle_id": bundle.get("id"),
        "objects": len(objects),
        "by_type": by_type,
        "revoked_excluded": revoked,
        "deprecated_excluded": deprecated,
        "techniques": techniques,
        "by_stix_id": by_stix_id,
        "relationships": relationships,
    }


def fetch_bundle() -> dict:
    """Download and parse the Enterprise ATT&CK bundle (49 MB class)."""
    raw = fetch_bytes(ATTACK_URL, timeout=TIMEOUT_SECONDS, max_bytes=MAX_BYTES)
    parsed = parse_bundle(raw)
    return {
        "source": "MITRE ATT&CK Enterprise",
        "url": ATTACK_URL,
        "fetched_at": fetched_now(),
        "bytes": len(raw),
        "sha256": sha256_hex(raw),
        **parsed,
    }


def technique(index: dict, external_id: str) -> dict | None:
    """One technique by its MITRE id (e.g. 'T1055.011'), or None."""
    return index["techniques"].get(external_id)


def tactics(obj: dict) -> list[str]:
    """Tactic names for a technique, from its kill_chain_phases."""
    return sorted({phase.get("phase_name", "")
                   for phase in obj.get("kill_chain_phases", [])
                   if phase.get("kill_chain_name") == "mitre-attack"
                   and phase.get("phase_name")})


def mitigations(index: dict, technique_stix_id: str) -> list[dict]:
    """Mitigations (course-of-action objects) for a technique STIX id.

    Follows 'mitigates' relationships whose target is the technique.
    Returns the course-of-action objects, not the relationship rows.
    """
    out: list[dict] = []
    for rel in index["relationships"]:
        if (rel.get("relationship_type") == "mitigates"
                and rel.get("target_ref") == technique_stix_id):
            action = index["by_stix_id"].get(rel.get("source_ref", ""))
            if action is not None and action.get("type") == "course-of-action":
                out.append(action)
    return out
