"""Per-result dependency manifests (P8 design §3).

A manifest names exactly what one verified result depends on, by
content hash. It is a plain dict -- no database row, no app import
-- so it can be built, checked, and recorded anywhere the result
is computed. The record of a manifest is the run row that carries
it (p8_requalification_runs.re_run_output); the manifest itself is
always recomputed from the current inputs at check time, never
trusted from storage.

Dependency ids follow the design's scheme:
    edge:<relationship id>  finding:<finding id>
    inventory:<inventory id>  contract:<contract id>
    file:<backend-relative path>  scan:<sbom_scan id>
    advisory:<advisory id>  record:<collection_run / evidence_review id>

State machine (design §4): a manifest is "current" only while
every dependency hash still matches; a changed hash or a deleted
dependency makes it "stale"; a dependency that cannot be checked
at all (unreadable, not a known deletion) makes it "unknown".
"Withdrawn" is not a checker output -- the requalification
algorithm assigns it when a stale result's evidence is gone and
cannot be re-established.
"""

import hashlib
import json

RECORD_KINDS = (
    "lab_run",
    "exposure_finding",
    "formal_property",
    "policy_certificate",
    "recovery_dependency",
    "analysis_verdict",
    "monitor_verdict",
)

# A dependency hash that is known to be deleted, as opposed to
# merely unreadable. check_manifest treats it as stale (the
# algorithm then decides withdrawn vs requalified on re-run).
DELETED = "deleted"


def canonical_sha256(value) -> str:
    """Canonical hash of any JSON value (same rule as the evidence
    reviewer: sorted keys, compact separators)."""
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def dependency_id(kind: str, identifier: str) -> str:
    """Build a dependency id, e.g. dependency_id("edge", "abc") ->
    "edge:abc"."""
    if not kind or ":" in kind or not identifier:
        raise ValueError(f"Invalid dependency id parts: {kind!r}, {identifier!r}")
    return f"{kind}:{identifier}"


def build_manifest(record: str, record_kind: str, *, dependencies,
                   engine_commit=None, engine_fingerprint=None) -> dict:
    """Build a manifest for one verified result.

    dependencies: {dep_id: {"sha256": <hex>, "kind": <str>, ...}} --
    one entry per dependency, keyed by its dependency id. Every
    entry must carry a sha256; extra per-dependency facts (freshness
    windows, bounds values) ride along as plain JSON.
    """
    if record_kind not in RECORD_KINDS:
        raise ValueError(f"Unknown record_kind: {record_kind!r}")
    if not record:
        raise ValueError("Manifest record id must not be empty")
    deps = {}
    for dep_id, facts in dict(dependencies).items():
        if not isinstance(facts, dict) or not facts.get("sha256"):
            raise ValueError(f"Dependency {dep_id!r} carries no sha256")
        deps[dep_id] = dict(facts)
    return {
        "record": record,
        "record_kind": record_kind,
        "engine_commit": engine_commit,
        "engine_fingerprint": engine_fingerprint,
        "dependencies": deps,
        "state": "current",
    }


def validate_manifest(manifest) -> None:
    """Raise ValueError on any malformed manifest. A malformed
    manifest is never current -- the checker reports unknown."""
    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be a dict")
    if manifest.get("record_kind") not in RECORD_KINDS:
        raise ValueError(f"Unknown record_kind: {manifest.get('record_kind')!r}")
    if not manifest.get("record"):
        raise ValueError("Manifest record id must not be empty")
    deps = manifest.get("dependencies")
    if not isinstance(deps, dict):
        raise ValueError("Manifest dependencies must be a dict")
    for dep_id, facts in deps.items():
        if not isinstance(facts, dict) or not facts.get("sha256"):
            raise ValueError(f"Dependency {dep_id!r} carries no sha256")


def manifest_dependencies(manifest) -> set:
    """The dependency ids of a manifest (for the reverse index)."""
    validate_manifest(manifest)
    return set(manifest["dependencies"])


def check_manifest(manifest, current_hashes) -> dict:
    """Check a manifest against the current dependency hashes.

    current_hashes: {dep_id: sha256 | "deleted" | None} -- None
    means the dependency could not be read at all (unknown, not a
    known deletion). Returns {"state": ..., "changed": [...],
    "deleted": [...], "unreadable": [...]}.
    """
    try:
        validate_manifest(manifest)
    except ValueError:
        return {"state": "unknown", "changed": [], "deleted": [],
                "unreadable": sorted(manifest.get("dependencies", {}).keys())
                if isinstance(manifest, dict) else []}
    changed, deleted, unreadable = [], [], []
    for dep_id, facts in manifest["dependencies"].items():
        current = current_hashes.get(dep_id)
        if current is None:
            unreadable.append(dep_id)
        elif current == DELETED:
            deleted.append(dep_id)
        elif current != facts["sha256"]:
            changed.append(dep_id)
    if unreadable:
        state = "unknown"
    elif changed or deleted:
        state = "stale"
    else:
        state = "current"
    return {"state": state, "changed": sorted(changed),
            "deleted": sorted(deleted), "unreadable": sorted(unreadable)}
