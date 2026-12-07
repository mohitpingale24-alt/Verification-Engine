"""Reproducible run manifests for CSX-SRB benchmark runs (Beta).

One manifest per benchmark run: exactly what that run depended on,
by content hash, plus the conditions it was made under. A plain
dict -- no database row, no app import -- so it can be built,
checked, and recorded anywhere a run is computed. The manifest
itself is always recomputed from the current inputs at check time,
never trusted from storage (P8 design section 3, adopted verbatim).

Dependency ids follow the P8 scheme, extended with benchmark kinds:
    file:<backend-relative path>
    dataset:<source>:<version>
    reference:<scope>          (42 / 33 / a project-specific family)
    model:<id>                 (a generated case family + seed)
    graph:<id>                 (a generated graph fixture + size)
    manifest:<manifest_id>     (an Alpha per-dataset manifest)

State machine (P8 design section 4, unchanged): a manifest is
"current" only while every dependency hash still matches; a changed
hash or a deleted dependency makes it "stale"; a dependency that
cannot be checked at all (unreadable, or a malformed manifest)
makes it "unknown".

The manifest never pins itself: its own hash is recorded
externally (in SHA256SUMS next to the run output).
"""

import hashlib
import json

INPUT_CLASSES = (
    "real_public_dataset",
    "local_collection",
    "lab_observation",
    "generated_model",
    "reference_verdict",
)

# A dependency hash that is known to be deleted, as opposed to
# merely unreadable. check_run_manifest treats it as stale.
DELETED = "deleted"


def canonical_sha256(value) -> str:
    """Canonical hash of any JSON value (same rule as the evidence
    reviewer and P8: sorted keys, compact separators)."""
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def file_sha256(path) -> str:
    """SHA-256 of a file's bytes as read (the hash rule: hash the
    bytes the run used, never a hash copied from feed metadata)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def dependency_id(kind: str, identifier: str) -> str:
    """Build a dependency id, e.g. dependency_id("file",
    "backend/app/exposure.py") -> "file:backend/app/exposure.py"."""
    if not kind or ":" in kind or not identifier:
        raise ValueError(f"Invalid dependency id parts: {kind!r}, {identifier!r}")
    return f"{kind}:{identifier}"


def build_run_manifest(*, run_id, runner, runner_sha256, environment,
                       frozen_tree, inputs, reference_outputs,
                       dataset="CSX-SRB", base_runner_sha256=None,
                       created_at=None, implementation=None) -> dict:
    """Build a run manifest.

    inputs: {dep_id: {"sha256": <hex>, "kind": <str>,
    "input_class": <one of INPUT_CLASSES>, ...}} -- one entry per
    input, keyed by its dependency id. Every entry must carry a
    sha256 and a valid input_class; extra per-input facts (licence,
    fetched_at, source_version, sizes) ride along as plain JSON.
    reference_outputs: {dep_id: {"sha256": <hex>, ...}} -- the
    reference-driver JSONs the run consumed, pinned by hash.
    implementation: {path: sha256} -- the modules under test
    (neither dataset inputs nor reference verdicts; pinned here
    so a changed implementation makes the run stale). A value
    must be a 64-hex hash.
    frozen_tree: {"commit", "migration_head", "graph_schema",
    "engine_fingerprint", "extended_fingerprint",
    "app_fingerprint"} -- any value may be None (unnamed), but an
    unnamed tree means the run is not a measurement (P10 section 5.2).
    """
    if not run_id:
        raise ValueError("Run manifest needs a run_id")
    if not runner or not runner_sha256:
        raise ValueError("Run manifest needs the runner path and its sha256")
    if not isinstance(environment, dict) or not environment.get("python"):
        raise ValueError("Run manifest needs an environment with at least python")
    if not isinstance(frozen_tree, dict):
        raise ValueError("Run manifest needs a frozen_tree object")
    deps = {}
    for dep_id, facts in dict(inputs).items():
        if not isinstance(facts, dict) or not facts.get("sha256"):
            raise ValueError(f"Input {dep_id!r} carries no sha256")
        if facts.get("input_class") not in INPUT_CLASSES:
            raise ValueError(
                f"Input {dep_id!r} needs a valid input_class, got {facts.get('input_class')!r}")
        deps[dep_id] = dict(facts)
    refs = {}
    for dep_id, facts in dict(reference_outputs).items():
        if not isinstance(facts, dict) or not facts.get("sha256"):
            raise ValueError(f"Reference output {dep_id!r} carries no sha256")
        refs[dep_id] = dict(facts)
    impl = {}
    for path, digest in dict(implementation or {}).items():
        if (not isinstance(digest, str) or len(digest) != 64
                or not all(c in "0123456789abcdef" for c in digest)):
            raise ValueError(f"Implementation entry {path!r} needs a 64-hex sha256")
        impl[path] = digest
    manifest_id = "csx-srb-run-" + canonical_sha256(
        {"run_id": run_id, "runner_sha256": runner_sha256})[:12]
    return {
        "manifest_id": manifest_id,
        "dataset": dataset,
        "run_id": run_id,
        "created_at": created_at,
        "runner": runner,
        "runner_sha256": runner_sha256,
        "base_runner_sha256": base_runner_sha256,
        "environment": dict(environment),
        "frozen_tree": dict(frozen_tree),
        "inputs": deps,
        "reference_outputs": refs,
        "implementation": impl,
        "state": "current",
    }


def validate_run_manifest(manifest) -> None:
    """Raise ValueError on any malformed manifest. A malformed
    manifest is never current -- the checker reports unknown."""
    if not isinstance(manifest, dict):
        raise ValueError("Manifest must be a dict")
    if not manifest.get("manifest_id") or not manifest.get("run_id"):
        raise ValueError("Manifest needs manifest_id and run_id")
    if not manifest.get("runner_sha256"):
        raise ValueError("Manifest needs runner_sha256")
    inputs = manifest.get("inputs")
    if not isinstance(inputs, dict):
        raise ValueError("Manifest inputs must be a dict")
    for dep_id, facts in inputs.items():
        if not isinstance(facts, dict) or not facts.get("sha256"):
            raise ValueError(f"Input {dep_id!r} carries no sha256")
        if facts.get("input_class") not in INPUT_CLASSES:
            raise ValueError(
                f"Input {dep_id!r} needs a valid input_class, got {facts.get('input_class')!r}")
    refs = manifest.get("reference_outputs")
    if not isinstance(refs, dict):
        raise ValueError("Manifest reference_outputs must be a dict")
    for dep_id, facts in refs.items():
        if not isinstance(facts, dict) or not facts.get("sha256"):
            raise ValueError(f"Reference output {dep_id!r} carries no sha256")
    impl = manifest.get("implementation", {})
    if not isinstance(impl, dict):
        raise ValueError("Manifest implementation must be a dict")
    for path, digest in impl.items():
        if (not isinstance(digest, str) or len(digest) != 64
                or not all(c in "0123456789abcdef" for c in digest)):
            raise ValueError(f"Implementation entry {path!r} needs a 64-hex sha256")


def check_run_manifest(manifest, current_hashes) -> dict:
    """Check a run manifest against the current input hashes.

    current_hashes: {dep_id: sha256 | "deleted" | None} -- None
    means the input could not be read at all (unknown, not a known
    deletion). Checks inputs and reference outputs together.
    Returns {"state": ..., "changed": [...], "deleted": [...],
    "unreadable": [...]}.
    """
    try:
        validate_run_manifest(manifest)
    except ValueError:
        listed = []
        if isinstance(manifest, dict):
            listed = sorted(manifest.get("inputs", {}).keys()) + sorted(
                manifest.get("reference_outputs", {}).keys()) + sorted(
                manifest.get("implementation", {}).keys())
        return {"state": "unknown", "changed": [], "deleted": [],
                "unreadable": sorted(listed)}
    changed, deleted, unreadable = [], [], []
    for section in ("inputs", "reference_outputs"):
        for dep_id, facts in manifest[section].items():
            current = current_hashes.get(dep_id)
            if current is None:
                unreadable.append(dep_id)
            elif current == DELETED:
                deleted.append(dep_id)
            elif current != facts["sha256"]:
                changed.append(dep_id)
    for path, digest in manifest.get("implementation", {}).items():
        current = current_hashes.get(path)
        if current is None:
            unreadable.append(path)
        elif current == DELETED:
            deleted.append(path)
        elif current != digest:
            changed.append(path)
    if unreadable:
        state = "unknown"
    elif changed or deleted:
        state = "stale"
    else:
        state = "current"
    return {"state": state, "changed": sorted(changed),
            "deleted": sorted(deleted), "unreadable": sorted(unreadable)}


def manifest_input_classes(manifest) -> dict:
    """Count the manifest's inputs per input class (for the report:
    what kinds of evidence this run rests on)."""
    validate_run_manifest(manifest)
    counts = {kind: 0 for kind in INPUT_CLASSES}
    for facts in manifest["inputs"].values():
        counts[facts["input_class"]] += 1
    return counts
