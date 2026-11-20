"""Source fingerprints for reproducible local verification reports."""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def source_manifest(extra_paths=()):
    paths = list((ROOT / "backend/app/engine").glob("*.py"))
    paths.extend(ROOT / path for path in extra_paths)
    manifest = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest()
                for path in sorted(set(paths))}
    combined = sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"files": manifest, "combined_sha256": combined}
