"""Step 2b drift check: compare dev/ against the r4 manifest (273 files).

Reads acceptance/manifest-stab-20261129-r4.md, hashes each listed file
in dev/ and qual-r4/, and reports: identical / changed / missing in dev /
new in dev (present in dev but not in the manifest, restricted to the
manifest's included scope: backend/, frontend/src, frontend/tests,
top-level configs/scripts/artifacts/demo JSONs).
"""
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path.home() / "workspace" / "eri_data_collection"
MANIFEST = ROOT / "acceptance" / "manifest-stab-20261129-r4.md"
DEV = ROOT / "dev"
QUAL = ROOT / "qual-r4"

ROW = re.compile(r"^\| `([^`]+)` \| (\d+) \| `([0-9a-f]{64})` \|$")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    listed = {}
    in_table = False
    for line in MANIFEST.read_text().splitlines():
        if line.startswith("## File manifest"):
            in_table = True
            continue
        if in_table:
            m = ROW.match(line.strip())
            if m:
                listed[m.group(1)] = (int(m.group(2)), m.group(3))
            elif line.startswith("## "):
                break
    print(f"manifest files: {len(listed)}")
    identical, changed, missing = [], [], []
    for rel, (size, digest) in sorted(listed.items()):
        dev_path = DEV / rel
        if not dev_path.exists():
            missing.append(rel)
            continue
        actual = sha256(dev_path)
        if actual == digest and dev_path.stat().st_size == size:
            identical.append(rel)
        else:
            changed.append(rel)
    print(f"identical to r4: {len(identical)}")
    print(f"changed vs r4:   {len(changed)}")
    print(f"missing in dev:  {len(missing)}")
    print("--- CHANGED ---")
    for rel in changed:
        print(rel)
    print("--- MISSING ---")
    for rel in missing:
        print(rel)
    # qual-r4 integrity spot-check: every manifest file still matches qual-r4
    qual_bad = [rel for rel, (size, digest) in listed.items()
                if not (QUAL / rel).exists() or sha256(QUAL / rel) != digest]
    print(f"qual-r4 mismatches: {len(qual_bad)}")
    for rel in qual_bad:
        print("QUAL-BAD", rel)
    # New files in dev within the manifest's included scope.
    scope = ("backend/", "frontend/src/", "frontend/tests/", "scripts/",
             "artifacts/")
    top = ("alembic.ini", "pyproject.toml", "requirements.txt",
           "requirements.lock", "Dockerfile", "compose.yml")
    new_files = []
    for base in (DEV / "backend", DEV / "frontend" / "src",
                 DEV / "frontend" / "tests", DEV / "scripts",
                 DEV / "artifacts"):
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts \
                    and p.suffix != ".pyc" and ".venv" not in p.parts \
                    and "node_modules" not in p.parts \
                    and "dist" not in p.parts:
                rel = str(p.relative_to(DEV))
                if rel not in listed:
                    new_files.append(rel)
    for name in top:
        if (DEV / name).exists() and name not in listed:
            new_files.append(name)
    # demo inventory JSONs at top level
    for p in sorted(DEV.glob("*.json")):
        rel = p.name
        if rel not in listed:
            new_files.append(rel)
    print(f"--- NEW IN DEV ({len(new_files)}) ---")
    for rel in sorted(new_files):
        print(rel)


if __name__ == "__main__":
    main()
