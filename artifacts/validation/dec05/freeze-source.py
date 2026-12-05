"""Freeze application inputs and hash every copied file."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

target = Path(sys.argv[1])
output = Path(sys.argv[2])
paths = ('backend', 'frontend', 'scripts', 'docs', 'acceptance', '.env.example', 'README.md',
         'Dockerfile', 'compose.yml', 'requirements.txt', 'requirements.lock', 'alembic.ini',
         'pyproject.toml', 'demo-inventory*.json', 'artifacts/validation/baselines',
         'artifacts/validation/dec05/release-evidence')
names = set(subprocess.check_output(
    ['git', 'ls-files', '-co', '--exclude-standard', '-z', '--', *paths]
).decode().split('\0')) - {''}
hashes = {}
for name in sorted(names):
    source = Path(name)
    assert source.is_file() and not source.is_symlink(), name
    copy = target / source
    copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, copy)
    hashes[name] = hashlib.sha256(copy.read_bytes()).hexdigest()
root_hash = hashlib.sha256(json.dumps(hashes, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
with output.open('x') as file:
    json.dump({'base':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
               'sha256':root_hash, 'files':hashes}, file, indent=2)
    file.write('\n')
print(len(hashes), root_hash)
