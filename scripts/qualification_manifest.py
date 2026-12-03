"""Fingerprint ERI application sources, build inputs and pinned scanner evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ('backend','frontend','scripts','docs','.env.example','README.md','Dockerfile',
          'compose.yml','requirements.txt','requirements.lock','alembic.ini','pyproject.toml',
          'demo-inventory-safe-complete.json','artifacts/validation/candidate-20261130/scans')


def manifest():
    files = subprocess.check_output(['git','ls-files','-co','--exclude-standard','-z','--',*INPUTS],cwd=ROOT)
    digests = {}
    for name in sorted(set(files.decode().split('\0')) - {''}):
        path = ROOT/name
        if path.is_file():
            digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    encoded = json.dumps(digests, sort_keys=True, separators=(',',':')).encode()
    return {'sha256':hashlib.sha256(encoded).hexdigest(), 'files':digests}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('file',type=Path)
    parser.add_argument('--verify',action='store_true')
    args = parser.parse_args()
    observed = manifest()
    if args.verify:
        if observed != json.loads(args.file.read_bytes()):
            raise SystemExit('Candidate inputs changed')
    else:
        with args.file.open('x') as target:
            json.dump(observed,target,indent=2)
            target.write('\n')
    print(observed['sha256'])
