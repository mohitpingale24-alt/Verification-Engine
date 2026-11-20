"""Package explicit project files; omit runtime, credentials and unrelated work."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TREES = ('backend', 'docs', 'scripts', 'frontend/src', 'frontend/tests', 'frontend/dist')
FILES = ('README.md', 'workflow.md', 'requirements.txt', 'requirements.lock', 'pyproject.toml',
         'Dockerfile', 'compose.yml', 'alembic.ini', '.env.example', '.gitignore', '.dockerignore')

def package(output):
    paths = {ROOT / name for name in FILES}
    for directory in TREES:
        paths.update(p for p in (ROOT / directory).rglob('*') if p.is_file())
    paths.update(p for p in (ROOT / 'frontend').iterdir() if p.is_file() and
                 (p.suffix in ('.json', '.ts', '.html') or p.name == 'package-lock.json'))
    paths = sorted(p for p in paths if not p.is_symlink() and '__pycache__' not in p.parts
                   and p.suffix not in ('.pyc', '.tsbuildinfo') and not p.name.startswith('.env'))
    paths.append(ROOT / '.env.example')
    manifest = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for p in paths:
            archive.write(p, 'CloudSentinel-X/' + str(p.relative_to(ROOT)))
        archive.writestr('CloudSentinel-X/RELEASE_MANIFEST.json', json.dumps(manifest, indent=2))
    with zipfile.ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise RuntimeError('Archive integrity check failed')
        for name, digest in manifest.items():
            assert hashlib.sha256(archive.read('CloudSentinel-X/' + name)).hexdigest() == digest
    return {'archive': str(output), 'files': len(manifest), 'sha256': hashlib.sha256(output.read_bytes()).hexdigest()}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(package(parser.parse_args().output)))
