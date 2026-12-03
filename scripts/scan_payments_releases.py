"""Build an offline, release-bound Syft inventory and Grype assessment.

Run with the same Python interpreter as the lab. Output must be a new directory.
The two observed CPE components cover only the declared CPython/SQLite policy.
"""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from backend.app.lab.software import ROOT as LAB


def run(*command):
    env = dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE='false', GRYPE_CHECK_FOR_APP_UPDATE='false',
               GRYPE_DB_AUTO_UPDATE='false')
    return subprocess.check_output(command, env=env, timeout=180)


def scan(destination):
    destination.mkdir(mode=0o700)
    results = {}
    versions = {'cpython':platform.python_version(), 'sqlite':sqlite3.sqlite_version}
    cpes = {'cpython':'python:python', 'sqlite':'sqlite:sqlite'}
    status = json.loads(run('grype','db','status','-o','json'))
    if not status.get('valid') or not status.get('built'):
        raise ValueError('Grype database missing, invalid or undated')
    for artifact in sorted((LAB/'releases').glob('payments-*.py')):
        data = artifact.read_bytes()
        identity = sha256(data).hexdigest()
        with tempfile.TemporaryDirectory(prefix='payments-sbom-') as directory:
            (Path(directory)/artifact.name).write_bytes(data)
            sbom = json.loads(run('syft','scan','dir:'+directory,'--source-name',artifact.stem,
                                  '--source-version',identity,'-o','cyclonedx-json'))
        components = sbom.setdefault('components',[])
        for name,version in versions.items():
            components.append({'type':'application' if name=='cpython' else 'library',
                               'name':name, 'version':version, 'bom-ref':'runtime:'+name,
                               'cpe':f'cpe:2.3:a:{cpes[name]}:{version}:*:*:*:*:*:*:*'})
        sbom_path = destination/(identity+'.cdx.json')
        sbom_path.write_text(json.dumps(sbom,indent=2))
        blob = run('grype','sbom:'+str(sbom_path),'-o','json')
        report = json.loads(blob)
        # Include only explicitly identified components in the supplied SBOM.
        # Grype's default config must enable CPE matching for unknown packages.
        matchers = report.get('descriptor',{}).get('configuration',{}).get('match',{})
        coverage = sorted(versions) if matchers.get('stock',{}).get('using-cpes') is True else []
        (destination/(identity+'.grype.json')).write_bytes(blob)
        results[identity] = {'report_sha256':sha256(blob).hexdigest(),'db_version':status['schemaVersion'],
                             'db_built_at':status['built'],'covered_components':coverage,
                             'runtime_versions':versions,'sbom_sha256':sha256(sbom_path.read_bytes()).hexdigest(),
                             'scanner_version':report['descriptor']['version'],'scanned_at':datetime.now(timezone.utc).isoformat()}
    (destination/'index.json').write_text(json.dumps(results,indent=2))
    return results


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination',type=Path)
    scan(parser.parse_args().destination)
