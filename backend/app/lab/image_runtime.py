"""Fixed payments image admission and isolated loopback exercise."""
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic


def assessment(pin):
    directory = os.environ.get('CSX_PAYMENTS_IMAGE_EVIDENCE')
    if not directory:
        return None
    root = Path(directory)
    try:
        inventory = (root / 'payments-image.sbom.json').read_bytes()
        report = (root / 'payments-image.grype.json').read_bytes()
        if sha256(inventory).hexdigest() != pin['sbom_sha256'] or sha256(report).hexdigest() != pin['grype_sha256']:
            return None
        sbom, scan = json.loads(inventory), json.loads(report)
        image = pin['image_id']
        packages = {a['name'] for a in sbom['artifacts']}
        scanner = scan['descriptor']
        if (sbom['source']['metadata']['imageID'] != image or scan['source']['target']['imageID'] != image
                or sbom['source']['metadata']['userInput'] != pin['docker_id']
                or scan['source']['target']['userInput'] != pin['docker_id']
                or scanner['name'] != 'grype' or scanner['db']['status']['valid'] is not True
                or scan.get('ignoredMatches') or not {'sqlite-libs','python-3.15-runtime'} <= packages):
            return None
        matches = scan['matches']
        findings = [{'id': m['vulnerability']['id'], 'severity': m['vulnerability']['severity'],
                     'installed': m['artifact']['version'], 'component': m['artifact']['name'],
                     'fixed_versions': m['vulnerability']['fix']['versions'],
                     'source_url': m['vulnerability']['dataSource']} for m in matches]
        return {'grype_report': report.decode(), 'image_id': image, 'report_sha256': pin['grype_sha256'], 'findings': findings,
                'sbom_sha256': pin['sbom_sha256'], 'source':'grype','covered_components':['cpython','sqlite'],
                'version': scanner['db']['status']['schemaVersion'],
                'collected_at': datetime.fromisoformat(scanner['db']['status']['built']),
                'blocking': any(f['severity'].lower() not in {'negligible','low','medium'} for f in findings)}
    except (OSError, KeyError, TypeError, ValueError):
        return None


def execute(pin, database, expected):
    """Only a run-owned SQLite copy crosses the image boundary."""
    start = monotonic()
    helper = Path(__file__).with_name('image_probe.py').read_text()
    with TemporaryDirectory(prefix='eri-image-db-') as root:
        target = Path(root) / 'payments.db'
        shutil.copyfile(database, target)
        # The unprivileged guest UID needs write access inside this private mount.
        # The temporary directory has a private parent on the host.
        share = Path(root) / 'data'
        share.mkdir()
        target = target.rename(share / target.name)
        share.chmod(0o777)
        target.chmod(0o666)
        token = secrets.token_urlsafe(32)
        cmd = ['docker','create','--pull=never','--network=none','--read-only','--cap-drop=ALL',
               '--security-opt=no-new-privileges','--pids-limit=20','--memory=128m','--cpus=1',
               '--user=65532:65532','--mount',f'type=bind,src={share},dst=/data',
               '--env','PAYMENTS_DB=/data/payments.db','--env','PAYMENTS_TOKEN',
               '--entrypoint=/usr/bin/python',pin['docker_id'],'-I','-B','-c',helper,expected]
        container = subprocess.check_output(cmd, env={**os.environ,'PAYMENTS_TOKEN':token},timeout=15,text=True).strip()
        try:
            output = subprocess.check_output(['docker','start','--attach',container],timeout=20)
            evidence = json.loads(output)
            with sqlite3.connect(target.as_uri()+'?mode=ro',uri=True) as reader:
                row = reader.execute('SELECT customer,payments.amount_cents FROM orders JOIN payments ON orders.id=payments.order_id WHERE orders.id=3').fetchone()
            transaction = evidence['transaction']
            if transaction:
                transaction['receipt'] = list(row) if row else None
            evidence['passed'] = bool(evidence['unauthenticated_denied'] and transaction and
                transaction['created'] and row == ('qualification',125) and transaction['after'] ==
                {'version':'2.0','count':3,'cents':4125})
            evidence.update(image_id=pin['image_id'], elapsed_seconds=monotonic()-start)
            return evidence
        finally:
            subprocess.run(['docker','rm','-f',container],check=True,timeout=15,stdout=subprocess.DEVNULL)
