"""Read-only inspection of bundled payments releases and independent policy pins."""
import ast
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from shutil import which
from subprocess import SubprocessError

ROOT = Path(__file__).parent

approved_manifest = ContextVar('approved_payments_manifest', default=None)


def manifest_digest():
    return sha256((ROOT / 'trust/payments-v1.json').read_bytes()).hexdigest()


def release_inventory():
    """Inspect the local releases and any recorded advisory evidence."""
    from . import image_runtime

    manifest_bytes = (ROOT / 'trust/payments-v1.json').read_bytes()
    pins = json.loads(manifest_bytes)
    store = os.getenv('CSX_APPROVED_ADVISORY_DIR')
    rows = []
    for path in sorted((ROOT / 'releases').glob('payments-*.py')):
        version = path.stem.removeprefix('payments-')
        data = path.read_bytes()
        imports = set()
        for node in ast.walk(ast.parse(data)):
            if isinstance(node, ast.Import):
                imports.update(item.name for item in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module)
        observed = sha256(data).hexdigest()
        pin = pins.get(version, {})
        expected = pin.get('sha256')
        row = {'version': version, 'file': path.name, 'size': len(data),
               'expected': expected, 'observed': observed, 'imports': sorted(imports),
               'schemas': pin.get('schemas', []), 'integrity': 'unknown' if not expected else
               'verified' if expected == observed else 'failed',
               'validation_contract': pin.get('validation_contract')}
        advisory = None
        runtime_comparison = []
        native = read_offline_advisory(observed, Path(store) if store else None).get(observed)
        if native is not None:
            advisory = native
            runtime_comparison.append(
                {'runtime': 'Host CPython and SQLite',
                 'matches': len(native['findings']),
                 'high_critical': sum(1 for finding in native['findings']
                                      if finding['severity'].lower() in {'high', 'critical'}),
                 'report_sha256': native['report_sha256'],
                 'database_built': native['collected_at'].isoformat()})
        image = None
        if (os.getenv('CSX_PAYMENTS_IMAGE_EVIDENCE') and 'image' in pin
                and pin['sha256'] == observed):
            try:
                image = image_runtime.assessment(pin['image'])
            except (OSError, ValueError, SubprocessError):
                image = None
            if image is not None:
                advisory = image
                runtime_comparison.append(
                    {'runtime': 'Pinned image filesystem',
                     'matches': len(image['findings']),
                     'high_critical': sum(1 for finding in image['findings']
                                          if finding['severity'].lower() in {'high', 'critical'}),
                     'report_sha256': image['report_sha256'],
                     'database_built': image['collected_at'].isoformat()})
        row['advisory'] = _serialise_advisory(advisory)
        row['runtime_comparison'] = runtime_comparison
        rows.append(row)
    return {'releases': rows, 'observed_at': datetime.now(timezone.utc).isoformat(),
            'manifest': 'bundled payments-v1',
            'advisory_status': 'recorded' if any(row['advisory'] for row in rows) else 'unknown',
            'tools': {name: bool(which(name)) for name in ('syft', 'grype', 'osv-scanner', 'cosign')}}


def _serialise_advisory(advisory):
    """Return an advisory with JSON-safe timestamps, or None."""
    if advisory is None:
        return None
    serialised = dict(advisory)
    collected_at = serialised.get('collected_at')
    if isinstance(collected_at, datetime):
        serialised['collected_at'] = collected_at.isoformat()
    return serialised


def assess_payments_backups(adapter, elapsed):
    """Observe the actual restored databases. Unavailable advisory coverage blocks launch."""
    from contextlib import closing
    import socket
    import sqlite3
    import sys
    from ..engine.release_selection import evaluate_pairs

    now = datetime.now(timezone.utc)
    points = []
    for name, (path, estimate) in adapter.recovery_points.items():
        try:
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as db:
                columns = {row[1] for row in db.execute('PRAGMA table_info(payments)')}
                schema = 2 if columns == {'order_id', 'amount_cents'} else None
                revision = db.execute('PRAGMA user_version').fetchone()[0]
                intact = db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        except sqlite3.DatabaseError:
            intact = False
            schema = None
            revision = None
        points.append({'id': name, 'schema': schema,
                       'migration': f'payments-{revision}' if revision else None,
                       'authorized': True, 'integrity': intact, 'infrastructure_ready': None,
                       'restore_seconds': estimate, 'created_at': adapter.point_creation[name]})
    manifest_bytes = (ROOT / 'trust/payments-v1.json').read_bytes()
    pins = json.loads(manifest_bytes)
    releases = [{'id': p.stem.removeprefix('payments-'), 'artifact': p.read_bytes()}
                for p in sorted((ROOT / 'releases').glob('payments-*.py'))]
    store = os.getenv('CSX_APPROVED_ADVISORY_DIR')
    advisories = {}
    for release in releases:
        advisories.update(read_offline_advisory(sha256(release['artifact']).hexdigest(),
                                                Path(store) if store else None))
    if os.getenv('CSX_PAYMENTS_IMAGE_EVIDENCE'):
        from . import image_runtime

        for release in releases:
            pin = pins.get(release['id'], {})
            if 'image' in pin and pin['sha256'] == sha256(release['artifact']).hexdigest():
                try:
                    assessed = image_runtime.assessment(pin['image'])
                except (OSError, ValueError, SubprocessError):
                    assessed = None
                if assessed is not None:
                    advisories[sha256(release['artifact']).hexdigest()] = assessed
    try:
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            ready = os.access(sys.executable, os.X_OK)
    except OSError:
        ready = None
    for point in points:
        point['infrastructure_ready'] = ready
    approved = approved_manifest.get()
    pins_hash = sha256(manifest_bytes).hexdigest()
    result = evaluate_pairs(releases, points, pins=pins, advisories=advisories, now=now,
                            max_advisory_age=timedelta(days=1), deadline_seconds=30,
                            manifest_approval=True if approved == pins_hash else None,
                            objective="freshest_backup")
    result.update({'workspace_approved_manifest': approved, 'manifest_sha256': pins_hash,
                   'trust_source': 'packaged payments-v1.json',
                   'backup_sha256': sha256(adapter.backup_path.read_bytes()).hexdigest()
                   if adapter.backup_path.exists() else None,
                   'python': sys.version.split()[0], 'sqlite': sqlite3.sqlite_version,
                   'advisory_status': 'available_for_some_releases' if advisories else 'unknown',
                   'detected_at': now.isoformat(),
                   'scanner_paths': {name: which(name) for name in ('syft', 'grype', 'osv-scanner')}})
    result['point_observations'] = [{**point, 'created_at': point['created_at'].isoformat()}
                                    for point in points]
    result['advisory_observations'] = {key: {**obs, 'collected_at': obs['collected_at'].isoformat()}
                                       for key, obs in advisories.items()}
    selected = result['selected']
    if selected:
        try:
            result['service_validation'] = _validate_selected_point(selected, adapter, pins)
        except (OSError, ValueError, RuntimeError, SubprocessError, sqlite3.DatabaseError) as exc:
            result['service_validation'] = {'passed': False, 'error': type(exc).__name__}
    return result


def _validate_selected_point(selected, adapter, pins):
    """Execute the selected release against a copy of its restored database."""
    from .execution import _backup

    point_path = dict(adapter.recovery_points)[selected['point']][0]
    target = adapter.root / 'selected-release.db'
    _backup(point_path, target)
    pin = pins[selected['release']]
    if os.getenv('CSX_PAYMENTS_IMAGE_EVIDENCE') and 'image' in pin:
        from . import image_runtime

        image_pin = pin['image']
        assessment = image_runtime.assessment(image_pin)
        approved = approved_manifest.get() == sha256(
            (ROOT / 'trust/payments-v1.json').read_bytes()).hexdigest()
        release_digest = sha256((ROOT / 'releases' / f"payments-{selected['release']}.py")
                                .read_bytes()).hexdigest()
        if (assessment is None or assessment.get('blocking')
                or assessment.get('image_id') != image_pin['image_id']
                or datetime.now(timezone.utc) - assessment['collected_at'] > timedelta(hours=24)
                or not approved or release_digest != pin['sha256']):
            return {'passed': False, 'error': 'ImageAdmissionFailed'}
        return image_runtime.execute(image_pin, target, selected['expected_sha256'])
    return validate_release_http(selected['release'], target, selected['expected_sha256'])


def validate_release_http(version, database, expected_digest, timeout=5):
    """Run only a packaged, independently pinned release; validate its actual HTTP response."""
    import hmac
    import os
    import secrets
    import selectors
    import sqlite3
    import subprocess
    import sys
    import tempfile
    from time import monotonic
    from urllib.error import HTTPError
    from urllib.request import ProxyHandler, Request, build_opener
    manifest_bytes = (ROOT / 'trust/payments-v1.json').read_bytes()
    pins = json.loads(manifest_bytes)
    if approved_manifest.get() != sha256(manifest_bytes).hexdigest():
        raise ValueError('Workspace has not approved this manifest revision')
    if version not in pins or pins[version]['sha256'] != expected_digest:
        raise ValueError('Release approval missing')
    data = (ROOT / 'releases' / f'payments-{version}.py').read_bytes()
    if not hmac.compare_digest(sha256(data).hexdigest(), expected_digest):
        raise ValueError('Release digest changed')
    with tempfile.TemporaryDirectory(prefix='csx-approved-service-') as owned:
        entry = Path(owned) / 'payments.py'
        entry.write_bytes(data)
        entry.chmod(0o400)
        token = secrets.token_urlsafe(32)
        with entry.open('rb') as verified:
            if sha256(verified.read()).hexdigest() != expected_digest:
                raise ValueError('Staged release digest changed')
            verified.seek(0)
            started = monotonic()
            process = subprocess.Popen([sys.executable, '-I', '-B', '-'], stdin=verified,
                cwd=owned, env={'PAYMENTS_DB': str(database.resolve()), 'PAYMENTS_TOKEN': token},
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(process.stdout, selectors.EVENT_READ)
                    if not ready.select(timeout):
                        raise TimeoutError('Payments startup deadline')
                port = int(process.stdout.readline())
                url = f'http://127.0.0.1:{port}/payments'
                client = build_opener(ProxyHandler({}))
                try:
                    client.open(url, timeout=timeout).close()
                    denied = False
                except HTTPError as exc:
                    denied = exc.code == 401
                    exc.close()
                with client.open(Request(url, headers={'Authorization': 'Bearer ' + token}), timeout=timeout) as reply:
                    observed = json.load(reply)
                passed = denied and observed == {'version': version, 'count': 2, 'cents': 4000}
                transaction = None
                if passed and pins[version].get('validation_contract') == 'payments-http-write-v2':
                    settle = Request(url + '/settle-probe', data=b'',
                                     headers={'Authorization': 'Bearer ' + token}, method='POST')
                    with client.open(settle, timeout=timeout) as reply:
                        created = reply.status == 201
                    with client.open(Request(url, headers={'Authorization': 'Bearer ' + token}),
                                     timeout=timeout) as reply:
                        after = json.load(reply)
                    with sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True) as db:
                        row = db.execute('SELECT customer, payments.amount_cents FROM orders '
                                         'JOIN payments ON orders.id=payments.order_id '
                                         'WHERE orders.id=3').fetchone()
                    receipt = list(row) if row else None
                    transaction = {'after': after, 'receipt': receipt, 'created': created}
                    passed = bool(created and receipt == ['qualification', 125]
                                  and after == {'version': version, 'count': 3, 'cents': 4125})
                return {'passed': passed, 'unauthenticated_denied': denied, 'observed': observed,
                        'elapsed_seconds': monotonic() - started, 'executed_sha256': expected_digest,
                        'transaction': transaction}
            finally:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                process.stdout.close()


def read_offline_advisory(digest_value, store):
    """Read a locally provisioned Grype JSON assessment bound to a release digest.

    The administrator-controlled index supplies DB build time and covered components.
    Missing coverage remains unknown even when the scanner returns no matches.
    Outside the qualification-control path the recorded runtime versions and
    the Grype database build time are checked against this host; a stale or
    mismatched bundle is not treated as evidence. An advisory is only usable
    when it blocks launch or when the control path was explicitly enabled.
    """
    import platform
    import sqlite3

    if store is None:
        return {}
    try:
        index = json.loads((store / 'index.json').read_bytes())[digest_value]
        blob = (store / (digest_value + '.grype.json')).read_bytes()
        if sha256(blob).hexdigest() != index['report_sha256']:
            return {}
        scan = json.loads(blob)
        if scan['descriptor']['name'] != 'grype' or not isinstance(scan['matches'], list):
            return {}
        control = (index.get('qualification_control') is True
                   and os.getenv('CSX_LAB_QUALIFICATION_CONTROLS') == '1')
        if not control:
            versions = index.get('runtime_versions') or {}
            if versions and (versions.get('cpython') != platform.python_version()
                             or versions.get('sqlite') != sqlite3.sqlite_version):
                return {}
            built = index.get('db_built_at')
            if built:
                age = datetime.now(timezone.utc) - datetime.fromisoformat(built)
                if age < timedelta(0) or age > timedelta(days=1):
                    return {}
        findings = []
        blocking = False
        for match in scan['matches']:
            vulnerability = match.get('vulnerability', {})
            artifact = match.get('artifact', {})
            severity = str(vulnerability.get('severity', '')).lower()
            if severity not in {'negligible', 'low', 'medium', 'high', 'critical'}:
                severity = 'unclassified'
            else:
                blocking |= severity in {'high', 'critical'}
            findings.append({'id': vulnerability.get('id', ''),
                             'severity': severity,
                             'component': artifact.get('name', ''),
                             'installed': str(artifact.get('version', '')),
                             'fixed_versions': vulnerability.get('fix', {}).get('versions') or [],
                             'source_url': vulnerability.get('dataSource', '')})
        advisory = {digest_value: {'source': 'grype', 'version': index['db_version'],
                'collected_at': datetime.fromisoformat(index['db_built_at']),
                'covered_components': index['covered_components'], 'blocking': blocking,
                'findings': findings, 'report_sha256': index['report_sha256'],
                'qualification_control': bool(index.get('qualification_control'))}}
        if blocking or control:
            return advisory
        return {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}
