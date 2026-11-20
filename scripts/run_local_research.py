"""Reproduce the existing finite research evidence in one isolated local run.

This orchestrates established validators; it does not implement a new solver,
create a workspace, or turn generated cases into provider observations.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SUITES = {
    'atomic-reference': 'validate_reference.py',
    'timed-containment': 'validate_timing.py',
    'joint-recovery': 'validate_joint_recovery.py',
    'recovery-safety-ablations': 'validate_recovery_closure.py',
    'combined-certificates': 'validate_combined_certificates.py',
    'authority-transitions': 'validate_authority_mutations.py',
    'timed-refinement': 'validate_timed_refinement.py',
    'finite-composition': 'validate_composition.py',
    'evidence-drift-rules': 'validate_evidence_reviews.py',
    'policy-requalification': 'validate_requalification.py',
}
BOOTSTRAP = '''import runpy,sys
from pathlib import Path
def offline(event, args):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.sendto", "socket.sendmsg"):
        raise RuntimeError("Network operation blocked by local research runner: " + event)
sys.addaudithook(offline)
script=sys.argv[1]
sys.argv=sys.argv[1:]
sys.path.insert(0,str(Path(script).resolve().parents[1]))
runpy.run_path(script,run_name="__main__")
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    paths = [ROOT / 'requirements.lock']
    paths += list((ROOT / 'backend/app').rglob('*.py'))
    paths += list((ROOT / 'backend/validation').rglob('*.py'))
    paths += list((ROOT / 'scripts').glob('*.py'))
    return {str(p.relative_to(ROOT)): digest(p) for p in sorted(set(paths))}


def execute(script, output, log, timeout, env):
    command = [sys.executable, '-c', BOOTSTRAP, str(script), '--output', str(output)]
    started = time.monotonic()
    result = {'script': str(script.relative_to(ROOT)) if script.is_relative_to(ROOT) else str(script),
              'report': output.name, 'log': log.name, 'status': 'failed'}
    with log.open('w') as stream:
        try:
            process = subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT,
                                     timeout=timeout, check=False)
            result['exit_code'] = process.returncode
            if process.returncode != 0:
                result['reason'] = 'Validator returned a failure; inspect its retained report and log'
            elif not output.is_file():
                result['reason'] = 'Validator exited successfully without producing its report'
            else:
                try:
                    report = json.loads(output.read_text())
                    if not isinstance(report, dict):
                        raise ValueError('Report must be an object')
                    if 'status' in report and report['status'] != 'passed':
                        raise ValueError('Validator report did not declare passing completion')
                    result['report_sha256'] = digest(output)
                    result['summary'] = report.get('summary', {k:v for k,v in report.items()
                        if isinstance(v, (str, int, float, bool)) or v is None})
                    result['status'] = 'passed'
                except (ValueError, OSError) as error:
                    result['reason'] = f'Invalid report: {error}'
        except subprocess.TimeoutExpired:
            result['status'] = 'timeout'
            result['reason'] = 'Validator exceeded its wall-clock limit; it did not pass'
        except OSError as error:
            result['reason'] = str(error)
    result['duration_seconds'] = round(time.monotonic() - started, 6)
    return result


def save_manifest(path, report):
    staging = path.with_suffix('.pending')
    staging.write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
    staging.replace(path)


def run(destination, selected, timeout):
    destination = destination.resolve()
    # An existing directory may contain prior evidence; never replace it.
    destination.mkdir(parents=True, exist_ok=False)
    before = sources()
    report = {'schema_version': 1, 'started_at': datetime.now(timezone.utc).isoformat(),
        'status': 'running', 'requested_suites': list(selected), 'completed_suites': [],
        'environment': {'python': platform.python_version(), 'platform': platform.platform(),
                        'packages': {p: version(p) for p in ('pydantic', 'z3-solver', 'SQLAlchemy')}},
        'per_suite_timeout_seconds': timeout, 'source_sha256': before,
        'network_policy': 'Python socket connect, bind, DNS and datagram send operations blocked in validator subprocesses; not an operating-system sandbox',
        'evidence_kind': 'generated_local_model_tests',
        'scope': 'Retained finite validators and matched internal ablations; not a held-out external benchmark, real AWS/restore proof, or novelty certification'}
    manifest = destination / 'manifest.json'
    save_manifest(manifest, report)
    env = dict(os.environ, CSX_CLOUD_ACCESS_ENABLED='false', AWS_EC2_METADATA_DISABLED='true',
               CSX_DATA_DIR=str(destination / 'isolated-runtime'), PYTHONHASHSEED='0')
    try:
        for name in selected:
            result = execute(ROOT / 'scripts' / SUITES[name], destination / f'{name}.json',
                             destination / f'{name}.log', timeout, env)
            report['completed_suites'].append({'name': name, **result})
            save_manifest(manifest, report)
            print(json.dumps({'suite': name, 'status': result['status'], 'duration_seconds': result['duration_seconds']}), flush=True)
    except KeyboardInterrupt:
        report['status'] = 'interrupted'
        raise
    finally:
        report['sources_unchanged'] = before == sources()
        report['finished_at'] = datetime.now(timezone.utc).isoformat()
        if report['status'] != 'interrupted':
            report['status'] = 'passed' if (report['sources_unchanged'] and
                len(report['completed_suites']) == len(selected) and
                all(row['status'] == 'passed' for row in report['completed_suites'])) else 'failed'
        save_manifest(manifest, report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True, help='New evidence directory; must not exist')
    parser.add_argument('--suite', action='append', choices=tuple(SUITES), help='Repeat to select suites; default: all registered suites')
    parser.add_argument('--timeout-seconds', type=int, default=300)
    args = parser.parse_args()
    if args.timeout_seconds < 1:
        parser.error('--timeout-seconds must be positive')
    selected = tuple(dict.fromkeys(args.suite or SUITES))
    try:
        result = run(args.output_dir, selected, args.timeout_seconds)
    except FileExistsError:
        parser.error('Output directory exists; choose a new directory to preserve prior evidence')
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
