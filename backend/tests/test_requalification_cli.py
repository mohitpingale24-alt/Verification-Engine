"""Actual offline requalification process, untrusted input and output retention."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from backend.tests.test_certificate_verifier import inputs, handcrafted_certificate
from backend.validation.certificates import canonical_sha256, verify_strategy_certificate

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / 'scripts/requalify_strategy.py'


@pytest.fixture(scope='module')
def bundle():
    source = inputs(alternatives=2, delay=1)
    return json.loads(json.dumps({'schema_version': 1, 'analysis_id': 'local-requalification-test',
        'certificate': handcrafted_certificate(*source),
        'expected_inputs': dict(zip(('snapshot', 'contract', 'bounds'), source))}))


def write(path, value):
    path.write_text(json.dumps(value), encoding='utf-8')
    return path


def run_cli(original, updated, *args, cwd=None):
    process = subprocess.run([sys.executable, str(CLI), '--bundle', str(original), '--updated-inputs', str(updated), *map(str, args)],
        capture_output=True, text=True, cwd=cwd or ROOT, timeout=20)
    assert 'Traceback' not in process.stderr, process.stderr
    return process, json.loads(process.stdout)


def sources(tmp_path, bundle):
    return write(tmp_path / 'original.json', bundle), write(tmp_path / 'updated.json', bundle['expected_inputs'])


def no_approval(result):
    assert not result.get('model_policy_verified', False)
    assert result.get('candidate_certificate') is None
    for flag in ('input_authenticity_verified', 'execution_authorized', 'freshness_qualified'):
        assert result.get(flag, False) is False


def test_verified_descriptive_recheck_from_unrelated_directory(tmp_path, bundle):
    original, updated = sources(tmp_path, bundle)
    changed = deepcopy(bundle['expected_inputs'])
    changed['snapshot']['resources'][0]['name'] = 'Display name changed'
    write(updated, changed)
    output = tmp_path / 'result.json'
    before = {path: path.read_bytes() for path in (original, updated)}
    process, result = run_cli(original, updated, '--output', output, cwd=tmp_path)
    assert process.returncode == 0 and process.stderr == ''
    assert result['status'] == 'verified' and result['model_policy_verified']
    assert result['reuse']['hit_count'] > 0
    assert result['verification']['visited_nodes'] == len(bundle['certificate']['nodes'])
    assert result['verification']['verified_edges'] == sum(len(node['branches']) for node in bundle['certificate']['nodes'])
    assert result['candidate_certificate']['inputs_sha256']['snapshot'] == canonical_sha256(changed['snapshot'])
    assert verify_strategy_certificate(result['candidate_certificate'], **changed)['verified']
    assert json.loads(output.read_text()) == result
    assert all(path.read_bytes() == data for path, data in before.items())
    for flag in ('execution_authorized', 'freshness_qualified', 'input_authenticity_verified', 'live_cloud_verified', 'provider_conformance_verified'):
        assert result[flag] is False


@pytest.mark.parametrize('mutation', ['branch', 'hash'])
def test_tampered_baseline_returns_invalid_exit_without_update_approval(tmp_path, bundle, mutation):
    broken = deepcopy(bundle)
    if mutation == 'branch':
        next(node for node in broken['certificate']['nodes'] if node['branches'])['branches'].pop()
    else:
        broken['certificate']['inputs_sha256']['snapshot'] = '0' * 64
    original, updated = sources(tmp_path, broken)
    process, result = run_cli(original, updated)
    assert process.returncode == 2
    assert result['status'] == 'baseline_unverified'
    assert result['baseline_status'] == 'invalid'
    no_approval(result)


def test_baseline_unsupported_and_budget_unknown_keep_distinct_exit_codes(tmp_path, bundle):
    altered = deepcopy(bundle)
    contract = altered['expected_inputs']['contract']
    contract['validation']['required_actions'][0]['context'] = {'unsupported:context': True}
    altered['certificate']['inputs_sha256']['contract'] = canonical_sha256(contract)
    original, updated = sources(tmp_path, altered)
    process, result = run_cli(original, updated)
    assert process.returncode == 3 and result['baseline_status'] == 'unsupported'
    no_approval(result)
    original, updated = sources(tmp_path, bundle)
    process, result = run_cli(original, updated, '--max-states', '1')
    assert process.returncode == 4 and result['baseline_status'] == 'unknown'
    no_approval(result)


def test_changed_clock_requires_reanalysis_exit_five(tmp_path, bundle):
    original, updated = sources(tmp_path, bundle)
    changed = deepcopy(bundle['expected_inputs'])
    changed['snapshot']['collected_at'] = '2026-10-30T00:00:00Z'
    write(updated, changed)
    process, result = run_cli(original, updated)
    assert process.returncode == 5 and result['status'] == 'reanalysis_required'
    assert result['reuse']['hit_count'] == 0
    no_approval(result)


@pytest.mark.parametrize('raw', ['{"secret":"private-value",', '{"snapshot":1,"snapshot":2}', '{"secret":NaN}', '{"secret":Infinity}', '{"secret":-Infinity}', '{"secret":1e100000}'])
@pytest.mark.parametrize('target', ['original', 'updated'])
def test_bad_json_and_nonfinite_values_are_sanitized(tmp_path, bundle, raw, target):
    original, updated = sources(tmp_path, bundle)
    bad = original if target == 'original' else updated
    bad.write_text(raw)
    process, result = run_cli(original, updated)
    assert process.returncode == 2 and result['status'] == 'invalid'
    no_approval(result)
    assert 'private-value' not in process.stdout + process.stderr
    assert str(bad) not in process.stdout + process.stderr


@pytest.mark.parametrize('kind', ['original', 'updated', 'existing', 'symlink', 'hardlink', 'dangling_symlink'])
def test_output_preserves_every_existing_target(tmp_path, bundle, kind):
    original, updated = sources(tmp_path, bundle)
    unrelated = tmp_path / 'unrelated.json'
    unrelated.write_text('previous evidence\n')
    output = tmp_path / 'output.json'
    if kind == 'original': output = original
    elif kind == 'updated': output = updated
    elif kind == 'existing': output.write_text('old output\n')
    elif kind == 'symlink': output.symlink_to(unrelated)
    elif kind == 'hardlink': os.link(unrelated, output)
    else: output.symlink_to(tmp_path / 'missing-target')
    before = {path: path.read_bytes() for path in (original, updated, unrelated)}
    old_output = output.read_bytes() if output.exists() else None
    process, result = run_cli(original, updated, '--output', output)
    assert process.returncode == 2 and result['status'] == 'invalid'
    no_approval(result)
    assert all(path.read_bytes() == data for path, data in before.items())
    if old_output is not None: assert output.read_bytes() == old_output
    if kind == 'dangling_symlink':
        assert output.is_symlink() and not (tmp_path / 'missing-target').exists()


@pytest.mark.parametrize('raw', ['[]', '{}', '{"snapshot":{},"contract":{},"bounds":{},"extra":{}}', '{"snapshot":[],"contract":{},"bounds":{}}'])
def test_updated_input_shape_is_strict(tmp_path, bundle, raw):
    original, updated = sources(tmp_path, bundle)
    updated.write_text(raw)
    process, result = run_cli(original, updated)
    assert process.returncode == 2
    no_approval(result)


def test_output_parent_failure_is_reported_without_traceback(tmp_path, bundle):
    original, updated = sources(tmp_path, bundle)
    process, result = run_cli(original, updated, '--output', tmp_path / 'missing-parent/result.json')
    assert process.returncode == 2
    no_approval(result)
    assert not (tmp_path / 'missing-parent').exists()
