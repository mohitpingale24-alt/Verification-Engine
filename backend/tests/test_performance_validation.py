"""The baseline verifier refuses altered sources and unsafe archive layouts."""
from pathlib import Path
from zipfile import ZipFile
import hashlib
import json

import pytest

from backend.validation.performance import ENGINE_FILES, baseline_directory


def baseline_fixture(directory):
    directory.mkdir()
    files = {}
    for name in sorted(ENGINE_FILES):
        content = f'# validation integrity fixture for {name}\n'.encode()
        (directory / name).write_bytes(content)
        files[name] = hashlib.sha256(content).hexdigest()
    (directory / 'manifest.json').write_text(json.dumps({'version': 'test', 'files': files}))
    return files


def test_baseline_source_manifest_refuses_modified_engine(tmp_path):
    directory = tmp_path / 'baseline'
    baseline_fixture(directory)
    (directory / 'analysis.py').write_text('# altered after its manifest was recorded\n')
    with pytest.raises(ValueError, match='do not match'):
        with baseline_directory(directory):
            pytest.fail('Modified baseline was accepted')


def test_baseline_archive_refuses_path_traversal(tmp_path):
    archive_path = tmp_path / 'baseline.zip'
    with ZipFile(archive_path, 'w') as archive:
        archive.writestr('../analysis.py', 'escaped = True')
    with pytest.raises(ValueError, match='exactly six'):
        with baseline_directory(archive_path):
            pytest.fail('Unsafe archive path was accepted')
    assert not (tmp_path / 'analysis.py').exists()


def test_valid_baseline_archive_is_verified_and_extracted_only_temporarily(tmp_path):
    source = tmp_path / 'baseline'
    files = baseline_fixture(source)
    archive_path = tmp_path / 'baseline.zip'
    with ZipFile(archive_path, 'w') as archive:
        for path in source.iterdir():
            archive.write(path, path.name)
    with baseline_directory(archive_path) as (directory, evidence):
        extracted_path = Path(directory)
        assert evidence['files_sha256'] == files
        assert evidence['archive_sha256'] == hashlib.sha256(archive_path.read_bytes()).hexdigest()
        assert (extracted_path / 'analysis.py').is_file()
    assert not extracted_path.exists()
