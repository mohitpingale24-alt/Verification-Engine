import json
import zipfile
import pytest
from scripts import package_local_release as release

def test_package_excludes_runtime_symlinks_and_caches_and_preserves_output(tmp_path, monkeypatch):
    root=tmp_path/'source';root.mkdir()
    for name in release.FILES:
        (root/name).write_text('fixture')
    for tree in release.TREES:
        (root/tree).mkdir(parents=True,exist_ok=True)
    (root/'backend/core.py').write_text('x=1')
    (root/'backend/__pycache__').mkdir()
    (root/'backend/__pycache__/secret.pyc').write_text('secret')
    (root/'runtime').mkdir();(root/'runtime/session.key').write_text('secret')
    (root/'backend/link.py').symlink_to(root/'runtime/session.key')
    monkeypatch.setattr(release,'ROOT',root)
    output=tmp_path/'release.zip';result=release.package(output)
    with zipfile.ZipFile(output) as z:
        assert z.testzip() is None
        names=z.namelist()
        assert 'CloudSentinel-X/backend/core.py' in names
        assert not any('runtime/' in n or '__pycache__' in n or 'link.py' in n for n in names)
        assert len(json.loads(z.read('CloudSentinel-X/RELEASE_MANIFEST.json')))==result['files']
    original=output.read_bytes()
    with pytest.raises(FileExistsError): release.package(output)
    assert output.read_bytes()==original
