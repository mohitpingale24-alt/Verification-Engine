from backend.app.config import Settings


def test_local_environment_defaults_to_no_cloud_access(tmp_path, monkeypatch):
    monkeypatch.setenv('CSX_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('CSX_SECRET', 'local-default-test-' * 3)
    monkeypatch.delenv('CSX_CLOUD_ACCESS_ENABLED', raising=False)
    assert Settings.from_environment().cloud_access_enabled is False
    assert Settings(tmp_path, 'sqlite://', 'test-secret', ()).cloud_access_enabled is False


def test_cloud_access_requires_explicit_opt_in(tmp_path, monkeypatch):
    monkeypatch.setenv('CSX_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('CSX_SECRET', 'local-default-test-' * 3)
    for value in ('false', '', 'yes', '1'):
        monkeypatch.setenv('CSX_CLOUD_ACCESS_ENABLED', value)
        assert Settings.from_environment().cloud_access_enabled is False
    monkeypatch.setenv('CSX_CLOUD_ACCESS_ENABLED', 'true')
    assert Settings.from_environment().cloud_access_enabled is True
