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


def test_default_origins_follow_the_runtime_port(tmp_path, monkeypatch):
    monkeypatch.setenv('CSX_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('CSX_SECRET', 'local-default-test-' * 3)
    monkeypatch.delenv('CSX_ALLOWED_ORIGINS', raising=False)
    monkeypatch.setenv('CSX_PORT', '8021')
    origins = Settings.from_environment().allowed_origins
    assert 'http://127.0.0.1:8021' in origins
    assert 'http://localhost:8021' in origins
    assert 'http://127.0.0.1:5173' in origins
    assert 'http://127.0.0.1:8020' not in origins


def test_explicit_allowed_origins_override_the_port_default(tmp_path, monkeypatch):
    monkeypatch.setenv('CSX_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('CSX_SECRET', 'local-default-test-' * 3)
    monkeypatch.setenv('CSX_PORT', '8021')
    monkeypatch.setenv('CSX_ALLOWED_ORIGINS', 'http://127.0.0.1:8020')
    assert Settings.from_environment().allowed_origins == ('http://127.0.0.1:8020',)


def test_origin_check_passes_the_runtime_port_origin(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from backend.app import auth

    monkeypatch.setenv('CSX_DATA_DIR', str(tmp_path))
    monkeypatch.setenv('CSX_SECRET', 'local-default-test-' * 3)
    monkeypatch.delenv('CSX_ALLOWED_ORIGINS', raising=False)
    monkeypatch.setenv('CSX_PORT', '8021')
    settings = Settings.from_environment()
    request = SimpleNamespace(
        headers={'origin': 'http://127.0.0.1:8021'},
        app=SimpleNamespace(state=SimpleNamespace(settings=settings)),
    )
    auth.check_origin(request)
