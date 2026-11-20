from pathlib import Path
import shutil
import sqlite3
import pytest
from backend.tests.test_application import workspace, sign_in, import_and_contract
from scripts.recover_workspace_owner import recover


def test_local_owner_recovery_preserves_records_and_ends_sessions(workspace, tmp_path):
    client, _, settings = workspace
    owner = sign_in(client)['user']['id']
    import_and_contract(client)
    copied = tmp_path / 'recovery-copy'; copied.mkdir()
    with sqlite3.connect(settings.database_url.removeprefix('sqlite:///')) as source, sqlite3.connect(copied / 'cloudsentinel.db') as target:
        source.backup(target)
    password = 'A new local owner passphrase 42'
    result = recover(copied, password)
    assert result['owner_id'] == owner and result['sessions_ended'] == 1 and not result['account_created']
    from backend.app.auth import password_matches
    with sqlite3.connect(copied / 'cloudsentinel.db') as db:
        encoded = db.execute('SELECT password_hash FROM users WHERE id=?', (owner,)).fetchone()[0]
        assert password_matches(password, encoded)
        assert db.execute('SELECT count(*) FROM inventories').fetchone()[0] == 1
        assert db.execute('SELECT count(*) FROM recovery_contracts').fetchone()[0] == 1
        assert db.execute('SELECT count(*) FROM login_sessions').fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM audit_events WHERE action='owner.password.recovered.local'").fetchone()[0] == 1


def test_recovery_never_creates_missing_workspace_or_accepts_short_password(tmp_path):
    with pytest.raises(ValueError): recover(tmp_path, 'valid password longer than twelve')
    assert not (tmp_path / 'cloudsentinel.db').exists()
    with pytest.raises(ValueError): recover(tmp_path, 'short')
