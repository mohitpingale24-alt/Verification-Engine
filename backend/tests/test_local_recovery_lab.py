import sqlite3

from backend.app.lab.execution import run_disposable_recovery, _backup
from backend.app.lab.validation import validate_payments
import pytest


def test_actual_failure_backup_restore_and_business_validation():
    result = run_disposable_recovery()
    assert result['status'] == 'passed'
    assert result['disposable_resources_removed']
    assert result['live_cloud_verified'] is False
    assert result['events'][2]['validation']['passed'] is False
    assert result['events'][-1]['validation']['passed'] is True
    assert result['measured_recovery_seconds'] > 0


def test_business_oracle_rejects_structurally_valid_wrong_data(tmp_path):
    database = tmp_path / 'wrong.db'
    with sqlite3.connect(database) as db:
        db.executescript('CREATE TABLE orders(id, customer, amount_cents); CREATE TABLE payments(order_id, amount_cents);')
    result = validate_payments(database)
    assert result['checks']['database_integrity']
    assert not result['passed']


def test_missing_source_never_created_and_existing_destination_preserved(tmp_path):
    missing = tmp_path / 'missing.db'
    assert not validate_payments(missing)['passed']
    assert not missing.exists()
    target = tmp_path / 'existing.db'
    target.write_bytes(b'preserve this')
    with pytest.raises(FileExistsError):
        _backup(missing, target)
    assert target.read_bytes() == b'preserve this'


def test_corrupt_restore_fails_business_acceptance(monkeypatch):
    from backend.app.lab import execution
    original = execution._backup

    def restore_wrong_amount(source, target):
        original(source, target)
        if target.name == 'restored.db':
            with sqlite3.connect(target) as db:
                db.execute('UPDATE payments SET amount_cents=1 WHERE order_id=1')

    monkeypatch.setattr(execution, '_backup', restore_wrong_amount)
    result = execution.run_disposable_recovery()
    assert result['status'] == 'failed'
    assert not result['observation_agrees']
    assert result['rpo']['lost_committed_orders'] is None
    assert result['disposable_resources_removed']
