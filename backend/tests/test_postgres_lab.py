"""Postgres lab adapter tests (CloudSentinel-X 3.0 Phase A).

Docker-dependent tests skip cleanly when docker is absent; the Postgres
logic is then qualified against a real disposable local PostgreSQL
instance (backend="local") instead. Nothing here substitutes a mock or a
SQLite stand-in for Postgres, and the Docker container lifecycle is
explicitly unqualified in this VM (see test_postgres_lab_acceptance.py).
"""
import glob
import json
import os
import tempfile
import urllib.error
import urllib.request

import psycopg
import pytest

from backend.app.lab.postgres_adapter import (
    PostgresPayments, PostgresUnsupported)
from backend.app.lab.validation import validate_postgres_payments
from backend.app.lab.workflow import run_exercise, run_lab
from backend.app.worker import Cancelled


def _http(url, method="GET", body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _verified_runs(bundle):
    assert bundle["independent_check"]["status"] == "verified"
    return bundle["report"]["runs"]


# --- Unsupported without Docker -------------------------------------------

def test_postgres_adapter_reports_unsupported_without_docker(monkeypatch):
    monkeypatch.setenv("PATH", "")
    with pytest.raises(PostgresUnsupported):
        with PostgresPayments(True, backend="docker"):
            pass


def test_workflow_postgres_reports_unsupported_without_docker(monkeypatch):
    monkeypatch.setenv("PATH", "")
    with pytest.raises(PostgresUnsupported):
        run_lab(False, adapter="postgres")


# --- Adapter lifecycle -----------------------------------------------------

def test_protected_lifecycle_local():
    with PostgresPayments(True, backend="local") as adapter:
        adapter.backup()
        discovery = adapter.discover()
        assert discovery["adapter"] == "postgres_payments_v1"
        assert discovery["backup_write_blocked"] is True
        assert discovery["backup_valid"] is True
        assert any(r["id"] == "app_service" for r in discovery["resources"])
        assert "Docker container lifecycle NOT qualified" in discovery["scope"]
        assert adapter.observe()["app_service"]["healthy"] is True
        assert adapter.inject("delete_workload") == "executed"
        assert adapter.inject("delete_backup") == "denied"
        containment = adapter.contain()
        assert containment["passed"] is True
        assert containment["reconnect_denied"] is True
        with pytest.raises(ValueError):
            adapter.inject("delete_workload")
        adapter.restore()
        assert adapter.validate()["passed"] is True
        assert adapter.observe()["app_service"]["healthy"] is True
        assert adapter.verify_backup_integrity()["passed"] is True
    assert adapter.cleanup_record["removed"] is True


def test_unprotected_lifecycle_local():
    with PostgresPayments(False, backend="local") as adapter:
        adapter.backup()
        assert adapter.discover()["backup_write_blocked"] is False
        assert adapter.inject("delete_workload") == "executed"
        assert adapter.inject("delete_backup") == "executed"
        assert adapter.contain()["passed"] is True
        adapter.restore()
        validation = adapter.validate()
        assert validation["passed"] is False
        assert validation["records"]["orders"] == []
        assert validation["records"]["payments"] == []
    assert adapter.cleanup_record["removed"] is True


def test_containment_before_restore_local():
    with PostgresPayments(True, backend="local") as adapter:
        adapter.backup()
        adapter.discover()
        with pytest.raises(ValueError, match="Containment is required"):
            adapter.restore()


def test_validate_postgres_payments_unit():
    with PostgresPayments(True, backend="local") as adapter:
        adapter.backup()
        server = adapter._servers["workload"]
        conn = psycopg.connect(host=server["host"], port=server["port"],
                               dbname="payments_backup", user="postgres",
                               password=adapter._super_password, autocommit=True)
        try:
            assert validate_postgres_payments(conn)["passed"] is True
            with conn.cursor() as cur:
                cur.execute("UPDATE payments SET amount_cents=9999 WHERE order_id=1")
            tampered = validate_postgres_payments(conn)
            assert tampered["passed"] is False
            assert tampered["checks"]["revenue_cents"] is False
            # An orphan payment cannot exist while the foreign key holds, so
            # drop it (disposable fixture) and insert one directly.
            with conn.cursor() as cur:
                cur.execute("UPDATE payments SET amount_cents=1250 WHERE order_id=1")
                cur.execute("ALTER TABLE payments DROP CONSTRAINT payments_order_id_fkey")
                cur.execute("INSERT INTO payments(order_id, amount_cents) VALUES(99, 100)")
            orphan = validate_postgres_payments(conn)
            assert orphan["passed"] is False
            assert orphan["checks"]["no_orphan_payments"] is False
        finally:
            conn.close()


# --- Reference application --------------------------------------------------

def test_app_login_and_orders_after_restore_local():
    with PostgresPayments(True, backend="local") as adapter:
        adapter.backup()
        adapter.discover()
        status, body = _http(adapter.app_url + "/login", method="POST",
                             body={"username": adapter.demo_user, "password": adapter.demo_password})
        assert status == 200
        assert body["token"] == adapter.demo_token
        status, _ = _http(adapter.app_url + "/login", method="POST",
                          body={"username": "demo", "password": "wrong"})
        assert status == 401
        status, body = _http(adapter.app_url + "/orders", token=adapter.demo_token)
        assert status == 200
        assert [o["id"] for o in body["orders"]] == [1, 2]
        assert body["total_cents"] == 4000
        status, _ = _http(adapter.app_url + "/orders")
        assert status == 401
        # A real order through the app: created and retrievable over HTTP.
        status, created = _http(adapter.app_url + "/orders", method="POST",
                                body={"customer": "customer-c", "amount_cents": 500},
                                token=adapter.demo_token)
        assert status == 201
        assert created["customer"] == "customer-c"
        status, body = _http(adapter.app_url + "/orders", token=adapter.demo_token)
        assert [o["id"] for o in body["orders"]] == [1, 2, created["id"]]
        assert body["total_cents"] == 4500
        # Failure + recovery: the app reconnects to the restored database.
        # The post-backup order is gone, as the RPO allows: only data as of
        # the backup is recovered.
        adapter.inject("delete_workload")
        adapter.inject("delete_backup")
        adapter.contain()
        adapter.restore()
        assert adapter.validate()["passed"] is True
        status, body = _http(adapter.app_url + "/orders", token=adapter.demo_token)
        assert status == 200
        assert [o["id"] for o in body["orders"]] == [1, 2]
        assert body["total_cents"] == 4000
        status, health = _http(adapter.app_url + "/health")
        assert status == 200 and health["orders"] == 2


# --- Workflow + checker ------------------------------------------------------

def test_workflow_postgres_recovered_local():
    bundle = run_lab(True, adapter="postgres", backend="local",
                     scenario="data_deletion")
    baseline, protected = _verified_runs(bundle)
    assert [r["outcome"] for r in (baseline, protected)] == [
        "recovery_failed", "recovered"]
    assert baseline["lost_order_ids"] == [1, 2]
    assert baseline["comparison"] == "observed_agreement"
    assert protected["lost_order_ids"] == []
    assert protected["measured_recovery_seconds"] is not None
    assert protected["measured_attempt_seconds"] >= 0
    assert protected["rpo_scope"].startswith("Fixed quiescent")
    for entry in protected["correspondence"]:
        assert entry["correspondence"] == "agree"
        assert set(entry) >= {"operation", "predicted", "observed",
                              "prerequisites", "result", "evidence_ref"}
    assert protected["configuration"] == {
        "protect_backup": True, "adapter": "postgres", "scenario": "data_deletion"}
    assert protected["evidence"]["backup_sha256"] is not None


def test_scenario_app_unavailable_local():
    bundle = run_lab(True, adapter="postgres", backend="local",
                     scenario="app_unavailable")
    baseline, protected = _verified_runs(bundle)
    assert [r["outcome"] for r in (baseline, protected)] == [
        "recovery_failed", "recovered"]
    for run in (baseline, protected):
        assert run["scenario_evidence"]["app_outage_detected"] is True
        assert any(e["operation"] == "stop_app" for e in run["scenario_events"])


def test_scenario_backup_unavailable_local():
    bundle = run_lab(False, adapter="postgres", backend="local",
                     scenario="backup_unavailable")
    run = _verified_runs(bundle)[0]
    assert run["outcome"] == "blocked"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_unavailable"
    assert run["validation"] is None


def test_scenario_compromised_app_identity_local():
    bundle = run_lab(True, adapter="postgres", backend="local",
                     scenario="compromised_app_identity")
    baseline, protected = _verified_runs(bundle)
    assert [r["outcome"] for r in (baseline, protected)] == [
        "recovery_failed", "recovered"]
    for run in (baseline, protected):
        assert run["scenario_evidence"]["app_delete_probe"] == "denied"


def test_scenario_recovery_identity_unavailable_local():
    bundle = run_lab(False, adapter="postgres", backend="local",
                     scenario="recovery_identity_unavailable")
    run = _verified_runs(bundle)[0]
    assert run["outcome"] == "recovery_failed"
    assert run["restore_error"]
    assert run["scenario_evidence"]["restore_error_kind"] == "recovery_role_unavailable"


def test_scenario_backup_integrity_failure_local():
    bundle = run_lab(False, adapter="postgres", backend="local",
                     scenario="backup_integrity_failure")
    run = _verified_runs(bundle)[0]
    assert run["outcome"] == "blocked"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_integrity_failed"
    assert run["validation"] is None


def test_scenario_shared_dependency_failure_local():
    # The Postgres analogue of the shared-KMS-key trap: workload and backup
    # share one server, so killing it must fail BOTH variants.
    bundle = run_lab(True, adapter="postgres", backend="local",
                     scenario="shared_dependency_failure")
    baseline, protected = _verified_runs(bundle)
    assert [r["outcome"] for r in (baseline, protected)] == ["blocked", "blocked"]
    for run in (baseline, protected):
        assert run["scenario_evidence"]["shared_dependency_killed"] is True


def test_scenario_wrong_business_data_local():
    bundle = run_lab(True, adapter="postgres", backend="local",
                     scenario="wrong_business_data")
    baseline, protected = _verified_runs(bundle)
    assert [r["outcome"] for r in (baseline, protected)] == [
        "recovery_failed", "recovery_failed"]
    assert protected["scenario_evidence"]["backup_data_tampered"] is True
    # The restore itself succeeded (structural integrity passed); the
    # business validation is what rejects the recovery.
    assert protected["events"][9]["integrity"]["passed"] is True
    assert protected["validation"]["passed"] is False
    assert protected["validation"]["checks"]["revenue_cents"] is False


def test_scenario_deadline_exceeded_local():
    bundle = run_lab(False, adapter="postgres", backend="local",
                     scenario="deadline_exceeded", deadline_seconds=0.001)
    run = _verified_runs(bundle)[0]
    assert run["outcome"] == "deadline_exceeded"
    assert run["comparison"] == "inconclusive"
    assert run["validation"] is None
    assert run["measured_attempt_seconds"] >= 0.001


def test_scenario_interrupted_recovery_local():
    # Cancellation is requested at the last checkpoint before the
    # synchronous restore call; the adapter's context-manager cleanup must
    # remove the disposable cluster and temp dir, leaving no partial state.
    pattern = os.path.join(tempfile.gettempdir(), "csx-pg-exercise-*")
    before = set(glob.glob(pattern))

    def progress(percent, operation):
        if operation == "authorize_restore":
            raise Cancelled("cancelled by test")

    with pytest.raises(Cancelled):
        run_exercise(True, progress=progress, adapter="postgres",
                     backend="local", scenario="data_deletion")
    assert set(glob.glob(pattern)) == before


def test_correspondence_checker_rejects_tampered_entry():
    from backend.app.lab.checker import digest, verify_bundle
    bundle = run_lab(False, adapter="postgres", backend="local",
                     scenario="data_deletion")
    assert bundle["independent_check"]["status"] == "verified"
    tampered = json.loads(json.dumps(bundle))
    tampered["report"]["runs"][0]["correspondence"][0]["correspondence"] = "discrepancy"
    tampered["sha256"] = digest(tampered["report"])
    assert verify_bundle(tampered)["status"] == "invalid"
    tampered = json.loads(json.dumps(bundle))
    tampered["report"]["runs"][0]["correspondence"][1]["predicted"] = [True, True]
    tampered["sha256"] = digest(tampered["report"])
    assert verify_bundle(tampered)["status"] == "invalid"


def test_unknown_scenario_rejected():
    with pytest.raises(ValueError):
        run_lab(False, adapter="postgres", backend="local",
                scenario="no_such_scenario")
