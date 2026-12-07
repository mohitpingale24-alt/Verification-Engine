"""Final-gaps worker A — actual recovery execution + archive fallback.

Covers, end to end through the real adapters and the real workflow:
- archive fallback: corrupt primary backup -> an eligible archive is
  selected -> the restore runs from the archive (sqlite, lab workflow);
  with no eligible archive the run blocks with a clear reason.
- recovery executions: Evaluate / Approve / Restore / Cancel / Validate
  / Export over approved selections, with the Postgres path honestly
  refusing (``unsupported``) where Docker is absent — never substituted.
- migration 0016: fresh head, upgrade/downgrade chain, empty
  autogenerate diff.

All state is asserted through the API and the database. The lab runs
use disposable resources only (throwaway SQLite copies / a disposable
local Postgres cluster for the regression guard); the shared Postgres
:5432 test databases are never touched.
"""
import glob
import hashlib
import json
import os
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from backend.app import gaps_notify  # noqa: F401 — registers Notification in Base.metadata
from backend.app import gaps_recovery
from backend.app import gaps_retry  # noqa: F401 — attaches the 0018 retry columns to Job
from backend.app.database import (
    Analysis, Audit, Inventory, RecoveryContract, RecoverySelection, User,
)
from backend.app.gaps_recovery import RecoveryExecution
from backend.app.lab.adapter import SQLitePayments
from backend.app.lab import postgres_adapter
from backend.app.main import create_app
from backend.tests.gate_helpers import (
    add_collaborator, login_as, sign_in, workspace,
)

def _factory_user(app):
    with app.state.session_factory() as db:
        user = db.scalars(select(User)).first()
        return app.state.session_factory, user.id


def _seed_analysis(factory, user_id):
    """Inventory + contract + analysis with two recorded recovery plans."""
    with factory() as db:
        inventory = Inventory(name="seed", account_id="123456789012",
                              regions=["eu-west-1"], source="import",
                              payload={"resources": [], "principals": [],
                                       "relationships": [], "gaps": []},
                              created_by=user_id)
        db.add(inventory)
        db.flush()
        contract = RecoveryContract(name="seed contract",
                                    snapshot_id=inventory.id, body={},
                                    created_by=user_id)
        db.add(contract)
        db.flush()
        analysis = Analysis(contract_id=contract.id, snapshot_id=inventory.id,
                            contract_version=1, contract_snapshot={},
                            bounds={}, status="holds_within_bounds",
                            result={"recovery_plans": [
                                {"backup_id": "backup-a", "feasible": True,
                                 "steps": ["restore"], "unmet": []},
                                {"backup_id": "backup-b", "feasible": False,
                                 "steps": [], "unmet": ["key missing"]}]},
                            summary={}, coverage=[], created_by=user_id)
        db.add(analysis)
        db.commit()
        return inventory.id, contract.id, analysis.id


def _make_selection(client, analysis_id, alternative_id="backup-a"):
    result = client.post("/api/recovery-selections",
                         json={"source": "analysis", "analysis_id": analysis_id,
                               "alternative_id": alternative_id,
                               "rationale": "test execution"})
    assert result.status_code == 201, result.text
    return result.json()


def _approve_selection(client, selection_id, fallback=None):
    kwargs = ({"json": {"fallback_alternative_id": fallback}}
              if fallback else {})
    result = client.post(f"/api/recovery-selections/{selection_id}/approve",
                         **kwargs)
    assert result.status_code == 200, result.text
    return result.json()


def _approve_lab_manifest(client):
    digest = client.get("/api/lab/releases").json()["manifest_sha256"]
    result = client.post("/api/lab/manifest/approve", json={"sha256": digest})
    assert result.status_code == 200, result.text
    return digest


def _advisory_fixture(tmp_path, monkeypatch, blocking=False):
    """Qualification-control advisory store, as the payments browser
    script builds it: a non-blocking grype assessment for release 2.0
    covering cpython + sqlite. Only release 2.0 gets advisory coverage,
    so only its pairs can be eligible. With ``blocking=True`` the
    assessment carries a high-severity finding, so the vulnerability
    policy rejects every pair it covers."""
    store = tmp_path / "fixture-advisories"
    store.mkdir()
    pins = json.loads(Path("backend/app/lab/trust/payments-v1.json").read_text())
    matches = []
    if blocking:
        matches = [{"vulnerability": {"id": "CVE-2026-0001", "severity": "high",
                                      "fix": {"versions": ["9.9"]},
                                      "dataSource": "https://example.test"},
                    "artifact": {"name": "cpython", "version": "3.12.3"}}]
    blob = json.dumps({"descriptor": {"name": "grype"}, "matches": matches}).encode()
    digest = pins["2.0"]["sha256"]
    (store / (digest + ".grype.json")).write_bytes(blob)
    (store / "index.json").write_text(json.dumps({digest: {
        "qualification_control": True,
        "report_sha256": hashlib.sha256(blob).hexdigest(),
        "covered_components": ["cpython", "sqlite"],
        "db_version": "qualification-fixture",
        "db_built_at": datetime.now(timezone.utc).isoformat()}}))
    monkeypatch.setenv("CSX_APPROVED_ADVISORY_DIR", str(store))
    monkeypatch.setenv("CSX_LAB_QUALIFICATION_CONTROLS", "1")


def _damage_archive(monkeypatch, damage):
    """Make the lab's corrupt-backup hook also damage the archive, so a
    run sees a corrupt primary AND a damaged archive. ``damage`` is
    'corrupt' (garbage bytes), 'migration' (unknown user_version) or
    'schema' (a column dropped from the archive's payments table)."""
    import sqlite3

    from backend.app.lab.adapter import SQLitePayments
    original = SQLitePayments.corrupt_backup

    def corrupt_both(self):
        result = original(self)
        if damage == "corrupt":
            self.archive_path.write_bytes(b"not a sqlite database")
        elif damage == "migration":
            with sqlite3.connect(self.archive_path) as db:
                db.execute("PRAGMA user_version=99")
                db.commit()
        elif damage == "schema":
            with sqlite3.connect(self.archive_path) as db:
                db.execute("ALTER TABLE payments DROP COLUMN amount_cents")
                db.commit()
        else:  # pragma: no cover - test helper guard
            raise ValueError("unknown archive damage: " + damage)
        return result

    monkeypatch.setattr(SQLitePayments, "corrupt_backup", corrupt_both)


def _set_approved_manifest():
    from backend.app.lab.software import approved_manifest, manifest_digest
    return approved_manifest.set(manifest_digest())


# --- Archive fallback through the real workflow -------------------------------

def test_archive_fallback_corrupt_primary_restores_from_archive(tmp_path, monkeypatch):
    """Corrupt primary -> the archive is selected -> restored.

    Mirrors the payments browser 'corrupt' profile on its merits: the
    run recovers, the software selection picks the archive point, the
    service validation passes, and the bundle independently verifies.
    """
    _advisory_fixture(tmp_path, monkeypatch)
    from backend.app.lab.checker import verify_bundle
    from backend.app.lab.software import approved_manifest
    from backend.app.lab.workflow import run_lab
    token = _set_approved_manifest()
    try:
        bundle = run_lab(False, adapter="sqlite",
                         scenario="backup_integrity_failure")
    finally:
        approved_manifest.reset(token)
    assert bundle["independent_check"]["status"] == "verified", bundle
    assert verify_bundle(bundle)["status"] == "verified"
    run = bundle["report"]["runs"][0]
    assert run["outcome"] == "recovered"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_integrity_failed"
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "selected"
    assert fallback["point"] == "archive"
    assert fallback["requirements"]["backup_integrity"] == "verified"
    validation = fallback["independent_validation"]
    assert validation["archive_available"] is True
    assert validation["archive_integrity"] is True
    assert validation["compatibility"] is True
    assert validation["recovery_authority"] is True
    assert validation["security_policies"] is True
    assert [item["point"] for item in fallback["evaluated"]] == ["archive"] * len(
        fallback["evaluated"])
    selection = run["software_selection"]
    assert selection["status"] == "selected"
    assert len(selection["pairs"]) == 6
    assert selection["selected"]["point"] == "archive"
    assert selection["selected"]["release"] == "2.0"
    assert selection["service_validation"]["passed"] is True
    assert run["validation"]["passed"] is True
    assert run["lost_order_ids"] == []


def test_archive_fallback_no_eligible_archive_blocks(tmp_path, monkeypatch):
    """Corrupt primary + no eligible archive -> blocked, reason recorded.

    With no manifest approval (and no advisory coverage) no archive
    pair is eligible, so the integrity gate still blocks the restore
    instead of restoring from an unproven point.
    """
    from backend.app.lab.checker import verify_bundle
    from backend.app.lab.workflow import run_lab
    bundle = run_lab(False, adapter="sqlite",
                     scenario="backup_integrity_failure")
    assert bundle["independent_check"]["status"] == "verified", bundle
    assert verify_bundle(bundle)["status"] == "verified"
    run = bundle["report"]["runs"][0]
    assert run["outcome"] == "blocked"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_integrity_failed"
    # The block itself is recorded as a decision, with the evaluated
    # alternatives and why each was rejected — not a bare blocked reason.
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "blocked"
    assert fallback["point"] is None
    assert fallback["reason"]
    assert fallback["evaluated"]
    assert all(item["point"] == "archive" for item in fallback["evaluated"])
    assert all(item["decision"] != "eligible" for item in fallback["evaluated"])
    assert run["validation"] is None
    assert run["software_selection"] is None


@pytest.mark.parametrize("damage", ["corrupt", "migration", "schema"])
def test_archive_fallback_damaged_archive_blocks(tmp_path, monkeypatch, damage):
    """Corrupt primary + damaged archive -> blocked, decision recorded.

    The damage varies: garbage bytes ('corrupt'), an unknown migration
    revision ('migration'), a dropped payments column ('schema'). In
    every case no archive pair is eligible, the restore is refused, and
    the recorded decision names the failing requirement instead of
    silently falling back to the damaged point."""
    _advisory_fixture(tmp_path, monkeypatch)
    _damage_archive(monkeypatch, damage)
    from backend.app.lab.checker import verify_bundle
    from backend.app.lab.software import approved_manifest
    from backend.app.lab.workflow import run_lab
    token = _set_approved_manifest()
    try:
        bundle = run_lab(False, adapter="sqlite",
                         scenario="backup_integrity_failure")
    finally:
        approved_manifest.reset(token)
    assert bundle["independent_check"]["status"] == "verified", bundle
    assert verify_bundle(bundle)["status"] == "verified"
    run = bundle["report"]["runs"][0]
    assert run["outcome"] == "blocked"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_integrity_failed"
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "blocked"
    assert fallback["point"] is None
    assert fallback["reason"]
    evaluated = [item for item in fallback["evaluated"]
                 if item["release"] == "2.0"]
    assert evaluated and all(
        item["decision"] != "eligible" for item in evaluated)
    if damage == "corrupt":
        assert evaluated[0]["requirements"]["backup_integrity"] in (
            "failed", "unknown")
    elif damage == "migration":
        assert evaluated[0]["requirements"]["migration"] == "failed"
    elif damage == "schema":
        assert evaluated[0]["requirements"]["schema"] != "verified"
    assert run["validation"] is None
    assert run["software_selection"] is None


def test_archive_fallback_policy_rejected_archive_blocks(tmp_path, monkeypatch):
    """Corrupt primary + policy-rejected archive -> blocked, not restored.

    The advisory store carries a high-severity finding for the release
    the archive would pair with, so the mandatory vulnerability policy
    rejects every archive pair even though the archive file itself is
    intact. The decision record names the failed policy."""
    _advisory_fixture(tmp_path, monkeypatch, blocking=True)
    from backend.app.lab.checker import verify_bundle
    from backend.app.lab.software import approved_manifest
    from backend.app.lab.workflow import run_lab
    token = _set_approved_manifest()
    try:
        bundle = run_lab(False, adapter="sqlite",
                         scenario="backup_integrity_failure")
    finally:
        approved_manifest.reset(token)
    assert bundle["independent_check"]["status"] == "verified", bundle
    assert verify_bundle(bundle)["status"] == "verified"
    run = bundle["report"]["runs"][0]
    assert run["outcome"] == "blocked"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_integrity_failed"
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "blocked"
    assert fallback["point"] is None
    evaluated = [item for item in fallback["evaluated"]
                 if item["release"] == "2.0"]
    assert evaluated and all(
        item["decision"] != "eligible" for item in evaluated)
    assert evaluated[0]["requirements"]["vulnerability_policy"] == "failed"
    assert run["validation"] is None
    assert run["software_selection"] is None


def test_valid_primary_backup_uses_no_fallback(tmp_path, monkeypatch):
    """Valid primary backup -> restored from the primary, no fallback.

    The protected run recovers from the 'backup' point and records no
    archive_fallback entry at all: the fallback path is only entered
    when the primary actually fails integrity."""
    _advisory_fixture(tmp_path, monkeypatch)
    from backend.app.lab.checker import verify_bundle
    from backend.app.lab.software import approved_manifest
    from backend.app.lab.workflow import run_lab
    token = _set_approved_manifest()
    try:
        bundle = run_lab(True, adapter="sqlite", scenario="data_deletion")
    finally:
        approved_manifest.reset(token)
    assert bundle["independent_check"]["status"] == "verified", bundle
    assert verify_bundle(bundle)["status"] == "verified"
    protected = bundle["report"]["runs"][1]
    assert protected["outcome"] == "recovered"
    assert "archive_fallback" not in protected["scenario_evidence"]
    assert protected["software_selection"]["selected"]["point"] == "backup"
    assert protected["software_selection"]["selected"]["release"] == "2.0"


def test_archive_fallback_postgres_has_no_archive_so_still_blocks():
    """Regression guard: the Postgres adapter offers no archive points,
    so its corrupt-backup run still blocks (unchanged behaviour)."""
    from backend.app.lab.checker import verify_bundle
    from backend.app.lab.workflow import run_lab
    bundle = run_lab(False, adapter="postgres", backend="local",
                     scenario="backup_integrity_failure")
    assert bundle["independent_check"]["status"] == "verified", bundle
    assert verify_bundle(bundle)["status"] == "verified"
    run = bundle["report"]["runs"][0]
    assert run["outcome"] == "blocked"
    assert run["scenario_evidence"]["blocked_reason"] == "backup_integrity_failed"
    assert run["validation"] is None


def test_sqlite_restore_from_point_unknown_refused():
    from backend.app.lab.adapter import SQLitePayments
    with SQLitePayments(False) as adapter:
        adapter.backup()
        with pytest.raises(ValueError):
            adapter.restore_from_point("no-such-point")


def test_postgres_restore_from_point_refused():
    from backend.app.lab.postgres_adapter import PostgresPayments
    adapter = PostgresPayments(False)
    with pytest.raises(ValueError):
        adapter.restore_from_point("archive")


# --- Recovery executions over the API ----------------------------------------

def _setup_selection(workspace, approve=True, fallback=None, alternative_id="backup-a"):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    _inventory_id, _contract_id, analysis_id = _seed_analysis(factory, user_id)
    selection = _make_selection(client, analysis_id, alternative_id=alternative_id)
    if approve:
        selection = _approve_selection(client, selection["id"], fallback=fallback)
    return client, app, settings, tmp_path, selection


def _seed_lab_run(factory, user_id):
    """A LabRun row holding a real recorded lab bundle, so lab-sourced
    selections can name its software-selection pairs."""
    from backend.app.database import LabRun
    from backend.app.lab.workflow import run_lab
    bundle = run_lab(False)
    with factory() as db:
        run = LabRun(status=bundle["independent_check"]["status"],
                     result=bundle, created_by=user_id)
        db.add(run)
        db.commit()
        return run.id


def _make_lab_selection(client, lab_run_id, alternative_id):
    result = client.post("/api/recovery-selections",
                         json={"source": "lab", "lab_run_id": lab_run_id,
                               "alternative_id": alternative_id,
                               "rationale": "test execution binding"})
    assert result.status_code == 201, result.text
    return result.json()


def _setup_lab_selection(workspace, alternative_id, approve=True, fallback=None):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory, user_id = _factory_user(app)
    lab_run_id = _seed_lab_run(factory, user_id)
    selection = _make_lab_selection(client, lab_run_id, alternative_id)
    if approve:
        selection = _approve_selection(client, selection["id"], fallback=fallback)
    return client, app, settings, tmp_path, selection, lab_run_id


def _evaluate_and_restore(client, selection_id, scenario="data_deletion"):
    evaluated = client.post(
        f"/api/recovery-selections/{selection_id}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection_id}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    restored = client.post(
        f"/api/recovery-selections/{selection_id}/executions/{execution_id}/restore",
        json={"scenario": scenario})
    assert restored.status_code == 200, restored.text
    return evaluated, restored.json()


def test_evaluate_sqlite_records_predicted_rto(tmp_path, monkeypatch, workspace):
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["status"] == "evaluating"
    assert body["progress"] == 100
    assert body["adapter"] == "sqlite"
    assert body["data_loss"]["predicted_rto_ms"] is not None
    assert body["data_loss"]["predicted_rto_ms"] >= 0
    assert body["data_loss"]["predicted_rows_lost"] == 0
    assert body["data_loss"]["selected_point"] == "backup"
    assert body["data_loss"]["selected_release"] == "2.0"
    assert body["detail"]["evaluation"]["prediction"]["verdict"] in (
        "recoverable", "unrecoverable")
    assert "production" not in json.dumps(body).lower()


def test_evaluate_bad_adapter_is_422(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "oracle"})
    assert result.status_code == 422


def test_evaluate_unknown_selection_is_404(workspace):
    client, _app, _settings, _tmp = workspace
    sign_in(client)
    result = client.post(
        "/api/recovery-selections/no-such-selection/executions/evaluate",
        json={"adapter": "sqlite"})
    assert result.status_code == 404


def test_evaluate_postgres_without_docker_is_unsupported(workspace, monkeypatch):
    monkeypatch.setattr(postgres_adapter, "docker_available", lambda: False)
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "postgres"})
    assert result.status_code == 201, result.text
    body = result.json()
    assert body["status"] == "unsupported"
    assert "Docker" in (body["error"] or "")


def test_full_restore_flow_sqlite_then_validate_then_export(tmp_path, monkeypatch, workspace):
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    # Restore before approval is refused.
    refused = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert refused.status_code == 409, refused.text
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    restored = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert restored.status_code == 200, restored.text
    body = restored.json()
    assert body["status"] == "succeeded"
    assert body["progress"] == 100
    assert body["duration_ms"] is not None and body["duration_ms"] > 0
    assert body["data_loss"]["measured_rows_lost"] == 0
    assert body["data_loss"]["lost_order_ids"] == []
    assert body["data_loss"]["bytes_lost"] is None
    assert body["data_loss"]["rpo_measured_rows"] == 0
    report = body["detail"]["lab_report"]
    assert report["runs"][-1]["outcome"] == "recovered"
    assert report["runs"][-1]["validation"]["passed"] is True
    assert report["runs"][0]["outcome"] == "recovery_failed"  # baseline control, preserved as evidence
    assert body["detail"]["lab_independent_check"]["status"] == "verified"
    assert body["validation"] is None  # independent validation is separate
    validated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/validate")
    assert validated.status_code == 200, validated.text
    validation = validated.json()["validation"]
    assert validation["passed"] is True
    assert validation["bundle_check"]["status"] == "verified"
    assert validation["business_validation"]["passed"] is True
    exported = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/export")
    assert exported.status_code == 200
    assert "attachment" in exported.headers["content-disposition"]
    assert "recovery-execution-" in exported.headers["content-disposition"]
    payload = exported.json()
    assert payload["id"] == execution_id
    assert payload["detail"]["lab_report"]["runs"][-1]["outcome"] == "recovered"
    listed = client.get(
        f"/api/recovery-selections/{selection['id']}/executions").json()
    assert [item["id"] for item in listed["items"]] == [execution_id]


def test_restore_backup_integrity_failure_restores_from_archive_via_api(
        tmp_path, monkeypatch, workspace):
    """Archive fallback through the real execution API: corrupt primary
    -> the approved execution restores from the eligible archive, and
    the selection decision (with its independent validation) is in the
    recorded execution detail.

    Task A2B: the fallback is AUTHORIZED here — the owner's approval
    explicitly covers 2.0@archive. Without that authorization the
    same run blocks (see
    test_archive_fallback_blocked_without_authorization)."""
    client, app, settings, _tmp, selection = _setup_selection(
        workspace, fallback="2.0@archive")
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    restored = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "backup_integrity_failure"})
    assert restored.status_code == 200, restored.text
    body = restored.json()
    assert body["status"] == "succeeded"
    assert body["data_loss"]["measured_rows_lost"] == 0
    assert body["detail"]["lab_independent_check"]["status"] == "verified"
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "recovered"
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "selected"
    assert fallback["point"] == "archive"
    validation = fallback["independent_validation"]
    assert validation["archive_integrity"] is True
    assert validation["compatibility"] is True
    assert validation["recovery_authority"] is True
    assert validation["security_policies"] is True
    # Task A2B: the binding record says what was approved vs what ran.
    binding = body["detail"]["binding"]
    assert binding["approved_alternative_id"] == "backup-a"
    assert binding["required_pair"] is None
    assert binding["executed_pair"] == {"release": "2.0", "point": "archive"}
    assert binding["executed_point"] == "archive"
    assert binding["fallback_used"] is True
    assert binding["fallback_authorized_by"] == "approval"


def test_restore_backup_integrity_failure_blocks_without_eligible_archive_via_api(
        workspace):
    """Archive fallback through the real execution API, blocked case: no
    manifest approval and no advisory coverage, so no archive is
    eligible — the execution is recorded 'blocked' with the decision
    and its evidence, and nothing is restored."""
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    restored = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "backup_integrity_failure"})
    assert restored.status_code == 200, restored.text
    body = restored.json()
    assert body["status"] == "blocked"
    assert "blocked" in (body["error"] or "")
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "blocked"
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "blocked"
    assert fallback["point"] is None
    assert fallback["evaluated"]


# --- Task A2B: execution bound to the approved selection -------------------

def test_lab_selection_backup_executes_backup_point(tmp_path, monkeypatch, workspace):
    """A2B: a lab selection for 2.0@backup executes the backup point —
    the approved pair is the executed pair, with no fallback."""
    client, _app, _settings, _tmp, selection, _run = _setup_lab_selection(
        workspace, "2.0@backup")
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated, body = _evaluate_and_restore(client, selection["id"])
    assert evaluated["data_loss"]["selected_point"] == "backup"
    assert evaluated["data_loss"]["selected_release"] == "2.0"
    assert evaluated["data_loss"]["predicted_rto_ms"] is not None
    assert body["status"] == "succeeded"
    assert body["detail"]["lab_independent_check"]["status"] == "verified"
    binding = body["detail"]["binding"]
    assert binding["approved_alternative_id"] == "2.0@backup"
    assert binding["required_pair"] == {"release": "2.0", "point": "backup"}
    assert binding["executed_pair"] == {"release": "2.0", "point": "backup"}
    assert binding["executed_point"] == "backup"
    assert binding["fallback_used"] is False
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "recovered"
    records = run["validation"]["records"]
    assert records["orders"] == [[1, "customer-a", 1250], [2, "customer-b", 2750]]
    assert records["payments"] == [[1, 1250], [2, 2750]]


def test_lab_selection_archive_executes_archive_point(tmp_path, monkeypatch, workspace):
    """A2B: a lab selection for 2.0@archive executes the archive point
    even with a healthy primary — different alternatives produce their
    corresponding recovery results. The recorded software selection
    stays the unconstrained assessment (the independent checker still
    recomputes the freshest eligible winner); the binding record is
    what says the archive actually ran."""
    client, _app, _settings, _tmp, selection, _run = _setup_lab_selection(
        workspace, "2.0@archive")
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated, body = _evaluate_and_restore(client, selection["id"])
    assert evaluated["data_loss"]["selected_point"] == "archive"
    assert evaluated["data_loss"]["selected_release"] == "2.0"
    assert body["status"] == "succeeded"
    assert body["detail"]["lab_independent_check"]["status"] == "verified"
    binding = body["detail"]["binding"]
    assert binding["approved_alternative_id"] == "2.0@archive"
    assert binding["required_pair"] == {"release": "2.0", "point": "archive"}
    assert binding["executed_pair"] == {"release": "2.0", "point": "archive"}
    assert binding["executed_point"] == "archive"
    assert binding["fallback_used"] is False
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "recovered"
    # The assessment still names the freshest eligible pair (backup);
    # the binding record, not the assessment, is the executed point.
    assert run["software_selection"]["selected"]["point"] == "backup"
    # The baseline control stays the legacy recovery (it fails, as the
    # independent checker expects) and is labelled as the control: the
    # binding constrains the protected execution only.
    baseline = body["detail"]["lab_report"]["runs"][0]
    assert baseline["outcome"] == "recovery_failed"
    assert baseline["scenario_evidence"]["binding"]["control"] is True
    assert baseline["scenario_evidence"]["binding"]["executed_point"] is None
    records = run["validation"]["records"]
    assert records["orders"] == [[1, "customer-a", 1250], [2, "customer-b", 2750]]


def test_analysis_selection_removed_plan_rejected(workspace):
    """A2B: an approved analysis alternative that no longer exists in
    its source analysis is refused at evaluate time (409), before
    anything is recorded or run."""
    client, app, _settings, _tmp, selection = _setup_selection(workspace)
    factory, _user_id = _factory_user(app)
    with factory() as db:
        analysis = db.get(Analysis, selection["analysis_id"])
        result = json.loads(json.dumps(analysis.result))
        result["recovery_plans"] = [p for p in result["recovery_plans"]
                                    if p.get("backup_id") != "backup-a"]
        analysis.result = result
        db.commit()
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 409, evaluated.text
    assert "no longer a recovery plan" in evaluated.text


def test_lab_selection_removed_pair_rejected(workspace):
    """A2B: the same refusal for a lab alternative whose pair was
    removed from the source run's recorded pairs."""
    from backend.app.database import LabRun
    client, app, _settings, _tmp, selection, lab_run_id = _setup_lab_selection(
        workspace, "2.0@backup")
    factory, _user_id = _factory_user(app)
    with factory() as db:
        run = db.get(LabRun, lab_run_id)
        result = json.loads(json.dumps(run.result))
        for exercise in result["report"]["runs"]:
            pairs = (exercise.get("software_selection") or {}).get("pairs") or []
            exercise["software_selection"]["pairs"] = [
                p for p in pairs
                if not (p.get("release") == "2.0" and p.get("point") == "backup")]
        run.result = result
        db.commit()
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 409, evaluated.text
    assert "no longer a recorded pair" in evaluated.text


def test_infeasible_analysis_alternative_rejected(workspace):
    """A2B: an approved alternative recorded as infeasible in its
    source analysis is refused (409) — feasibility is re-checked at
    execution time, not just at selection time."""
    client, _app, _settings, _tmp, selection = _setup_selection(
        workspace, alternative_id="backup-b")
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 409, evaluated.text
    assert "not feasible" in evaluated.text


def test_archive_fallback_blocked_without_authorization(tmp_path, monkeypatch, workspace):
    """A2B: a corrupt primary with an eligible archive but NO authorized
    fallback now blocks — the archive is eligible, the approval does
    not cover it, and no separate approved selection names it."""
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    _evaluated, body = _evaluate_and_restore(
        client, selection["id"], scenario="backup_integrity_failure")
    assert body["status"] == "blocked"
    assert "not authorized" in (body["error"] or "")
    binding = body["detail"]["binding"]
    assert binding["approved_alternative_id"] == "backup-a"
    assert binding["required_pair"] is None
    assert binding["executed_point"] is None
    assert binding["fallback_used"] is False
    assert "not authorized" in (binding["fallback_reason"] or "")
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "blocked"
    # The archive WAS eligible — the block is the authorization, not
    # the eligibility.
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "selected"
    assert fallback["point"] == "archive"


def test_archive_fallback_succeeds_with_separately_approved_selection(
        tmp_path, monkeypatch, workspace):
    """A2B: the same corrupt primary restores from the archive when a
    separate approved lab selection names the archive pair."""
    client, app, _settings, _tmp, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    lab_run_id = _seed_lab_run(factory, user_id)
    fallback_selection = _make_lab_selection(client, lab_run_id, "2.0@archive")
    _approve_selection(client, fallback_selection["id"])
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    _evaluated, body = _evaluate_and_restore(
        client, selection["id"], scenario="backup_integrity_failure")
    assert body["status"] == "succeeded"
    binding = body["detail"]["binding"]
    assert binding["executed_point"] == "archive"
    assert binding["executed_pair"] == {"release": "2.0", "point": "archive"}
    assert binding["fallback_used"] is True
    assert binding["fallback_authorized_by"].startswith("separate_selection:")
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "recovered"
    fallback = run["scenario_evidence"]["archive_fallback"]
    assert fallback["decision"] == "selected"


def test_approve_with_unknown_fallback_rejected(workspace):
    """A2B: the approve-time fallback must name a real lab pair —
    unknown releases, unknown points and malformed values are refused,
    and the selection stays approvable without one."""
    client, _app, _settings, _tmp, selection = _setup_selection(
        workspace, approve=False)
    for bad in ("9.9@backup", "2.0@nope", "not-a-pair", "@backup", "2.0@"):
        result = client.post(
            f"/api/recovery-selections/{selection['id']}/approve",
            json={"fallback_alternative_id": bad})
        assert result.status_code == 422, (bad, result.text)
    approved = _approve_selection(client, selection["id"])
    assert approved["status"] == "approved"
    assert "approved_fallback_alternative_id" not in (approved.get("detail") or {})


def test_approve_lab_selection_with_unknown_fallback_is_404(workspace):
    """A2B: for a lab selection the fallback must be a pair recorded in
    the same lab run; a covered fallback is recorded in the detail."""
    client, _app, _settings, _tmp, selection, _run = _setup_lab_selection(
        workspace, "2.0@backup", approve=False)
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/approve",
        json={"fallback_alternative_id": "2.0@nope"})
    assert result.status_code == 404, result.text
    approved = _approve_selection(client, selection["id"], fallback="2.0@archive")
    assert approved["status"] == "approved"
    assert approved["detail"]["approved_fallback_alternative_id"] == "2.0@archive"


def test_interrupted_restore_records_failed_not_success(monkeypatch, workspace):
    """Task A2: interrupted recovery never publishes a false success.

    A deadline trip mid-run records the execution 'failed' with the
    interruption named, never 'succeeded', and the recorded evidence
    still shows the run did not recover."""
    from backend.app.lab.adapter import SQLitePayments
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    monkeypatch.setattr(SQLitePayments, "DEFAULT_DEADLINE_SECONDS", 0)
    restored = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert restored.status_code == 200, restored.text
    body = restored.json()
    assert body["status"] == "failed"
    assert body["status"] != "succeeded"
    assert "deadline" in (body["error"] or "").lower()
    assert body["duration_ms"] is not None and body["duration_ms"] >= 0
    run = body["detail"]["lab_report"]["runs"][-1]
    assert run["outcome"] == "deadline_exceeded"
    assert run["validation"] is None


def test_duplicate_restore_on_same_execution_is_409(tmp_path, monkeypatch, workspace):
    """Task A2: repeated restore requests cannot cause duplicate
    restoration. A second restore on the same execution is refused,
    the first result stands, and exactly one restore audit event
    exists."""
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    first = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert first.status_code == 200, first.text
    assert first.json()["status"] == "succeeded"
    first_body = first.json()
    second = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert second.status_code == 409, second.text
    again = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert again["status"] == "succeeded"
    assert again["duration_ms"] == first_body["duration_ms"]
    with app.state.session_factory() as db:
        rows = db.scalars(select(Audit).where(
            Audit.action == "recovery_execution.restored",
            Audit.target_id == execution_id)).all()
    assert len(rows) == 1


def test_restore_requires_approved_selection(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace, approve=False)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/approve")
    assert approved.status_code == 200, approved.text
    refused = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/restore",
        json={"scenario": "data_deletion"})
    assert refused.status_code == 409, refused.text


def test_restore_bad_scenario_is_422(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/approve")
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/restore",
        json={"scenario": "no-such-scenario"})
    assert result.status_code == 422


def test_restore_postgres_without_docker_is_unsupported(workspace, monkeypatch):
    monkeypatch.setattr(postgres_adapter, "docker_available", lambda: False)
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    with factory() as db:
        record = RecoveryExecution(selection_id=selection["id"], adapter="postgres",
                                   status="approved", created_by=user_id)
        db.add(record)
        db.commit()
        execution_id = record.id
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["status"] == "unsupported"
    assert "Docker" in (body["error"] or "")


def test_cancel_evaluating_then_terminal_cancel_is_409(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    again = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/cancel")
    assert again.status_code == 409
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/approve")
    assert approved.status_code == 409


def test_validate_before_success_is_409(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/validate")
    assert result.status_code == 409


def test_collaborator_cannot_approve_or_restore_or_cancel(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    for action in ("approve", "cancel"):
        result = client.post(
            f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/{action}")
        assert result.status_code == 403, (action, result.text)
    result = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{evaluated['id']}/restore",
        json={"scenario": "data_deletion"})
    assert result.status_code == 403, result.text


def test_unknown_execution_is_404(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    result = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/no-such-execution")
    assert result.status_code == 404


# --- Migration 0016 -----------------------------------------------------------

def test_migration_head_is_0019_upgrade_downgrade_reupgrade(tmp_path):
    """0019 (merged chain): upgrade to 0019 creates the table, downgrade
    to 0018 drops it, upgrade to the current head (0022: 0019 + 0020
    notifications + 0021 job retry + 0022 search indexes) restores
    it, autogenerate diff empty at head with all gaps modules registered."""
    from alembic import command
    from alembic.autogenerate import compare_metadata
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from sqlalchemy import create_engine

    from backend.app.database import Base

    root = Path("backend").resolve().parents[0]
    url = f"sqlite:///{tmp_path / 'fresh-0019.db'}"
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "backend/migrations"))
    cfg.attributes["database_url"] = url

    def version_num():
        with create_engine(url).connect() as connection:
            return connection.execute(
                text("SELECT version_num FROM alembic_version")).scalar_one()

    def has_table():
        with create_engine(url).connect() as connection:
            return connection.execute(text(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' "
                "AND name='recovery_executions'")).scalar_one() == 1

    command.upgrade(cfg, "0019")
    assert version_num() == "0019"
    assert has_table()
    command.downgrade(cfg, "0018")
    assert version_num() == "0018"
    assert not has_table()
    command.upgrade(cfg, "head")
    assert version_num() == "0023"
    assert has_table()
    with create_engine(url).connect() as connection:
        diffs = compare_metadata(
            MigrationContext.configure(connection, opts={"compare_type": True}),
            Base.metadata)
    # Integration fix (coordinator): the retry track's 0021 index is now
    # attached on the ORM side too (gaps_retry._attach_retry_columns),
    # so no residual is permitted at all — the diff must be empty.
    assert diffs == [], diffs


# --- Task R01: recovery selection staleness protection --------------------

def _r01_restore_attempt(client, selection_id):
    """Evaluate + approve the execution, then attempt the restore and
    return (restore_response, execution_id) — no status assertion, the
    caller asserts 200 or 409."""
    evaluated = client.post(
        f"/api/recovery-selections/{selection_id}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 201, evaluated.text
    execution_id = evaluated.json()["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection_id}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    restored = client.post(
        f"/api/recovery-selections/{selection_id}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    return restored, execution_id


def _r01_selection_state(factory, selection_id):
    with factory() as db:
        row = db.get(RecoverySelection, selection_id)
        return {"status": row.status, "approved_by": row.approved_by,
                "approved_at": row.approved_at, "detail": dict(row.detail or {})}


def _r01_execution_state(factory, execution_id):
    with factory() as db:
        row = db.get(RecoveryExecution, execution_id)
        return {"status": row.status, "detail": dict(row.detail or {})}


def _r01_stale_audits(factory, selection_id):
    with factory() as db:
        return [dict(r.details or {}) for r in db.scalars(select(Audit).where(
            Audit.action == "recovery_selection.stale",
            Audit.target_id == selection_id)).all()]


def test_r01_fresh_approved_selection_restores(tmp_path, monkeypatch, workspace):
    """R01: a fresh approved selection restores, and the approval
    recorded a fingerprint of the blessed state."""
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    state = _r01_selection_state(factory, selection["id"])
    assert state["status"] == "approved"
    fingerprint = (state["detail"] or {}).get("approval_fingerprint")
    assert isinstance(fingerprint, dict), state["detail"]
    assert fingerprint["source"] == "analysis"
    assert fingerprint["analysis_result_sha256"]
    assert fingerprint["analysis_status"] == "holds_within_bounds"
    assert fingerprint["analysis_flagged_stale"] is False
    assert fingerprint["snapshot_payload_sha256"]
    assert fingerprint["contract_version"] == 1
    assert fingerprint["contract_body_sha256"]
    assert fingerprint["policies_sha256"]
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 200, restored.text
    assert restored.json()["status"] == "succeeded"
    assert _r01_selection_state(factory, selection["id"])["status"] == "approved"
    assert _r01_stale_audits(factory, selection["id"]) == []


def test_r01_flagged_stale_assessment_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01: flagging the source assessment stale after approval blocks
    the restore with 409, flips the selection back to 'selected', and
    audits the reason — the execution stays approved, nothing runs."""
    from backend.app.data_collection.service import _mark_flagged_analyses_stale
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    with factory() as db:
        contract_id = db.get(RecoverySelection, selection["id"]).contract_id
        marked = _mark_flagged_analyses_stale(db, [contract_id], "r01-probe-run", user_id)
        assert marked, "expected the assessment to be flagged stale"
        db.commit()
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    assert "flagged stale" in restored.text
    assert "fresh approval" in restored.text
    state = _r01_selection_state(factory, selection["id"])
    assert state["status"] == "selected"
    assert state["approved_by"] is None and state["approved_at"] is None
    assert _r01_execution_state(factory, execution_id)["status"] == "approved"
    # Evaluate stored its prediction; the refused restore stored
    # nothing — no lab report, no binding record.
    detail = _r01_execution_state(factory, execution_id)["detail"]
    assert set(detail) == {"evaluation"}, detail.keys()
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    assert any("flagged stale" in r for r in audits[0]["reasons"])


def test_r01_changed_contract_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01: updating the recovery contract through the real PUT after
    approval blocks the restore — the contract changed and the update
    also flagged the assessment stale, and both reasons are audited."""
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    contract = client.get(f"/api/contracts/{selection['contract_id']}").json()
    with factory() as db:
        snapshot_id = db.get(Analysis, selection["analysis_id"]).snapshot_id
        # The PUT validates workload/backup/key/principal references
        # against the inventory payload, so seed matching resources.
        inventory = db.get(Inventory, snapshot_id)
        inventory.payload = {
            "resources": [
                {"id": "i-payments", "type": "ec2_instance"},
                {"id": "rp-a", "type": "recovery_point"},
                {"id": "key-x", "type": "kms_key"}],
            "principals": [
                {"arn": "arn:aws:iam::123456789012:user/devops"},
                {"arn": "arn:aws:iam::123456789012:role/recovery"}],
            "relationships": [], "gaps": []}
        db.commit()
    body = {"name": "seed contract", "snapshot_id": snapshot_id,
            "workload_id": "i-payments",
            "compromised_principal_arn": "arn:aws:iam::123456789012:user/devops",
            "recovery_principal_arn": "arn:aws:iam::123456789012:role/recovery",
            "backup_ids": ["rp-a"], "required_key_ids": ["key-x"],
            "rpo_minutes": 30, "incident_at": "2026-11-29T10:00:00Z",
            "destination": {"account_id": "123456789012", "region": "ap-south-1",
                            "restore_role_arn": "arn:aws:iam::123456789012:role/recovery"},
            "validation": {"description": "Restore i-payments from rp-a and validate",
                           "evidence_status": "declared"}}
    updated = client.put(f"/api/contracts/{selection['contract_id']}", json=body,
                         headers={"If-Match": str(contract["version"])})
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == contract["version"] + 1
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    reasons = audits[0]["reasons"]
    assert any("recovery contract changed" in r for r in reasons), reasons
    assert any("flagged stale" in r for r in reasons), reasons
    assert any("assessed snapshot changed" in r for r in reasons), reasons
    assert _r01_selection_state(factory, selection["id"])["status"] == "selected"


def test_r01_changed_security_policy_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01: creating a containment policy for the contract after
    approval blocks the restore — the security policy changed."""
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    created = client.post("/api/containment-policies", json={
        "contract_id": selection["contract_id"], "name": "r01 policy",
        "operations": ["isolate"]})
    assert created.status_code == 201, created.text
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    assert any("security policy changed" in r for r in audits[0]["reasons"]), audits
    assert _r01_selection_state(factory, selection["id"])["status"] == "selected"
    assert _r01_execution_state(factory, execution_id)["status"] == "approved"


def test_r01_newer_assessment_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01: a newer assessment of the same contract supersedes the one
    the approval blessed, so the restore is refused until fresh
    approval."""
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    with factory() as db:
        original = db.get(Analysis, selection["analysis_id"])
        newer = Analysis(contract_id=original.contract_id,
                         snapshot_id=original.snapshot_id,
                         contract_version=original.contract_version,
                         contract_snapshot={}, bounds={},
                         status="holds_within_bounds",
                         result=original.result, summary={},
                         coverage=[], created_by=user_id)
        db.add(newer)
        db.commit()
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    assert any("newer assessment" in r for r in audits[0]["reasons"]), audits


def test_r01_new_evidence_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01: new evidence submitted for the assessed snapshot after
    approval blocks the restore."""
    from backend.app.database import EvidenceSource, EvidenceSubmission
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    with factory() as db:
        analysis = db.get(Analysis, selection["analysis_id"])
        source = EvidenceSource(name="r01 source", account_id="123456789012",
                                regions=["eu-west-1"], created_by=user_id)
        db.add(source)
        db.flush()
        db.add(EvidenceSubmission(source_id=source.id, sequence=1,
                                  inventory_id=analysis.snapshot_id,
                                  idempotency_key="r01-evidence-1",
                                  payload_sha256="0" * 64, created_by=user_id))
        db.commit()
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    assert any("new evidence submitted" in r for r in audits[0]["reasons"]), audits


def test_r01_missing_fingerprint_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01 (fail-closed): a selection approved before this protection
    — simulated by stripping the fingerprint — is stale until it is
    freshly approved."""
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    with factory() as db:
        row = db.get(RecoverySelection, selection["id"])
        detail = dict(row.detail or {})
        assert "approval_fingerprint" in detail
        del detail["approval_fingerprint"]
        row.detail = detail
        db.commit()
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    assert "no approval fingerprint" in restored.text
    assert _r01_selection_state(factory, selection["id"])["status"] == "selected"


def test_r01_fresh_approval_after_stale_permits_restore(tmp_path, monkeypatch, workspace):
    """R01: after a stale refusal flips the selection back to
    'selected', a fresh approval re-fingerprints the current state and
    the restore succeeds on the same approved execution."""
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    created = client.post("/api/containment-policies", json={
        "contract_id": selection["contract_id"], "name": "r01 policy",
        "operations": ["isolate"]})
    assert created.status_code == 201, created.text
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    assert _r01_selection_state(factory, selection["id"])["status"] == "selected"
    reapproved = _approve_selection(client, selection["id"])
    assert reapproved["status"] == "approved"
    fingerprint = (reapproved["detail"] or {}).get("approval_fingerprint")
    assert isinstance(fingerprint, dict)
    restored = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert restored.status_code == 200, restored.text
    assert restored.json()["status"] == "succeeded"
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1


def test_r01_rejected_restore_has_no_side_effects(tmp_path, monkeypatch, workspace):
    """R01: a stale refusal runs nothing — the execution keeps no lab
    evidence, no second execution appears, and the source rows are
    untouched apart from the selection's status flip."""
    client, app, settings, tmp_path, selection = _setup_selection(workspace)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    with factory() as db:
        before = db.get(Analysis, selection["analysis_id"])
        before_result = dict(before.result or {})
        before_status = before.status
    created = client.post("/api/containment-policies", json={
        "contract_id": selection["contract_id"], "name": "r01 policy",
        "operations": ["isolate"]})
    assert created.status_code == 201, created.text
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    state = _r01_execution_state(factory, execution_id)
    assert state["status"] == "approved"
    assert "lab_report" not in state["detail"]
    assert "binding" not in state["detail"]
    with factory() as db:
        executions = db.scalars(select(RecoveryExecution).where(
            RecoveryExecution.selection_id == selection["id"])).all()
        assert len(executions) == 1
        after = db.get(Analysis, selection["analysis_id"])
        assert dict(after.result or {}) == before_result
        assert after.status == before_status


def test_r01_lab_selection_fresh_restores_and_changed_run_blocks(
        tmp_path, monkeypatch, workspace):
    """R01: a fresh approved lab selection restores from its pair; a
    lab run whose recorded result changed after approval is stale,
    while the A2B binding still passes (the pairs are untouched)."""
    client, app, settings, tmp_path, selection, lab_run_id = _setup_lab_selection(
        workspace, "2.0@backup")
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 200, restored.text
    assert restored.json()["status"] == "succeeded"

    # Second selection on the same signed-in client: seed it directly
    # instead of re-running _setup_lab_selection, which signs in again.
    lab_run_id = _seed_lab_run(factory, user_id)
    selection = _make_lab_selection(client, lab_run_id, "2.0@backup")
    selection = _approve_selection(client, selection["id"])
    from backend.app.database import LabRun
    with factory() as db:
        run = db.get(LabRun, lab_run_id)
        result = dict(run.result or {})
        result["r01_probe"] = "changed after approval"
        run.result = result
        db.commit()
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    assert any("lab run result changed" in r for r in audits[0]["reasons"]), audits


def test_r01_manifest_change_blocks_restore(tmp_path, monkeypatch, workspace):
    """R01: the approved lab trust-manifest revision changing after
    the selection was approved is a security-policy change — the
    restore is refused. (Approving the manifest after the selection,
    the normal flow, is NOT stale — see
    test_r01_fresh_approved_selection_restores.)"""
    from backend.app.lab import software
    client, app, settings, tmp_path, selection = _setup_selection(
        workspace, approve=False)
    factory, user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    digest_v1 = _approve_lab_manifest(client)
    selection = _approve_selection(client, selection["id"])
    fingerprint = (selection["detail"] or {}).get("approval_fingerprint")
    assert fingerprint and fingerprint["manifest_sha256"] == digest_v1
    digest_v2 = "f" * 64
    monkeypatch.setattr(software, "manifest_digest", lambda: digest_v2)
    approved = client.post("/api/lab/manifest/approve", json={"sha256": digest_v2})
    assert approved.status_code == 200, approved.text
    restored, execution_id = _r01_restore_attempt(client, selection["id"])
    assert restored.status_code == 409, restored.text
    audits = _r01_stale_audits(factory, selection["id"])
    assert len(audits) == 1
    assert any("lab trust manifest" in r for r in audits[0]["reasons"]), audits


# --- Task R02: cancellation during an actively running recovery ---------

def _r02_audit_actions(client, execution_id):
    """Audit actions recorded against one execution, via the API."""
    result = client.get("/api/audit", params={"q": execution_id})
    assert result.status_code == 200, result.text
    return [item["action"] for item in result.json()["items"]]


def _r02_block_adapter_once(monkeypatch, method):
    """Patch one SQLitePayments step to block exactly once (first call),
    signalling through events. Returns (entered, release)."""
    entered = threading.Event()
    release = threading.Event()
    calls = {"n": 0}
    original = getattr(SQLitePayments, method)

    def blocked(self):
        calls["n"] += 1
        if calls["n"] == 1:
            entered.set()
            assert release.wait(timeout=30), "%s was never released" % method
        return original(self)

    monkeypatch.setattr(SQLitePayments, method, blocked)
    return entered, release


def _r02_wait_status(client, selection_id, execution_id, want, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        got = client.get(
            f"/api/recovery-selections/{selection_id}/executions/{execution_id}")
        if got.status_code == 200 and got.json()["status"] == want:
            return True
        time.sleep(0.05)
    return False


def _r02_approved_execution(client, selection_id):
    """Evaluate + approve, returning the execution id."""
    evaluated = client.post(
        f"/api/recovery-selections/{selection_id}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 201, evaluated.text
    execution_id = evaluated.json()["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection_id}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    return execution_id


def _r02_start_restore(client, selection_id, execution_id):
    """Start a restore in a background thread; returns (thread, result)."""
    result = {}

    def run_restore():
        result["response"] = client.post(
            f"/api/recovery-selections/{selection_id}/executions/{execution_id}/restore",
            json={"scenario": "data_deletion"})

    thread = threading.Thread(target=run_restore, daemon=True)
    thread.start()
    return thread, result


def test_r02_cancel_running_restore_stops_and_publishes_nothing(
        tmp_path, monkeypatch, workspace):
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    execution_id = _r02_approved_execution(client, selection["id"])
    # The lab's workload and backup are disposable copies; the source
    # selection must survive the cancellation untouched.
    factory, _user_id = _factory_user(app)
    with factory() as db:
        before = db.get(RecoverySelection, selection["id"])
        selection_before = (before.status,
                            json.dumps(before.detail, sort_keys=True))
    entered, release = _r02_block_adapter_once(monkeypatch, "restore")
    thread, result = _r02_start_restore(client, selection["id"], execution_id)
    assert entered.wait(timeout=15), "restore never reached the blocked step"
    assert _r02_wait_status(client, selection["id"], execution_id, "running"), \
        "execution never showed running"
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
    assert cancelled.status_code == 202, cancelled.text
    assert cancelled.json()["status"] == "running"
    assert cancelled.json()["detail"]["cancel_requested"] is True
    assert _r02_audit_actions(client, execution_id).count(
        "recovery_execution.cancel_requested") == 1
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive(), "restore thread did not finish"
    assert result["response"].status_code == 200, result["response"].text
    assert result["response"].json()["status"] == "cancelled"
    final = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert final["status"] == "cancelled"
    assert "cancelled" in (final.get("error") or "").lower()
    assert "lab_report" not in (final.get("detail") or {})
    assert final["finished_at"] is not None
    actions = _r02_audit_actions(client, execution_id)
    assert actions.count("recovery_execution.cancelled") == 1
    assert "recovery_execution.restored" not in actions
    # The disposable temp dir the lab built is gone with the run.
    assert glob.glob(os.path.join(tempfile.gettempdir(), "csx-exercise-*")) == []
    # The source selection is untouched by the cancelled restore.
    with factory() as db:
        after = db.get(RecoverySelection, selection["id"])
        assert (after.status,
                json.dumps(after.detail, sort_keys=True)) == selection_before


def test_r02_repeated_cancel_while_running_is_idempotent(
        tmp_path, monkeypatch, workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    execution_id = _r02_approved_execution(client, selection["id"])
    entered, release = _r02_block_adapter_once(monkeypatch, "restore")
    thread, result = _r02_start_restore(client, selection["id"], execution_id)
    assert entered.wait(timeout=15), "restore never reached the blocked step"
    assert _r02_wait_status(client, selection["id"], execution_id, "running")
    for _ in range(2):
        cancelled = client.post(
            f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
        assert cancelled.status_code == 202, cancelled.text
    assert _r02_audit_actions(client, execution_id).count(
        "recovery_execution.cancel_requested") == 1
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive(), "restore thread did not finish"
    final = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert final["status"] == "cancelled"
    actions = _r02_audit_actions(client, execution_id)
    assert actions.count("recovery_execution.cancelled") == 1


def test_r02_cancel_near_completion_still_stops_the_restore(
        tmp_path, monkeypatch, workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    execution_id = _r02_approved_execution(client, selection["id"])
    # Block at validate(), the last lab step before the outcome is
    # recorded: a cancel here must still win over the near-complete run.
    entered, release = _r02_block_adapter_once(monkeypatch, "validate")
    thread, result = _r02_start_restore(client, selection["id"], execution_id)
    assert entered.wait(timeout=15), "restore never reached the blocked step"
    assert _r02_wait_status(client, selection["id"], execution_id, "running")
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
    assert cancelled.status_code == 202, cancelled.text
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive(), "restore thread did not finish"
    final = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert final["status"] == "cancelled"
    assert "lab_report" not in (final.get("detail") or {})
    assert "recovery_execution.restored" not in _r02_audit_actions(client, execution_id)


def test_r02_collaborator_cannot_cancel_running_restore(
        tmp_path, monkeypatch, workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    execution_id = _r02_approved_execution(client, selection["id"])
    entered, release = _r02_block_adapter_once(monkeypatch, "restore")
    thread, result = _r02_start_restore(client, selection["id"], execution_id)
    assert entered.wait(timeout=15), "restore never reached the blocked step"
    assert _r02_wait_status(client, selection["id"], execution_id, "running")
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    denied = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
    assert denied.status_code == 403, denied.text
    # The denial set no flag: the restore must complete normally.
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive(), "restore thread did not finish"
    final = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert final["status"] == "succeeded"
    assert "lab_report" in (final.get("detail") or {})
    assert "recovery_execution.cancel_requested" not in _r02_audit_actions(
        client, execution_id)


def test_r02_cancel_while_evaluating_publishes_nothing(
        tmp_path, monkeypatch, workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    entered, release = _r02_block_adapter_once(monkeypatch, "backup")
    result = {}

    def run_evaluate():
        result["response"] = client.post(
            f"/api/recovery-selections/{selection['id']}/executions/evaluate",
            json={"adapter": "sqlite"})

    thread = threading.Thread(target=run_evaluate, daemon=True)
    thread.start()
    assert entered.wait(timeout=15), "evaluate never reached the blocked step"
    factory, _user_id = _factory_user(_app)
    execution_id = None
    deadline = time.time() + 15
    while time.time() < deadline and execution_id is None:
        items = client.get(
            f"/api/recovery-selections/{selection['id']}/executions").json()["items"]
        evaluating = [i for i in items if i["status"] == "evaluating"]
        if evaluating:
            execution_id = evaluating[0]["id"]
        else:
            time.sleep(0.05)
    assert execution_id, "no evaluating execution appeared"
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive(), "evaluate thread did not finish"
    # The evaluate route creates the execution, so its response is 201
    # even when the run was cancelled mid-flight.
    assert result["response"].status_code == 201, result["response"].text
    assert result["response"].json()["status"] == "cancelled"
    final = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert final["status"] == "cancelled"
    assert "evaluation" not in (final.get("detail") or {})
    assert "recovery_execution.evaluated" not in _r02_audit_actions(client, execution_id)


def test_r02_restart_reconciles_stale_running_execution(workspace):
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    factory, _user_id = _factory_user(app)
    with factory() as db:
        row = db.get(RecoveryExecution, execution_id)
        row.status = "running"
        row.started_at = time.time()
        db.commit()
    client.close()
    app2 = create_app(settings, worker_enabled=False)
    with TestClient(app2) as client2:
        login_as(client2, "admin@example.test", "Strong test passphrase 42")
        final = client2.get(
            f"/api/recovery-selections/{selection['id']}/executions/{execution_id}")
        assert final.status_code == 200, final.text
        body = final.json()
        assert body["status"] == "failed"
        assert "interrupted" in (body.get("error") or "").lower()
        assert body["finished_at"] is not None
        assert "recovery_execution.interrupted" in _r02_audit_actions(
            client2, execution_id)


def test_r02_late_restore_cannot_overwrite_interrupted_execution(
        tmp_path, monkeypatch, workspace):
    client, app, settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    execution_id = _r02_approved_execution(client, selection["id"])
    entered, release = _r02_block_adapter_once(monkeypatch, "restore")
    thread, result = _r02_start_restore(client, selection["id"], execution_id)
    assert entered.wait(timeout=15), "restore never reached the blocked step"
    assert _r02_wait_status(client, selection["id"], execution_id, "running")
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
    assert cancelled.status_code == 202, cancelled.text
    # Simulate the startup reconciliation racing the restore thread:
    # the execution is marked failed while the restore is still in
    # flight. The late restore must not overwrite that outcome.
    factory, _user_id = _factory_user(app)
    with factory() as db:
        row = db.get(RecoveryExecution, execution_id)
        row.status = "failed"
        row.error = ("interrupted: the process stopped while the restore "
                     "was running; no success is claimed")
        row.finished_at = time.time()
        db.commit()
    release.set()
    thread.join(timeout=30)
    assert not thread.is_alive(), "restore thread did not finish"
    assert result["response"].status_code == 200, result["response"].text
    assert result["response"].json()["status"] == "failed"
    final = client.get(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}").json()
    assert final["status"] == "failed"
    assert "interrupted" in (final.get("error") or "").lower()
    assert "lab_report" not in (final.get("detail") or {})
    assert "recovery_execution.restored" not in _r02_audit_actions(client, execution_id)


def test_r02_cancel_approved_execution_still_cancels_at_once(workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"}).json()
    execution_id = evaluated["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/cancel")
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["status"] == "cancelled"


def test_r02_cancel_succeeded_execution_is_409(tmp_path, monkeypatch, workspace):
    client, _app, _settings, _tmp, selection = _setup_selection(workspace)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    _evaluated, restored = _evaluate_and_restore(client, selection["id"])
    assert restored["status"] == "succeeded", restored
    cancelled = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{restored['id']}/cancel")
    assert cancelled.status_code == 409, cancelled.text


# --- Item 10: pre-execution refusal of ineligible pairs ------------------
# Until this fix, evaluate ignored the live assessment's verdict on the
# required pair (binding.note) and recorded an execution with a null
# prediction, which the owner could approve; the refusal only surfaced
# at restore, after the lab bundle ran. These tests pin the refusal at
# evaluate time and at restore time when eligibility lapses in between.

def _item10_refused_audits(factory, target_id):
    with factory() as db:
        return [dict(r.details or {}) for r in db.scalars(select(Audit).where(
            Audit.action == "recovery_execution.refused",
            Audit.target_id == target_id)).all()]


def test_item10_rejected_pair_refused_at_evaluate(tmp_path, monkeypatch, workspace):
    """Item 10: a 3.0@backup selection (rejected by its artifact pin,
    which no advisory coverage can fix) is refused at evaluate with
    409 — no execution is created, no audit row beyond the refusal, and
    the selection stays approved so the operator can re-evaluate after
    fixing the cause."""
    client, app, _settings, _tmp, selection, _lab_run_id = _setup_lab_selection(
        workspace, "3.0@backup")
    factory, _user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 409, evaluated.text
    assert "3.0@backup is not eligible in the live assessment" in evaluated.text
    assert "(decision: rejected)" in evaluated.text
    assert "no execution was created" in evaluated.text
    listed = client.get(
        f"/api/recovery-selections/{selection['id']}/executions").json()
    assert listed["items"] == []
    refused = _item10_refused_audits(factory, selection["id"])
    assert len(refused) == 1
    assert refused[0]["required_pair"] == {"release": "3.0", "point": "backup"}
    assert "not eligible in the live assessment" in refused[0]["reason"]
    state = _r01_selection_state(factory, selection["id"])
    assert state["status"] == "approved"


def test_item10_inconclusive_pair_refused_at_evaluate(tmp_path, monkeypatch, workspace):
    """Item 10: the same refusal for a pair with no advisory coverage —
    2.0@backup with the manifest approved but no fixture is
    inconclusive, and evaluate refuses it before anything is recorded."""
    client, app, _settings, _tmp, selection, _lab_run_id = _setup_lab_selection(
        workspace, "2.0@backup")
    factory, _user_id = _factory_user(app)
    _approve_lab_manifest(client)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 409, evaluated.text
    assert "2.0@backup is not eligible in the live assessment" in evaluated.text
    assert "(decision: inconclusive)" in evaluated.text
    listed = client.get(
        f"/api/recovery-selections/{selection['id']}/executions").json()
    assert listed["items"] == []
    refused = _item10_refused_audits(factory, selection["id"])
    assert len(refused) == 1


def test_item10_restore_refuses_when_pair_becomes_ineligible(tmp_path, monkeypatch, workspace):
    """Item 10: eligibility can lapse between evaluate and restore (the
    advisory store is re-read live). The restore re-checks the pair and
    refuses with 409 before any lab work runs: the selection flips back
    to "selected", the execution stays "approved" with no lab report,
    and after coverage returns a fresh approval lets the same execution
    restore successfully."""
    import glob
    client, app, _settings, _tmp, selection, _lab_run_id = _setup_lab_selection(
        workspace, "2.0@backup")
    factory, _user_id = _factory_user(app)
    _advisory_fixture(tmp_path, monkeypatch)
    _approve_lab_manifest(client)
    evaluated = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/evaluate",
        json={"adapter": "sqlite"})
    assert evaluated.status_code == 201, evaluated.text
    execution_id = evaluated.json()["id"]
    approved = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/approve")
    assert approved.status_code == 200, approved.text
    store = tmp_path / "fixture-advisories"
    blobs = glob.glob(str(store / "*.grype.json"))
    assert len(blobs) == 1
    blob = Path(blobs[0])
    saved = blob.read_bytes()
    blob.unlink()  # coverage lapses mid-flight
    try:
        restored = client.post(
            f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
            json={"scenario": "data_deletion"})
    finally:
        blob.write_bytes(saved)  # coverage restored
    assert restored.status_code == 409, restored.text
    assert "2.0@backup is not eligible in the live assessment" in restored.text
    assert "(decision: inconclusive)" in restored.text
    assert "fresh approval is required" in restored.text
    state = _r01_selection_state(factory, selection["id"])
    assert state["status"] == "selected"
    assert state["approved_by"] is None
    assert state["approved_at"] is None
    execution = _r01_execution_state(factory, execution_id)
    assert execution["status"] == "approved"
    assert "lab_report" not in execution["detail"]
    refused = _item10_refused_audits(factory, execution_id)
    assert len(refused) == 1
    assert refused[0]["selection_flipped_to"] == "selected"
    reapproved = _approve_selection(client, selection["id"])
    assert reapproved["status"] == "approved"
    restored = client.post(
        f"/api/recovery-selections/{selection['id']}/executions/{execution_id}/restore",
        json={"scenario": "data_deletion"})
    assert restored.status_code == 200, restored.text
    assert restored.json()["status"] == "succeeded"
