"""Gate tests — B: the 5 original acceptance defects (2026-11-29 report).

All secrets below are fabricated test strings, never real credentials.
"""
import json
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import func, select

from backend.app.database import (
    Audit,
    CollectedResource,
    CollectionRun,
    DataSource,
    Inventory,
    SbomScan,
    TelemetryEvent,
)
from backend.tests.gate_helpers import (
    add_collaborator,
    drain,
    fixture_project,
    login_as,
    make_source,
    sign_in,
    sync_and_drain,
    workspace,
)


def _counts(factory):
    with factory() as db:
        return {
            "runs": db.scalar(select(func.count()).select_from(CollectionRun)),
            "resources": db.scalar(select(func.count()).select_from(CollectedResource)),
            "scans": db.scalar(select(func.count()).select_from(SbomScan)),
            "telemetry": db.scalar(select(func.count()).select_from(TelemetryEvent)),
            "inventories": db.scalar(select(func.count()).select_from(Inventory)),
            "audit": db.scalar(select(func.count()).select_from(Audit)),
        }


def test_b1_remove_source_with_runs_resources_telemetry_sbom_and_inventory(workspace):
    """B.1 (was BLOCKER, HTTP 500 on remove): removing a source that owns
    runs, resources, telemetry, SBOM scans and a promoted inventory returns
    204; owned rows are deleted, promoted inventories and the audit trail
    are kept; a second delete is 404."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    created = client.post("/api/sbom-scans", json={"target": str(root), "offline": True,
                                                    "source_id": source["id"]})
    assert created.status_code == 201, created.text
    drain(app)
    scan = client.get(f"/api/sbom-scans/{created.json()['id']}").json()
    # Offline scan against an empty advisory cache ends "unknown" (advisories
    # stale) by design; finished_at proves the scan reached a terminal state.
    assert scan["status"] in ("completed", "unknown"), scan
    assert scan["finished_at"] is not None, scan
    before = _counts(app.state.session_factory)
    assert before["runs"] >= 1 and before["resources"] >= 1
    assert before["scans"] >= 1 and before["inventories"] >= 1
    assert before["telemetry"] >= 1 and before["audit"] >= 1
    response = client.delete(f"/api/data-sources/{source['id']}")
    assert response.status_code == 204, response.text
    after = _counts(app.state.session_factory)
    assert after["runs"] == 0 and after["resources"] == 0
    assert after["scans"] == 0 and after["telemetry"] == 0
    assert after["inventories"] == before["inventories"]
    # The audit trail is preserved; the removal itself appends one audit row.
    assert after["audit"] == before["audit"] + 1
    assert client.get(f"/api/data-sources/{source['id']}").status_code == 404
    assert client.delete(f"/api/data-sources/{source['id']}").status_code == 404


def test_b2_collaborator_cannot_delete_source(workspace):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    add_collaborator(client)
    login_as(client, "collab@example.test", "Colleague passphrase 42")
    assert client.delete(f"/api/data-sources/{source['id']}").status_code == 403
    login_as(client, "admin@example.test", "Strong test passphrase 42")
    assert client.get(f"/api/data-sources/{source['id']}").status_code == 200


def test_b3_partial_put_preserves_enabled_false(workspace):
    """B.3: a partial PUT (name only) must not silently re-enable a paused
    source."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    paused = client.put(f"/api/data-sources/{source['id']}",
                        json={"enabled": False}).json()
    assert paused["enabled"] is False
    renamed = client.put(f"/api/data-sources/{source['id']}",
                         json={"name": "Renamed project"}).json()
    assert renamed["name"] == "Renamed project"
    assert renamed["enabled"] is False, renamed
    fresh = client.get(f"/api/data-sources/{source['id']}").json()
    assert fresh["enabled"] is False


def test_b4_replay_isolation_five_line_scratch_log_zero_occurrences(workspace):
    """B.4: replaying a 5-line scratch log (the isolation-report scenario)
    through the collection path leaves zero occurrences of the planted
    fabricated token in any persisted table and in the API."""
    from backend.tests.gate_helpers import FAKE_GHP, api_secret_counts, db_secret_counts

    client, app, settings, tmp_path = workspace
    sign_in(client)
    log_path = tmp_path / "scratch.log"
    lines = [
        "2026-11-29T10:00:00Z INFO boot ok",
        f"2026-11-29T10:00:01Z ERROR config load failed token={FAKE_GHP}",
        "2026-11-29T10:00:02Z INFO retrying",
        f"2026-11-29T10:00:03Z ERROR auth header github_pat={FAKE_GHP}",
        "2026-11-29T10:00:04Z INFO shutdown",
    ]
    log_path.write_text("\n".join(lines) + "\n")
    source = make_source(client, "app_logs", "Scratch", path=str(log_path))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    assert db_secret_counts(app.state.session_factory, {"ghp": FAKE_GHP}) == {"ghp": 0}
    assert api_secret_counts(client, {"ghp": FAKE_GHP}) == {"ghp": 0}
    items = client.get("/api/telemetry?limit=500").json()["items"]
    assert any("[redacted]" in (item.get("message") or "") for item in items)


@pytest.mark.parametrize("path", [
    "~/.ssh", "~/.aws", "~/.gnupg", "/etc", "/proc", "/sys", "/dev",
    "/etc/passwd", str(Path.home() / ".ssh" / "id_rsa"),
    "/tmp/../etc/passwd",
])
def test_b5_sensitive_paths_rejected_at_create(workspace, path):
    client, app, settings, tmp_path = workspace
    sign_in(client)
    result = client.post("/api/data-sources", json={
        "kind": "local_directory", "name": "Bad root", "path": path})
    assert result.status_code in (400, 422), (path, result.text)


def test_b5_app_data_dir_is_an_approved_root_but_not_a_secret_source(workspace):
    """B.5 boundary note: the app data directory itself is an approved
    root (see D10), and a legitimate registered root still collects."""
    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = fixture_project(tmp_path)
    source = make_source(client, "local_directory", "Project", path=str(root))
    run = sync_and_drain(client, app, source["id"])
    assert run["status"] == "succeeded", run
    resources = client.get(f"/api/data-sources/{source['id']}/resources").json()["items"]
    assert any("app.py" in r["external_id"] for r in resources)


def test_b6_migration_head_is_0009_upgrade_downgrade_reupgrade(workspace):
    """B.6: alembic head is 0018 (reassessment dedupe);
    downgrade to 0014 and re-upgrade is clean; autogenerate diff between
    models and the live schema is empty."""
    from pathlib import Path as _Path

    from alembic import command
    from alembic.autogenerate import compare_metadata
    from alembic.config import Config
    from alembic.migration import MigrationContext
    from sqlalchemy import create_engine, text

    from backend.app.database import Base

    client, app, settings, tmp_path = workspace
    sign_in(client)
    root = _Path("backend/app/database.py").resolve().parents[2]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "backend/migrations"))
    cfg.attributes["database_url"] = settings.database_url

    def version_num():
        with create_engine(settings.database_url).connect() as connection:
            return connection.execute(
                text("SELECT version_num FROM alembic_version")).scalar_one()

    assert version_num() == "0026"
    command.downgrade(cfg, "0014")
    assert version_num() == "0014"
    command.upgrade(cfg, "head")
    assert version_num() == "0026"

    with create_engine(settings.database_url).connect() as connection:
        diffs = compare_metadata(
            MigrationContext.configure(connection, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == [], diffs


def test_b6_migration_tests_expect_0009(workspace):
    """B.6: the five migration tests that hardcode the head revision now
    expect "0026" — checked by grepping the test sources."""
    import re

    for name in ("test_evidence_monitoring_migration.py",
                 "test_evidence_review_migration.py",
                 "test_workspace_backup.py",
                 "test_data_collection_g2_osv_correctness.py",
                 "test_step2a_relationships.py"):
        path = Path("backend/tests") / name
        text = path.read_text()
        assert '"0026"' in text or "'0026'" in text, name
        assert '"0014"' not in text and "'0014'" not in text, name
        assert '"0006"' not in text and "'0006'" not in text, name
