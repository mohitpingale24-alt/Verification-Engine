import time

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from backend.app.database import Analysis, EvidenceMonitor
from backend.app.relationships import RelationshipError, write_relationships
from backend.tests.test_4d4_monitoring_authorization import _create_monitor, _setup_monitor, workspace


def test_monitor_source_projects_in_all_scopes_without_backfilling_history(workspace):
    client, app, analysis, source = _setup_monitor(workspace)
    with app.state.session_factory() as db:
        legacy = EvidenceMonitor(
            analysis_id=analysis["id"], source_id=source["id"], interval_seconds=10,
            max_snapshot_age_seconds=60, enabled=False, next_due_at=time.time(),
            created_by=db.get(Analysis, analysis["id"]).created_by,
        )
        db.add(legacy)
        db.flush()
        write_relationships(
            db, producer="monitor_creation", producer_ref=legacy.id, evidence_id=legacy.id,
            evidence_kind="evidence_monitor", edges=[{
                "source_type": "EVIDENCE_MONITOR", "source_id": legacy.id, "rel_type": "MONITORS",
                "target_type": "ANALYSIS", "target_id": analysis["id"],
            }],
        )
        legacy_id = legacy.id
        db.commit()
    monitor = _create_monitor(client, analysis, source)
    for path in ("/api/v4/security-graph",
                 f"/api/v4/inventories/{analysis['snapshot_id']}/security-graph",
                 f"/api/v4/graph/EVIDENCE_MONITOR/{monitor['id']}"):
        response = client.get(path)
        assert response.status_code == 200, response.text
        links = [edge for edge in response.json()["edges"]
                 if edge["type"] == "MONITORS" and edge["source"]["id"] == monitor["id"]]
        assert {edge["target"]["type"] for edge in links} == {"ANALYSIS", "EVIDENCE_SOURCE"}
        assert all(edge["provenance"]["evidence_kind"] == "evidence_monitor" for edge in links)
        assert any(edge["target"]["id"] == source["id"] for edge in links)
    old = client.get(f"/api/v4/graph/EVIDENCE_MONITOR/{legacy_id}").json()
    assert {edge["target"]["type"] for edge in old["edges"]} == {"ANALYSIS"}
    assert "monitor -> evidence source" in {item["missing_link"] for item in old["unknown"]}
    with app.state.session_factory() as db:
        with pytest.raises(RelationshipError):
            write_relationships(
                db, producer="monitor_creation", producer_ref=monitor["id"], evidence_id=monitor["id"],
                evidence_kind="evidence_monitor", edges=[{
                    "source_type": "EVIDENCE_MONITOR", "source_id": monitor["id"], "rel_type": "MONITORS",
                    "target_type": "EVIDENCE_SOURCE", "target_id": "missing-source",
                }],
            )


def test_evidence_source_check_migration_preserves_existing_rows_on_round_trip(tmp_path):
    url = f"sqlite:///{tmp_path / 'before.db'}"
    config = Config("alembic.ini")
    config.attributes["database_url"] = url
    command.upgrade(config, "0022")
    engine = create_engine(url)
    insert = text(
        "INSERT INTO domain_relationships "
        "(id, workspace_id, source_type, source_id, source_version, rel_type, target_type, target_id, "
        "status, producer, producer_ref, evidence_id, evidence_kind, "
        "created_at, updated_at, last_verified_at, detail) "
        "VALUES (:id, 'primary', 'EVIDENCE_MONITOR', 'monitor', 0, 'MONITORS', :target_type, :target, "
        "'active', 'monitor_creation', 'monitor', 'monitor', 'evidence_monitor', 1, 1, 1, '{}')"
    )
    with engine.begin() as conn:
        conn.execute(insert, {"id": "existing", "target_type": "ANALYSIS", "target": "analysis"})
    command.upgrade(config, "0023")
    command.downgrade(config, "0022")
    with engine.begin() as conn:
        assert conn.execute(text("SELECT id FROM domain_relationships")).scalars().all() == ["existing"]
    command.upgrade(config, "0023")
    with engine.begin() as conn:
        conn.execute(insert, {"id": "new", "target_type": "EVIDENCE_SOURCE", "target": "source"})
    with pytest.raises(RuntimeError, match="discard persisted"):
        command.downgrade(config, "0022")
    with engine.begin() as conn:
        assert conn.execute(text("SELECT id FROM domain_relationships ORDER BY id")).scalars().all() == [
            "existing", "new",
        ]
    engine.dispose()
