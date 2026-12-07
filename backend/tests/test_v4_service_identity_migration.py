"""Retype historical service edges using their actual collection evidence."""

import os

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import MetaData, Table, create_engine, inspect, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from backend.app.database import CollectionRun, DataSource, DomainRelationship, User


@pytest.mark.parametrize("dialect", ["sqlite", "postgresql"])
def test_service_identity_migration_retypes_only_verified_collector_edges(tmp_path, dialect):
    if dialect == "postgresql":
        url = os.getenv("CSX_SERVICE_IDENTITY_PG_URL")
        if not url:
            pytest.skip("Set CSX_SERVICE_IDENTITY_PG_URL to a dedicated empty PostgreSQL database")
        connection = make_url(url)
        assert connection.get_backend_name() == "postgresql"
        assert connection.database not in {None, "postgres", "template0", "template1"}
    else:
        url = f"sqlite:///{tmp_path / 'before.db'}"
    config = Config("alembic.ini")
    config.attributes["database_url"] = url
    engine = create_engine(url)
    assert inspect(engine).get_table_names() == []
    command.upgrade(config, "0025")
    old_inventory = Table("inventories", MetaData(), autoload_with=engine)
    with Session(engine) as db:
        owner = User(email="owner@example.test", name="Owner", password_hash="test")
        db.add(owner)
        db.flush()
        for name, kind, external in (
            ("observed", "mac_service_identity", "com.example.daemon"),
            ("import", "cloud_import", "com.example.daemon"),
            ("listener", "mac_listeners", "tcp/127.0.0.1:1234"),
        ):
            source = DataSource(name=name, kind=kind, created_by=owner.id)
            db.add(source)
            db.flush()
            db.execute(old_inventory.insert().values(
                id=name, name=name, source="collection", account_id="local", regions=["local"],
                payload={}, resource_count=0, gap_count=0, created_by=owner.id, created_at=1,
            ))
            run = CollectionRun(source_id=source.id, status="succeeded",
                                inventory_id=name, created_by=owner.id)
            db.add(run)
            db.flush()
            db.add(DomainRelationship(
                id=name, source_type="RESOURCE",
                source_id=f"local://service/mac-collector/{external}",
                rel_type="COLLECTED_FROM", target_type="DATA_SOURCE", target_id=source.id,
                producer="collection_persistence", producer_ref=run.id,
                evidence_id=run.id, evidence_kind="collection_run",
            ))
        db.commit()
    command.upgrade(config, "0026")
    inventory = Table("inventories", MetaData(), autoload_with=engine)
    with engine.begin() as db:
        assert dict(db.execute(select(inventory.c.id, inventory.c.collector_kind)).all()) == {
            "observed": "mac_service_identity", "import": "cloud_import", "listener": "mac_listeners",
        }
        edges = DomainRelationship.__table__
        assert dict(db.execute(select(edges.c.id, edges.c.source_type)).all()) == {
            "observed": "SERVICE_IDENTITY", "import": "RESOURCE", "listener": "RESOURCE",
        }
    with pytest.raises(RuntimeError, match="discard persisted Mac service identity evidence"):
        command.downgrade(config, "0025")
    with engine.begin() as db:
        if dialect == "sqlite":
            assert db.exec_driver_sql("PRAGMA foreign_key_check").all() == []
            assert db.exec_driver_sql("PRAGMA integrity_check").scalar_one() == "ok"
        assert db.exec_driver_sql("SELECT version_num FROM alembic_version").scalar_one() == "0026"
    engine.dispose()
