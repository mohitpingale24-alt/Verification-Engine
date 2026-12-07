"""SQLite migration preservation and persistent review reference integrity.

These checks use isolated files only; they establish no PostgreSQL execution.
"""
from copy import deepcopy
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
import pytest
from sqlalchemy import MetaData, inspect, select, text
from sqlalchemy.exc import IntegrityError

from backend.app.database import Base, EvidenceReview, make_database, migrate_database


def _upgrade(url, revision):
    root = Path(__file__).resolve().parents[2]
    config = Config(str(root / "alembic.ini"))
    config.set_main_option("script_location", str(root / "backend/migrations"))
    config.attributes["database_url"] = url
    command.upgrade(config, revision)


def _database(tmp_path, revision="head"):
    url = f"sqlite:///{tmp_path / 'isolated-migration.db'}"
    _upgrade(url, revision)
    engine, factory = make_database(url)
    metadata = MetaData()
    metadata.reflect(engine)
    return url, engine, factory, metadata


def _seed_prior_rows(engine, metadata):
    """Exercise every table/column that existed before the review migration."""
    rows = {
        "users": [
            {"id": "old-user", "email": "migration@example.test", "name": "Preserved reviewer",
             "password_hash": "test-only-hash", "created_at": 100.25},
            {"id": "review-author", "email": "author@example.test", "name": "Review author",
             "password_hash": "another-test-only-hash", "created_at": 101.5}],
        "inventories": [
            {"id": identity, "name": name, "account_id": "000000000001", "regions": ["generated-region"],
             "source": "import", "payload": {"preserve": [True, None, {"label": "café", "value": 1.25}]},
             "resource_count": 3, "gap_count": 1, "created_by": "old-user", "created_at": 102.75}
            for identity, name in (("baseline-inventory", "Original facts"),
                                   ("comparison-inventory", "Comparison facts"))],
        "recovery_contracts": [
            {"id": "old-contract", "name": "Preserved contract", "snapshot_id": "baseline-inventory",
             "body": {"requirement": {"values": [1, False, "unchanged"]}}, "version": 7,
             "created_by": "old-user", "created_at": 103.125, "updated_at": 104.5}],
        "analyses": [
            {"id": "old-analysis", "contract_id": "old-contract", "snapshot_id": "baseline-inventory",
             "contract_version": 6, "contract_snapshot": {"frozen": True},
             "bounds": {"attack_depth": 2, "timeout_seconds": 10}, "status": "completed",
             "result": {"nested": {"evidence": ["retained", None]}}, "summary": {"count": 3},
             "coverage": [{"status": "declared"}], "finding_count": 3,
             "created_by": "old-user", "created_at": 105.875}],
        "jobs": [
            {"id": "old-job", "kind": "analysis", "status": "failed", "progress": 37,
             "message": "Retain progress and failure", "params": {"input": [1, 2]},
             "created_by": "old-user", "created_at": 106.25, "started_at": 107.5,
             "finished_at": 108.75, "result_id": "old-analysis", "error": "Generated failure",
             "cancel_requested": True, "worker_id": "previous-worker", "lease_until": 109.125}],
        "login_sessions": [
            {"token_hash": "a" * 64, "user_id": "old-user", "expires_at": 200.75, "created_at": 110.5}],
        "workspace": [{"id": "workspace", "admin_id": "old-user"}],
        "audit_events": [
            {"id": "old-audit", "actor_id": "old-user", "action": "generated.retained",
             "target_id": "old-analysis", "details": {"before": [None, False, "é"]}, "created_at": 111.75}],
    }
    with engine.begin() as connection:
        for table, records in rows.items():
            connection.execute(metadata.tables[table].insert(), records)
    return rows


def _all_prior_rows(engine, metadata):
    with engine.connect() as connection:
        return {name: sorted((dict(record) for record in connection.execute(select(table)).mappings()),
                             key=lambda row: str(row.get("id", row.get("token_hash"))))
                for name, table in metadata.tables.items() if name != "alembic_version"}


def _review_values():
    return {"id": "new-review", "analysis_id": "old-analysis",
            "comparison_snapshot_id": "comparison-inventory", "contract_version": 7,
            "status": "reanalysis_required", "created_by": "review-author", "created_at": 112.875,
            "report": {"schema_version": 1, "status": "reanalysis_required",
                       "checked_at": "2026-10-17T00:00:00+00:00",
                       "reason_codes": ["inventory_changed"],
                       "anchors": {"comparison_snapshot_id": "comparison-inventory"},
                       "comparison_contract_snapshot": {"versioned": [True, None, "café"]},
                       "independent_verification": {"status": "verified", "live_cloud_verified": False}}}


def test_upgrade_from_previous_revision_preserves_every_prior_row_and_is_repeatable(tmp_path):
    url, engine, _, metadata = _database(tmp_path, "0001")
    try:
        assert "evidence_reviews" not in metadata.tables
        _seed_prior_rows(engine, metadata)
        before = _all_prior_rows(engine, metadata)
        migrate_database(url)
        assert _all_prior_rows(engine, metadata) == before
        migrated = inspect(engine)
        assert "evidence_reviews" in migrated.get_table_names()
        columns = migrated.get_columns("evidence_reviews")
        assert {column["name"] for column in columns} == set(_review_values())
        assert all(column["nullable"] is False for column in columns)
        assert migrated.get_pk_constraint("evidence_reviews")["constrained_columns"] == ["id"]
        with engine.begin() as connection:
            reflected = MetaData()
            reflected.reflect(connection, only=["evidence_reviews"])
            connection.execute(reflected.tables["evidence_reviews"].insert(), _review_values())
        for _ in range(2):
            migrate_database(url)
        assert _all_prior_rows(engine, metadata) == before
        with engine.connect() as connection:
            assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0023"
            actual = dict(connection.execute(select(reflected.tables["evidence_reviews"])).mappings().one())
            assert actual == _review_values()
    finally:
        engine.dispose()


def test_fresh_migration_head_matches_orm_metadata_and_review_indexes_and_foreign_keys(tmp_path):
    _, engine, _, _ = _database(tmp_path)
    try:
        with engine.connect() as connection:
            migration = MigrationContext.configure(connection, opts={"compare_type": True})
            assert compare_metadata(migration, Base.metadata) == []
        schema = inspect(engine)
        assert {index["name"]: tuple(index["column_names"])
                for index in schema.get_indexes("evidence_reviews")} == {
                    "ix_evidence_reviews_analysis_id": ("analysis_id",),
                    "ix_evidence_reviews_comparison_snapshot_id": ("comparison_snapshot_id",),
                    "ix_evidence_reviews_status": ("status",),
                    "ix_evidence_reviews_created_at": ("created_at",),
                    "ix_evidence_reviews_created_id": ("created_at", "id")}
        foreign_keys = schema.get_foreign_keys("evidence_reviews")
        assert {(tuple(key["constrained_columns"]), key["referred_table"], tuple(key["referred_columns"]))
                for key in foreign_keys} == {
                    (("analysis_id",), "analyses", ("id",)),
                    (("comparison_snapshot_id",), "inventories", ("id",)),
                    (("created_by",), "users", ("id",))}
        assert all(key.get("options", {}).get("ondelete", "NO ACTION") in {"NO ACTION", "RESTRICT"}
                   for key in foreign_keys)
    finally:
        engine.dispose()


def test_persisted_review_roundtrips_and_referenced_facts_cannot_be_cascade_deleted(tmp_path):
    _, engine, factory, metadata = _database(tmp_path)
    try:
        _seed_prior_rows(engine, metadata)
        values = _review_values()
        with factory() as db:
            db.add(EvidenceReview(**deepcopy(values)))
            db.commit()
        with factory() as db:
            stored = db.get(EvidenceReview, values["id"])
            assert {key: getattr(stored, key) for key in values} == values
        for table_name, identity in (("analyses", "old-analysis"),
                                     ("inventories", "comparison-inventory"),
                                     ("inventories", "baseline-inventory"),
                                     ("users", "review-author")):
            with engine.connect() as connection:
                assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
                connection.rollback()
                with pytest.raises(IntegrityError):
                    with connection.begin():
                        table = metadata.tables[table_name]
                        connection.execute(table.delete().where(table.c.id == identity))
        with factory() as db:
            assert db.get(EvidenceReview, values["id"]).report == values["report"]
            for table_name in ("users", "inventories", "analyses"):
                table = metadata.tables[table_name]
                assert db.execute(select(table)).first() is not None
    finally:
        engine.dispose()


@pytest.mark.parametrize("field", ["analysis_id", "comparison_snapshot_id", "created_by"])
def test_migrated_review_foreign_keys_reject_orphan_records(tmp_path, field):
    _, engine, _, metadata = _database(tmp_path)
    try:
        _seed_prior_rows(engine, metadata)
        values = _review_values()
        values[field] = "missing-parent"
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(metadata.tables["evidence_reviews"].insert(), values)
        with engine.connect() as connection:
            assert connection.execute(select(metadata.tables["evidence_reviews"])).first() is None
    finally:
        engine.dispose()
