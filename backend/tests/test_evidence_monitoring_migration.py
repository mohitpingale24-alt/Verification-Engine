"""Evidence feed/schedule migrations preserve saved facts and enforce references.

These checks execute against isolated SQLite files. They do not claim a tested
PostgreSQL migration or any cloud integration.
"""
from copy import deepcopy

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
import pytest
from sqlalchemy import MetaData, inspect, select, text
from sqlalchemy.exc import IntegrityError

from backend.app.database import Base, migrate_database
from backend.tests.test_evidence_review_migration import (
    _all_prior_rows, _database, _review_values, _seed_prior_rows,
)


NEW_TABLES = {"evidence_sources", "evidence_submissions", "evidence_monitors", "evidence_monitor_runs"}


def _values():
    return {
        "evidence_sources": {
            "id": "local-source", "name": "Explicit local evidence feed", "account_id": "000000000001",
            "regions": ["generated-region"], "latest_sequence": 1, "created_by": "old-user",
            "created_at": 120.125, "updated_at": 121.25},
        "evidence_submissions": {
            "id": "local-submission", "source_id": "local-source", "sequence": 1,
            "inventory_id": "comparison-inventory", "idempotency_key": "explicit-generated-first",
            "payload_sha256": "a" * 64, "created_by": "old-user", "created_at": 121.25},
        "evidence_monitors": {
            "id": "local-monitor", "analysis_id": "old-analysis", "source_id": "local-source",
            "interval_seconds": 10, "max_snapshot_age_seconds": 60, "enabled": False,
            "revision": 2, "next_due_at": 135.75, "active_job_id": None,
            "last_error": "Retain an explicit missing-input reason", "created_by": "old-user",
            "created_at": 122.5, "updated_at": 123.625},
        "evidence_monitor_runs": {
            "id": "local-run", "monitor_id": "local-monitor", "job_id": "old-job",
            "submission_id": "local-submission", "review_id": "new-review", "status": "succeeded",
            "monitor_revision": 1,
            "policy": {"revision": 1, "interval_seconds": 10, "max_snapshot_age_seconds": 60,
                       "enabled": True, "retained": [None, "café", False]},
            "created_at": 124.75, "finished_at": 125.875},
    }


def _seed_all(engine, metadata):
    _seed_prior_rows(engine, metadata)
    values = _values()
    with engine.begin() as connection:
        connection.execute(metadata.tables["evidence_reviews"].insert(), _review_values())
        for table, row in values.items():
            connection.execute(metadata.tables[table].insert(), deepcopy(row))
    return values


def test_upgrade_from_review_revision_preserves_all_prior_rows_and_reviews(tmp_path):
    url, engine, _, metadata = _database(tmp_path, "0002")
    try:
        assert NEW_TABLES.isdisjoint(metadata.tables)
        _seed_prior_rows(engine, metadata)
        with engine.begin() as connection:
            connection.execute(metadata.tables["evidence_reviews"].insert(), _review_values())
        before = _all_prior_rows(engine, metadata)
        migrate_database(url)
        migrate_database(url)
        assert _all_prior_rows(engine, metadata) == before
        assert NEW_TABLES <= set(inspect(engine).get_table_names())
        reflected = MetaData()
        reflected.reflect(engine)
        with engine.connect() as connection:
            assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "0005"
            for name in NEW_TABLES:
                assert connection.execute(select(reflected.tables[name])).first() is None
    finally:
        engine.dispose()


def test_fresh_monitor_migration_matches_orm_and_non_cascading_reference_graph(tmp_path):
    _, engine, _, _ = _database(tmp_path)
    try:
        with engine.connect() as connection:
            migration = MigrationContext.configure(connection, opts={"compare_type": True})
            assert compare_metadata(migration, Base.metadata) == []
        schema = inspect(engine)
        expected = {
            "evidence_sources": {("created_by", "users")},
            "evidence_submissions": {("source_id", "evidence_sources"), ("inventory_id", "inventories"),
                                     ("created_by", "users")},
            "evidence_monitors": {("analysis_id", "analyses"), ("source_id", "evidence_sources"),
                                  ("active_job_id", "jobs"), ("created_by", "users")},
            "evidence_monitor_runs": {("monitor_id", "evidence_monitors"), ("job_id", "jobs"),
                                      ("submission_id", "evidence_submissions"), ("review_id", "evidence_reviews")},
        }
        for table, references in expected.items():
            keys = schema.get_foreign_keys(table)
            assert {(key["constrained_columns"][0], key["referred_table"]) for key in keys} == references
            assert all(key.get("options", {}).get("ondelete", "NO ACTION") in {"NO ACTION", "RESTRICT"}
                       for key in keys)
        submission_unique = {tuple(item["column_names"]) for item in schema.get_unique_constraints("evidence_submissions")}
        assert submission_unique == {("source_id", "sequence"), ("source_id", "idempotency_key")}
        assert {tuple(item["column_names"]) for item in schema.get_unique_constraints("evidence_monitor_runs")} == {("job_id",)}
    finally:
        engine.dispose()


def test_persisted_schedule_history_roundtrips_without_rewriting_prior_jobs_or_reviews(tmp_path):
    _, engine, _, metadata = _database(tmp_path)
    try:
        values = _seed_all(engine, metadata)
        before = _all_prior_rows(engine, metadata)
        with engine.connect() as connection:
            for table, expected in values.items():
                actual = dict(connection.execute(select(metadata.tables[table])).mappings().one())
                assert actual == expected
        migrate_database(str(engine.url))
        assert _all_prior_rows(engine, metadata) == before
    finally:
        engine.dispose()


@pytest.mark.parametrize("table,field", [
    ("evidence_sources", "created_by"),
    ("evidence_submissions", "source_id"), ("evidence_submissions", "inventory_id"),
    ("evidence_submissions", "created_by"),
    ("evidence_monitors", "analysis_id"), ("evidence_monitors", "source_id"),
    ("evidence_monitors", "active_job_id"), ("evidence_monitors", "created_by"),
    ("evidence_monitor_runs", "monitor_id"), ("evidence_monitor_runs", "job_id"),
    ("evidence_monitor_runs", "submission_id"), ("evidence_monitor_runs", "review_id"),
])
def test_monitor_reference_constraints_reject_orphan_records(tmp_path, table, field):
    _, engine, _, metadata = _database(tmp_path)
    try:
        values = _seed_all(engine, metadata)
        attempted = deepcopy(values[table])
        attempted["id"] = "orphan-attempt"
        attempted[field] = "missing-parent"
        # Avoid accidentally passing because a separate uniqueness constraint
        # rejected the row before its deliberately broken reference was checked.
        if table == "evidence_submissions":
            attempted.update(sequence=2, idempotency_key="orphan-attempt")
        elif table == "evidence_monitor_runs":
            if field != "job_id":
                with engine.begin() as connection:
                    old = dict(connection.execute(select(metadata.tables["jobs"])).mappings().one())
                    old["id"] = "second-job"
                    connection.execute(metadata.tables["jobs"].insert(), old)
                attempted["job_id"] = "second-job"
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(metadata.tables[table].insert(), attempted)
        with engine.connect() as connection:
            assert connection.execute(select(metadata.tables[table]).where(
                metadata.tables[table].c.id == attempted["id"])).first() is None
    finally:
        engine.dispose()


@pytest.mark.parametrize("field,value", [
    ("latest_sequence", -1), ("sequence", 0), ("interval_seconds", 9),
    ("interval_seconds", 31_536_001), ("max_snapshot_age_seconds", 0),
    ("max_snapshot_age_seconds", 31_536_001), ("revision", 0),
])
def test_database_rejects_invalid_sequence_and_schedule_ranges(tmp_path, field, value):
    _, engine, _, metadata = _database(tmp_path)
    try:
        _seed_all(engine, metadata)
        table = "evidence_sources" if field == "latest_sequence" else (
            "evidence_submissions" if field == "sequence" else "evidence_monitors")
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(metadata.tables[table].update().values(**{field: value}))
    finally:
        engine.dispose()


@pytest.mark.parametrize("duplicate", ["source_sequence", "source_key", "run_job"])
def test_submission_order_idempotency_and_single_run_per_job_are_unique(tmp_path, duplicate):
    _, engine, _, metadata = _database(tmp_path)
    try:
        values = _seed_all(engine, metadata)
        table = "evidence_monitor_runs" if duplicate == "run_job" else "evidence_submissions"
        row = deepcopy(values[table])
        row["id"] = "explicit-duplicate"
        if duplicate == "source_sequence":
            row["idempotency_key"] = "different-key"
        elif duplicate == "source_key":
            row["sequence"] = 2
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(metadata.tables[table].insert(), row)
    finally:
        engine.dispose()


@pytest.mark.parametrize("table,identity", [
    ("evidence_sources", "local-source"), ("evidence_submissions", "local-submission"),
    ("evidence_monitors", "local-monitor"), ("inventories", "comparison-inventory"),
    ("analyses", "old-analysis"), ("jobs", "old-job"), ("evidence_reviews", "new-review"),
])
def test_accepted_feed_and_monitor_history_prevent_cascade_deletion(tmp_path, table, identity):
    _, engine, _, metadata = _database(tmp_path)
    try:
        _seed_all(engine, metadata)
        with engine.connect() as connection:
            assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
        with pytest.raises(IntegrityError):
            with engine.begin() as connection:
                connection.execute(metadata.tables[table].delete().where(metadata.tables[table].c.id == identity))
        with engine.connect() as connection:
            assert connection.execute(select(metadata.tables["evidence_monitor_runs"])).first() is not None
    finally:
        engine.dispose()
