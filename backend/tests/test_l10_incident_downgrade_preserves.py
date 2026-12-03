"""L10 (Phase 6 verdict §4) — 0012 -> 0011 downgrade preserves incidents
and containment policies.

The old 0012 downgrade dropped the `incidents` table entirely, so a
full downgrade destroyed operator-created incident rows (not derivable
from any other table). The downgrade now renames the table aside to
`incidents_0012_archive`; the 0012 upgrade renames it back, restoring
the rows. The consolidated fix round applies the identical
rename-archive pattern to `containment_policies`
(`containment_policies_0012_archive`): policy rows are
operator-authored (POST /api/containment-policies; the engine never
invents one) and were likewise lost. The other three 0012 tables are
still dropped (domain_relationships / hardening_recommendations /
release_rebuilds — derived or re-derivable; see the handover L10 note).

Drives alembic directly on a throwaway SQLite file, mirroring
acceptance/step3-migration-chain.py.

Task 7 adds `test_l10_downgrade_0012_to_0011_preserves_full_rows`: the
two tests above assert a subset of columns; the full-row test snapshots
EVERY column (SELECT * incl. ids, JSON payloads, FKs, timestamps) before
the downgrade and requires the archive rows and the restored rows to be
byte-identical, with no duplicates and indexes intact.
"""
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import MetaData, create_engine, text

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> dev root
sys.path.insert(0, str(ROOT))


def _cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _version(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()


def _insert_incident(engine):
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, kind, severity, status, title,"
            " message, created_at) VALUES"
            " ('inc-l10', 'scan_failure', 'high', 'open',"
            " 'L10 probe incident', '', 1764560000.0)"))


def _incident_row(engine, table="incidents"):
    with engine.connect() as conn:
        return conn.execute(text(
            f"SELECT id, kind, status, title FROM {table}"
            " WHERE id = 'inc-l10'")).fetchone()


def test_l10_downgrade_0012_to_0011_archives_incidents(tmp_path):
    url = f"sqlite:///{tmp_path}/l10.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0012")
    assert _version(engine) == "0012"
    _insert_incident(engine)
    assert _incident_row(engine) is not None

    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "incidents" not in tables
    assert "incidents_0012_archive" in tables
    assert "domain_relationships" not in tables
    row = _incident_row(engine, "incidents_0012_archive")
    assert row is not None and row[2] == "open" and row[3] == "L10 probe incident"

    command.upgrade(_cfg_for(url), "0012")
    assert _version(engine) == "0012"
    row = _incident_row(engine)
    assert row is not None and row[1] == "scan_failure" and row[2] == "open"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "incidents_0012_archive" not in tables
    # The restored table still has its indexes (renamed back with it).
    with engine.connect() as conn:
        indexes = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='index'"
                 " AND tbl_name='incidents'"))}
    assert "ix_incidents_status" in indexes
    assert "ix_incidents_created_id" in indexes


def _insert_policy(engine):
    """Operator-authored containment policy + its real parent rows."""
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u-l10", "email": "l10@b.c", "name": "n",
             "password_hash": "h", "created_at": 1764560000.0}])
        conn.execute(metadata.tables["inventories"].insert(), [
            {"id": "inv-l10", "name": "n", "account_id": "a",
             "regions": [], "source": "import", "payload": {},
             "resource_count": 0, "gap_count": 0, "created_by": "u-l10",
             "created_at": 1764560000.0}])
        conn.execute(metadata.tables["recovery_contracts"].insert(), [
            {"id": "c-l10", "name": "n", "snapshot_id": "inv-l10",
             "body": {}, "version": 1, "created_by": "u-l10",
             "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(metadata.tables["containment_policies"].insert(), [
            {"id": "pol-l10", "contract_id": "c-l10",
             "name": "L10 probe policy", "operations": ["isolate"],
             "status": "active", "created_by": "u-l10",
             "created_at": 1764560000.0}])


def _policy_row(engine, table="containment_policies"):
    with engine.connect() as conn:
        return conn.execute(text(
            f"SELECT id, contract_id, name, status FROM {table}"
            " WHERE id = 'pol-l10'")).fetchone()


def test_l10_downgrade_0012_to_0011_archives_containment_policies(tmp_path):
    url = f"sqlite:///{tmp_path}/l10-pol.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0012")
    assert _version(engine) == "0012"
    _insert_policy(engine)
    assert _policy_row(engine) is not None

    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "containment_policies" not in tables
    assert "containment_policies_0012_archive" in tables
    # The other 0012 tables are still dropped (derived / re-derivable).
    assert "domain_relationships" not in tables
    assert "hardening_recommendations" not in tables
    assert "release_rebuilds" not in tables
    row = _policy_row(engine, "containment_policies_0012_archive")
    assert row is not None and row[1] == "c-l10"
    assert row[2] == "L10 probe policy" and row[3] == "active"

    command.upgrade(_cfg_for(url), "0012")
    assert _version(engine) == "0012"
    row = _policy_row(engine)
    assert row is not None and row[1] == "c-l10" and row[2] == "L10 probe policy"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "containment_policies_0012_archive" not in tables
    # The restored table still has its indexes (renamed back with it).
    with engine.connect() as conn:
        indexes = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='index'"
                 " AND tbl_name='containment_policies'"))}
    assert "ix_containment_policies_status" in indexes
    assert "ix_containment_policies_contract_id" in indexes
    assert "ix_containment_policies_created_id" in indexes
    # The re-created sibling tables come back empty (re-derivable).
    with engine.connect() as conn:
        for table in ("domain_relationships", "hardening_recommendations",
                      "release_rebuilds"):
            count = conn.execute(
                text(f"SELECT COUNT(*) FROM {table}")).scalar_one()
            assert count == 0, (table, count)


def _snapshot_full(engine, table):
    """Every column, in table order, as stored (JSON stays a string)."""
    with engine.connect() as conn:
        cols = [r[1] for r in conn.execute(
            text(f"PRAGMA table_info({table})"))]
        rows = conn.execute(
            text(f"SELECT * FROM {table} ORDER BY id")).fetchall()
    return cols, [tuple(r) for r in rows]


def _indexes(engine, table):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='index'"
                 " AND tbl_name=:t"), {"t": table})}


def test_l10_downgrade_0012_to_0011_preserves_full_rows(tmp_path):
    """Task 7: 0012 -> 0011 -> 0012 preserves every column, byte-identical.

    Seeds operator-created incidents (open / investigating / resolved,
    one FK-linked to a data source, one unicode title, one with a
    resolved_at + nested JSON details) and containment policies (active
    + superseded, nested JSON operations). Snapshots SELECT * before the
    downgrade; requires the archive rows AND the restored rows to equal
    the snapshot exactly — ids, FKs, JSON payloads, timestamps — with no
    duplicates, archive tables gone, and indexes intact.
    """
    url = f"sqlite:///{tmp_path}/l10-full.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0012")
    assert _version(engine) == "0012"
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u-l10", "email": "l10@b.c", "name": "n",
             "password_hash": "h", "created_at": 1764560000.0}])
        conn.execute(metadata.tables["data_sources"].insert(), [
            {"id": "ds-l10", "name": "src", "kind": "local_directory",
             "config": {}, "status": "never_synced", "enabled": True,
             "schedule_seconds": 0, "coverage": {}, "created_by": "u-l10",
             "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(metadata.tables["inventories"].insert(), [
            {"id": "inv-l10", "name": "n", "account_id": "a",
             "regions": [], "source": "import", "payload": {},
             "resource_count": 0, "gap_count": 0, "created_by": "u-l10",
             "created_at": 1764560000.0}])
        for cid in ("c-l10", "c-l10b"):
            conn.execute(metadata.tables["recovery_contracts"].insert(), [
                {"id": cid, "name": "n", "snapshot_id": "inv-l10",
                 "body": {}, "version": 1, "created_by": "u-l10",
                 "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity, status,"
            " title, message, resource_id, details, created_by, created_at,"
            " resolved_at) VALUES"
            " ('inc-1', 'ds-l10', 'scan_failure', 'high', 'open',"
            " 'Probe one', 'm1', 'res-1',"
            " '{\"a\": [1, 2], \"b\": {\"c\": \"d\"}}', 'u-l10',"
            " 1764560001.0, NULL),"
            " ('inc-2', NULL, 'vulnerability', 'critical', 'investigating',"
            " 'Un\u00efcode \u2014 probe \u2713', '', NULL, '{}', NULL,"
            " 1764560002.0, NULL),"
            " ('inc-3', 'ds-l10', 'manual', 'low', 'resolved',"
            " 'Probe three', 'm3', 'res-3', '{\"x\": true}', 'u-l10',"
            " 1764560003.0, 1764569999.0)"))
        conn.execute(text(
            "INSERT INTO containment_policies (id, contract_id, name,"
            " operations, status, created_by, created_at) VALUES"
            " ('pol-1', 'c-l10', 'Policy one',"
            " '[\"isolate\", {\"step\": \"revoke\", \"keys\": [\"k1\", \"k2\"]}]',"
            " 'active', 'u-l10', 1764560010.0),"
            " ('pol-2', 'c-l10b', 'Policy two', '[]',"
            " 'superseded', 'u-l10', 1764560011.0)"))
    inc_cols, inc_rows = _snapshot_full(engine, "incidents")
    pol_cols, pol_rows = _snapshot_full(engine, "containment_policies")
    assert len(inc_rows) == 3, inc_rows
    assert len(pol_rows) == 2, pol_rows

    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "incidents" not in tables
    assert "containment_policies" not in tables
    assert "incidents_0012_archive" in tables
    assert "containment_policies_0012_archive" in tables
    a_cols, a_inc = _snapshot_full(engine, "incidents_0012_archive")
    a_pcols, a_pol = _snapshot_full(engine, "containment_policies_0012_archive")
    assert a_cols == inc_cols, (a_cols, inc_cols)
    assert a_inc == inc_rows, (a_inc, inc_rows)
    assert a_pcols == pol_cols, (a_pcols, pol_cols)
    assert a_pol == pol_rows, (a_pol, pol_rows)

    command.upgrade(_cfg_for(url), "0012")
    assert _version(engine) == "0012"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "incidents_0012_archive" not in tables
    assert "containment_policies_0012_archive" not in tables
    r_cols, r_inc = _snapshot_full(engine, "incidents")
    r_pcols, r_pol = _snapshot_full(engine, "containment_policies")
    assert r_cols == inc_cols, (r_cols, inc_cols)
    assert r_inc == inc_rows, (r_inc, inc_rows)
    assert r_pcols == pol_cols, (r_pcols, pol_cols)
    assert r_pol == pol_rows, (r_pol, pol_rows)
    assert len({r[0] for r in r_inc}) == 3
    assert len({r[0] for r in r_pol}) == 2
    idx_inc = _indexes(engine, "incidents")
    idx_pol = _indexes(engine, "containment_policies")
    for want in ("ix_incidents_status", "ix_incidents_created_id",
                 "ix_incidents_source_id", "ix_incidents_kind",
                 "ix_incidents_resource_id", "ix_incidents_created_at"):
        assert want in idx_inc, idx_inc
    for want in ("ix_containment_policies_status",
                 "ix_containment_policies_contract_id",
                 "ix_containment_policies_created_id"):
        assert want in idx_pol, idx_pol
