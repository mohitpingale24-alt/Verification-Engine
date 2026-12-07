"""Task 9 — final migration reconciliation verification (regression pins).

Pins the verified state of the dev/ migration chain 0001-0018 on
disposable SQLite files (own TMPDIR via the tmp_path fixture):

- the chain is single and linear through 0018 (one head, no branch,
  no duplicate revision, exactly one 0008);
- a fresh install reaches head 0018 with an empty autogenerate diff
  and the merged incidents table in its final form;
- the ORIGINAL Mac 0007 database (no incidents table) upgrades to
  head with every operational row preserved;
- the ALTERNATIVE Mac 0008_incidents database (narrow incidents
  table, real rows, both open/resolved statuses) upgrades to head
  with every row and association preserved;
- the full 0013 incident-table alteration (finding_id add + check
  widened to the four L1 values) works on a table from the 0012 chain
  AND on a table that came through the merged 0015 path;
- the supported 0018 -> 0011 -> 0018 cycle preserves incidents and
  containment policies byte-identically (Tasks 7/7B/7C scope).

The narrow table is built with the Mac's 0008 DDL as recorded by the
fix round (evidence/worker-d-0015-matrix.py): it creates the table AS
``incidents``. This deliberately differs from the 7B/7C test
convention, which built it as ``incidents_narrow`` and renamed it —
on PostgreSQL that rename leaves the PK index named
``incidents_narrow_pkey`` while the real Mac path has
``incidents_pkey``. The Mac DDL is the faithful simulation; the
rename construction is not used here.
"""
import importlib.util
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import MetaData, create_engine, text
from sqlalchemy.exc import IntegrityError

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> dev root
sys.path.insert(0, str(ROOT))

# The Mac's 0008_incidents DDL (fix-round evidence
# worker-d-0015-matrix.py): creates the table AS `incidents`.
MAC_NARROW_DDL = """CREATE TABLE incidents (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    event_id VARCHAR(36) NOT NULL UNIQUE REFERENCES telemetry_events(id),
    status VARCHAR(16) NOT NULL,
    created_by VARCHAR(36) NOT NULL REFERENCES users(id),
    created_at FLOAT NOT NULL,
    CONSTRAINT ck_incident_status CHECK (status IN ('open', 'resolved'))
)"""

EXPECTED_INCIDENT_COLS = {"id", "source_id", "kind", "severity", "status",
                          "title", "message", "resource_id", "finding_id",
                          "details", "created_by", "created_at",
                          "resolved_at", "event_id"}
NEW_STATUS = "status IN ('open', 'investigating', 'contained', 'resolved')"
SEVERITY_CHECK = "severity IN ('low', 'medium', 'high', 'critical')"
MERGED_INDEXES = {"ix_incidents_created_id", "ix_incidents_source_id",
                  "ix_incidents_kind", "ix_incidents_status",
                  "ix_incidents_resource_id", "ix_incidents_created_at"}
EXPECTED_INCIDENT_FKS = {("source_id", "data_sources"),
                         ("finding_id", "vulnerability_findings"),
                         ("created_by", "users"),
                         ("event_id", "telemetry_events")}
T = 1764560000.0

_spec = importlib.util.spec_from_file_location(
    "m0015_task9", ROOT / "backend/migrations/versions/0015_incidents_merged.py")
m0015 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m0015)


def _cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _version(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()


def _tables(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}


def _views(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='view'"))}


def _columns(engine, table):
    with engine.connect() as conn:
        return [r[1] for r in conn.execute(
            text(f"PRAGMA table_info({table})"))]


def _table_sql(engine, table):
    with engine.connect() as conn:
        return conn.execute(text(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=:t"),
            {"t": table}).scalar_one()


def _fks(engine, table):
    with engine.connect() as conn:
        return {(r[3], r[2]) for r in conn.execute(
            text(f"PRAGMA foreign_key_list({table})"))}


def _index_names(engine, table):
    with engine.connect() as conn:
        return {r[1] for r in conn.execute(
            text(f"PRAGMA index_list({table})"))}


def _snapshot(engine, table):
    with engine.connect() as conn:
        cols = _columns(engine, table)
        rows = conn.execute(
            text(f"SELECT * FROM {table} ORDER BY id")).fetchall()
    return cols, [tuple(r) for r in rows]


def _rows_projected(engine, table, cols):
    """Current rows of `table`, projected onto the given (earlier) columns.

    Later migrations may ADD columns (e.g. 0014's
    data_sources.destination_revoked) — that is not a change to the
    preserved values.
    """
    with engine.connect() as conn:
        cur = _columns(engine, table)
        rows = conn.execute(
            text(f"SELECT * FROM {table} ORDER BY id")).fetchall()
    return [tuple(dict(zip(cur, r))[c] for c in cols) for r in rows]


def _assert_merged_incidents_schema(engine):
    sql = _table_sql(engine, "incidents")
    assert set(_columns(engine, "incidents")) == EXPECTED_INCIDENT_COLS
    assert NEW_STATUS in sql
    assert SEVERITY_CHECK in sql
    assert _fks(engine, "incidents") == EXPECTED_INCIDENT_FKS
    assert MERGED_INDEXES <= _index_names(engine, "incidents")
    # created_by must be nullable (the Mac's NOT NULL is relaxed).
    with engine.connect() as conn:
        cols = {r[1]: r for r in conn.execute(
            text("PRAGMA table_info(incidents)"))}
    assert cols["created_by"][3] == 0


def _seed_parents(engine):
    """Minimal real parents for incident associations at 0007."""
    md = MetaData()
    md.reflect(engine)
    with engine.begin() as conn:
        conn.execute(md.tables["users"].insert(), [
            {"id": "u-m7", "email": "m7@b.c", "name": "n",
             "password_hash": "h", "created_at": T, "role": "collaborator"}])
        conn.execute(md.tables["data_sources"].insert(), [
            {"id": "ds-m7", "name": "src-1", "kind": "local_directory",
             "config": {}, "status": "never_synced", "enabled": True,
             "schedule_seconds": 0, "coverage": {}, "created_by": "u-m7",
             "created_at": T, "updated_at": T}])
        conn.execute(md.tables["sbom_scans"].insert(), [
            {"id": "scan-def", "target": "/proj", "tool": "osv",
             "status": "completed", "component_count": 0, "finding_count": 0,
             "advisory_stale": False, "advisory_fetched_at": 1000.0,
             "created_by": "u-m7", "created_at": T}])
        conn.execute(md.tables["vulnerability_findings"].insert(), [
            {"id": "f-m7", "scan_id": "scan-def",
             "advisory_id": "GHSA-xxxx-yyyy-zzzz", "component_name": "pkg",
             "component_version": "1.0", "severity": "high",
             "fixed_version": "2.32.0", "summary": "s", "created_at": T}])
        conn.execute(md.tables["telemetry_events"].insert(), [
            {"id": "ev-m7", "kind": "scan", "message": "m1",
             "details": {}, "created_at": T},
            {"id": "ev-m7b", "kind": "scan", "message": "m2",
             "details": {}, "created_at": T},
            {"id": "ev-m7c", "kind": "scan", "message": "m3",
             "details": {}, "created_at": T},
            {"id": "ev-m7d", "kind": "scan", "message": "m4",
             "details": {}, "created_at": T}])


def test_9_single_linear_chain(tmp_path):
    url = f"sqlite:///{tmp_path / 'chain.db'}"
    script = ScriptDirectory.from_config(_cfg_for(url))
    assert list(script.get_heads()) == ["0024"]
    walk = []
    rev = "0024"
    while rev is not None:
        walk.append(rev)
        rev = script.get_revision(rev).down_revision
    assert walk == [f"{i:04d}" for i in range(24, 0, -1)]
    versions = [f for f in
                (ROOT / "backend/migrations/versions").iterdir()
                if f.suffix == ".py"]
    assert len(versions) == 24
    assert [f.name for f in versions if f.name.startswith("0008")] == [
        "0008_collection_roots.py"]
    parents = {}
    for rev_id in walk:
        for child in script.get_revision(rev_id).nextrev:
            parents.setdefault(rev_id, []).append(child)
    assert all(len(v) <= 1 for v in parents.values())


def test_9_fresh_install_head(tmp_path):
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    command.upgrade(_cfg_for(url), "head")
    engine = create_engine(url)
    assert _version(engine) == "0024"
    command.check(_cfg_for(url))
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    from backend.app.database import Base
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == []
    _assert_merged_incidents_schema(engine)
    assert "_0015_incidents_origin" not in _views(engine)
    assert not ({"incidents_0012_archive",
                 "containment_policies_0012_archive",
                 "incidents_0013_archive", "incidents_0015_archive",
                 "incidents_0015_narrow_archive"} & _tables(engine))


def test_9_mac_0007_upgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'mac0007.db'}"
    command.upgrade(_cfg_for(url), "0007")
    engine = create_engine(url)
    assert _version(engine) == "0007"
    assert "incidents" not in _tables(engine)
    assert "collection_roots" not in _tables(engine)
    _seed_parents(engine)
    snap_users = _snapshot(engine, "users")
    snap_ds = _snapshot(engine, "data_sources")
    command.upgrade(_cfg_for(url), "head")
    assert _version(engine) == "0024"
    assert _snapshot(engine, "users") == snap_users
    ds_cols, ds_rows = snap_ds
    assert _rows_projected(engine, "data_sources", ds_cols) == ds_rows
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT status, advisory_stale, advisory_fetched_at, "
            "correction_notice, finding_count FROM sbom_scans "
            "WHERE id='scan-def'")).fetchone()
    assert row[0] == "unknown" and row[1] == 1 and row[2] is None \
        and row[3] is not None and "G2 correction" in row[3] \
        and row[4] == 0
    assert "collection_roots" in _tables(engine)
    assert _snapshot(engine, "incidents")[1] == []
    assert "_0015_incidents_origin" not in _views(engine)
    assert not ({"incidents_0013_archive", "incidents_0015_archive",
                 "incidents_0015_narrow_archive"} & _tables(engine))
    _assert_merged_incidents_schema(engine)


def test_9_mac_0008_upgrade(tmp_path):
    url = f"sqlite:///{tmp_path / 'mac0008.db'}"
    command.upgrade(_cfg_for(url), "0007")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text(MAC_NARROW_DDL))
        conn.execute(text(
            "CREATE INDEX ix_incidents_created_id ON incidents"
            " (created_at, id)"))
    _seed_parents(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by,"
            " created_at) VALUES "
            "('inc-mac1', 'ev-m7', 'open', 'u-m7', 1764560100.0),"
            "('inc-mac2', 'ev-m7b', 'resolved', 'u-m7', 1764560200.0)"))
    with engine.connect() as conn:
        assert m0015._shape(conn) == "narrow"
    with engine.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num='0008'"))
    assert _version(engine) == "0008"
    assert "collection_roots" not in _tables(engine)
    command.upgrade(_cfg_for(url), "head")
    assert _version(engine) == "0024"
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id, event_id, status, created_by, created_at,"
            " kind, severity, title, message, details, source_id,"
            " resource_id, finding_id, resolved_at FROM incidents"
            " ORDER BY id")).fetchall()
    assert [tuple(r) for r in rows] == [
        ("inc-mac1", "ev-m7", "open", "u-m7", 1764560100.0, "", "medium",
         "", "", "{}", None, None, None, None),
        ("inc-mac2", "ev-m7b", "resolved", "u-m7", 1764560200.0, "",
         "medium", "", "", "{}", None, None, None, None)]
    assert "_0015_incidents_origin" in _views(engine)
    assert "collection_roots" in _tables(engine)
    assert not ({"incidents_0013_archive", "incidents_0015_archive",
                 "incidents_0015_narrow_archive"} & _tables(engine))
    _assert_merged_incidents_schema(engine)
    # The two Mac paths converge on the same final schema.
    fresh_url = f"sqlite:///{tmp_path / 'fresh2.db'}"
    command.upgrade(_cfg_for(fresh_url), "head")
    fresh = create_engine(fresh_url)
    assert (sorted(_columns(engine, "incidents")),
            sorted(_fks(engine, "incidents")),
            sorted(_index_names(engine, "incidents"))) == (
        sorted(_columns(fresh, "incidents")),
        sorted(_fks(fresh, "incidents")),
        sorted(_index_names(fresh, "incidents")))


def test_9_0013_alter_both_origins(tmp_path):
    # Origin 1: the 0012-chain table.
    url1 = f"sqlite:///{tmp_path / 'origin1.db'}"
    command.upgrade(_cfg_for(url1), "0012")
    o1 = create_engine(url1)
    md1 = MetaData()
    md1.reflect(o1)
    with o1.begin() as conn:
        conn.execute(md1.tables["users"].insert(), [
            {"id": "u1", "email": "a@b.c", "name": "n",
             "password_hash": "h", "created_at": 1.0, "role": "collaborator"}])
        conn.execute(md1.tables["incidents"].insert(), [
            {"id": "i-open", "kind": "manual", "severity": "medium",
             "status": "open", "title": "old incident", "message": "m",
             "created_by": "u1", "created_at": 1.0}])
    try:
        with o1.begin() as conn:
            conn.execute(text(
                "INSERT INTO incidents (id, kind, severity, status, title,"
                " message, created_by, created_at) VALUES ('i-c', 'manual',"
                " 'low', 'contained', 't', 'm', 'u1', 1.0)"))
        raise AssertionError("contained accepted at 0012")
    except IntegrityError:
        pass
    command.upgrade(_cfg_for(url1), "0013")
    assert _version(o1) == "0013"
    assert "finding_id" in _columns(o1, "incidents")
    assert NEW_STATUS in _table_sql(o1, "incidents")
    with o1.connect() as conn:
        row = conn.execute(text(
            "SELECT status, finding_id FROM incidents "
            "WHERE id='i-open'")).fetchone()
    assert row == ("open", None)
    with o1.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, kind, severity, status, title,"
            " message, created_by, created_at) VALUES ('i-c', 'manual',"
            " 'low', 'contained', 't', 'm', 'u1', 1.0)"))
    assert "i-c" in [r[0] for r in _snapshot(o1, "incidents")[1]]

    # Origin 2: a table that came through the merged 0015 path.
    url2 = f"sqlite:///{tmp_path / 'origin2.db'}"
    command.upgrade(_cfg_for(url2), "0007")
    o2 = create_engine(url2)
    with o2.begin() as conn:
        conn.execute(text(MAC_NARROW_DDL))
        conn.execute(text(
            "CREATE INDEX ix_incidents_created_id ON incidents"
            " (created_at, id)"))
    _seed_parents(o2)
    with o2.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by,"
            " created_at) VALUES ('inc-mac1', 'ev-m7', 'open', 'u-m7',"
            " 1764560100.0)"))
    with o2.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num='0008'"))
    command.upgrade(_cfg_for(url2), "head")
    with o2.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity, status,"
            " title, message, resource_id, finding_id, details, created_by,"
            " created_at, resolved_at, event_id) VALUES "
            "('inc-pm1', 'ds-m7', 'manual', 'critical', 'open',"
            " 'Post-merge probe', 'm', 'res-m7a', 'f-m7', '{\"k\": 1}',"
            " 'u-m7', 1764560300.0, 1764560400.0, 'ev-m7c')"))
    snap_head = _snapshot(o2, "incidents")
    command.downgrade(_cfg_for(url2), "0012")
    assert _version(o2) == "0012"
    assert _columns(o2, "incidents") == ["id", "event_id", "status",
                                         "created_by", "created_at"]
    command.upgrade(_cfg_for(url2), "0013")
    assert _version(o2) == "0013"
    assert "finding_id" in _columns(o2, "incidents")
    assert NEW_STATUS in _table_sql(o2, "incidents")
    with o2.connect() as conn:
        row = conn.execute(text(
            "SELECT finding_id FROM incidents WHERE id='inc-pm1'")).fetchone()
    assert row == ("f-m7",)
    assert "incidents_0013_archive" not in _tables(o2)
    command.upgrade(_cfg_for(url2), "head")
    assert _version(o2) == "0024"
    assert _snapshot(o2, "incidents") == snap_head
    assert not ({"incidents_0013_archive", "incidents_0015_archive",
                 "incidents_0015_narrow_archive"} & _tables(o2))


def test_9_full_cycle_0024_to_0011_and_back(tmp_path):
    url = f"sqlite:///{tmp_path / 'cycle.db'}"
    command.upgrade(_cfg_for(url), "0007")
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text(MAC_NARROW_DDL))
        conn.execute(text(
            "CREATE INDEX ix_incidents_created_id ON incidents"
            " (created_at, id)"))
    _seed_parents(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by,"
            " created_at) VALUES ('inc-mac1', 'ev-m7', 'open', 'u-m7',"
            " 1764560100.0)"))
    with engine.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num='0008'"))
    command.upgrade(_cfg_for(url), "head")
    md = MetaData()
    md.reflect(engine)
    with engine.begin() as conn:
        conn.execute(md.tables["inventories"].insert(), [
            {"id": "inv-m7", "name": "inv-1", "account_id": "acc-1",
             "regions": ["us-east-1"], "source": "import", "payload": {},
             "resource_count": 0, "gap_count": 0, "created_by": "u-m7",
             "created_at": T}])
        conn.execute(md.tables["recovery_contracts"].insert(), [
            {"id": "ct-m7", "name": "ct", "snapshot_id": "inv-m7",
             "body": {}, "version": 1, "created_by": "u-m7",
             "created_at": T, "updated_at": T}])
        conn.execute(md.tables["containment_policies"].insert(), [
            {"id": "pol-m8a", "contract_id": "ct-m7", "name": "p1",
             "operations": ["isolate"], "status": "active",
             "created_by": "u-m7", "created_at": T}])
    snap_inc = _snapshot(engine, "incidents")
    snap_pol = _snapshot(engine, "containment_policies")
    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    assert _columns(engine, "incidents_0012_archive") == [
        "id", "event_id", "status", "created_by", "created_at"]
    assert _snapshot(engine, "incidents_0012_archive")[1] != []
    assert "incidents_0015_narrow_archive" in _tables(engine)
    assert "containment_policies_0012_archive" in _tables(engine)
    command.upgrade(_cfg_for(url), "head")
    assert _version(engine) == "0024"
    assert _snapshot(engine, "incidents") == snap_inc
    assert _snapshot(engine, "containment_policies") == snap_pol
    assert not ({"incidents_0012_archive",
                 "containment_policies_0012_archive",
                 "incidents_0013_archive", "incidents_0015_archive",
                 "incidents_0015_narrow_archive"} & _tables(engine))
    assert "_0015_incidents_origin" in _views(engine)
