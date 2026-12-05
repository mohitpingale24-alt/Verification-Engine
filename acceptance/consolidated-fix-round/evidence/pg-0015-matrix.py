"""Worker D 0015 matrix on PostgreSQL (throwaway DB csx_wd_0015).

Runs as OS user postgres over the Unix socket (peer auth). Covers the
Postgres-only branches 0015 never exercises on SQLite: the ALTER-based
narrow transform/reverse, plain add_column, marker view on Postgres.
  (i)  fresh-DB upgrade to head 0015; alembic check clean; autogenerate
       empty; merged incidents schema inspected.
  (ii) path (b): 0007 -> narrow DDL + rows at version 0008 -> stepwise to
       0015 -> downgrade 0015->0014 (narrow-reverse) -> re-upgrade 0015.
  (iii) downgrades 0015->0014->0013->0012->0011 with the L10 archive check.
"""
import sys
from pathlib import Path

ROOT = Path("/tmp/pg-dev")
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from backend.app.database import Base

URL = "postgresql+psycopg2://postgres@/csx_wd_0015?host=/var/run/postgresql"
EXPECTED_COLS = {"id", "source_id", "kind", "severity", "status", "title",
                 "message", "resource_id", "finding_id", "details",
                 "created_by", "created_at", "resolved_at", "event_id"}
EXPECTED_INDEXES = {"ix_incidents_created_id", "ix_incidents_source_id",
                    "ix_incidents_kind", "ix_incidents_status",
                    "ix_incidents_resource_id", "ix_incidents_created_at"}

NARROW_DDL = """
CREATE TABLE incidents (
    id VARCHAR(36) PRIMARY KEY,
    event_id VARCHAR(36) NOT NULL UNIQUE REFERENCES telemetry_events(id),
    status VARCHAR(16) NOT NULL,
    created_by VARCHAR(36) NOT NULL REFERENCES users(id),
    created_at FLOAT NOT NULL,
    CONSTRAINT ck_incident_status CHECK (status IN ('open', 'resolved'))
)
"""


def cfg_for():
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = URL
    return cfg


def norm(s):
    return " ".join(str(s).replace("(", " ").replace(")", " ").split())


def check_values(sqltext):
    """Value set inside a Postgres check expression, whatever its form
    (IN (...) or = ANY (ARRAY[...])); SQLite returns the IN (...) text."""
    import re
    return set(re.findall(r"'([^']*)'", str(sqltext)))


def version(engine):
    with engine.connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def tables(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(text(
            "SELECT tablename FROM pg_tables WHERE schemaname='public'"))}


def check_merged_schema(engine, label):
    insp = inspect(engine)
    cols = {c["name"] for c in insp.get_columns("incidents")}
    assert cols == EXPECTED_COLS, (label, cols)
    colmap = {c["name"]: c for c in insp.get_columns("incidents")}
    assert colmap["event_id"]["nullable"] is True, label
    assert colmap["created_by"]["nullable"] is True, label
    assert colmap["title"]["nullable"] is False, label
    checks = {c["name"]: check_values(c["sqltext"])
              for c in insp.get_check_constraints("incidents")}
    assert checks.get("ck_incident_status") == {
        "open", "investigating", "contained", "resolved"}, (label, checks)
    assert checks.get("ck_incident_severity") == {
        "low", "medium", "high", "critical"}, (label, checks)
    idx = {i["name"] for i in insp.get_indexes("incidents")}
    assert idx == EXPECTED_INDEXES, (label, idx)
    fks = {(f["constrained_columns"][0], f["referred_table"],
            f["referred_columns"][0])
           for f in insp.get_foreign_keys("incidents")}
    assert ("event_id", "telemetry_events", "id") in fks, (label, fks)
    assert ("finding_id", "vulnerability_findings", "id") in fks, (label, fks)
    print(f"{label}: merged schema verified on Postgres PASS")


def check_autogen(engine, label):
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == [], (label, diffs)
    print(f"{label}: autogenerate diff EMPTY PASS")


eng = create_engine(URL)

# ---- (i) fresh install to head
command.upgrade(cfg_for(), "head")
assert version(eng) == "0015", version(eng)
print("(i-pg) fresh install -> head: 0015 PASS")
command.check(cfg_for())
print("(i-pg) alembic check on head DB: CLEAN PASS")
check_autogen(eng, "(i-pg) fresh head 0015")
check_merged_schema(eng, "(i-pg) fresh head 0015")

# ---- (iii) downgrades with L10 (on the fresh head DB)
md = MetaData()
md.reflect(eng)
with eng.begin() as conn:
    conn.execute(md.tables["users"].insert(), [
        {"id": "u-pg", "email": "pg@b.c", "name": "n",
         "password_hash": "h", "created_at": 1764560000.0}])
    conn.execute(md.tables["inventories"].insert(), [
        {"id": "inv-pg", "name": "n", "account_id": "a",
         "regions": [], "source": "import", "payload": {},
         "resource_count": 0, "gap_count": 0, "created_by": "u-pg",
         "created_at": 1764560000.0}])
    conn.execute(md.tables["recovery_contracts"].insert(), [
        {"id": "c-pg", "name": "n", "snapshot_id": "inv-pg",
         "body": {}, "version": 1, "created_by": "u-pg",
         "created_at": 1764560000.0, "updated_at": 1764560000.0}])
    conn.execute(md.tables["incidents"].insert(), [
        {"id": "inc-pg", "kind": "manual", "severity": "high",
         "status": "open", "title": "PG probe incident", "message": "m",
         "created_by": "u-pg", "created_at": 1764560000.0, "event_id": None}])
    conn.execute(md.tables["containment_policies"].insert(), [
        {"id": "pol-pg", "contract_id": "c-pg", "name": "PG probe policy",
         "operations": ["isolate"], "status": "active", "created_by": "u-pg",
         "created_at": 1764560000.0}])
command.downgrade(cfg_for(), "0014")
assert version(eng) == "0014"
assert "event_id" not in {c["name"] for c in inspect(eng).get_columns("incidents")}
print("(iii-pg) downgrade 0015 -> 0014 PASS (event_id dropped, rows kept)")
command.downgrade(cfg_for(), "0013")
assert version(eng) == "0013"
assert "pg_destinations" not in tables(eng)
print("(iii-pg) downgrade 0014 -> 0013 PASS")
command.downgrade(cfg_for(), "0012")
assert version(eng) == "0012"
command.downgrade(cfg_for(), "0011")
assert version(eng) == "0011"
t = tables(eng)
assert "incidents" not in t and "incidents_0012_archive" in t
assert "containment_policies" not in t and "containment_policies_0012_archive" in t
with eng.connect() as conn:
    row = conn.execute(text(
        "SELECT status, title FROM incidents_0012_archive"
        " WHERE id='inc-pg'")).fetchone()
    assert tuple(row) == ("open", "PG probe incident"), row
    row = conn.execute(text(
        "SELECT contract_id, name FROM containment_policies_0012_archive"
        " WHERE id='pol-pg'")).fetchone()
    assert tuple(row) == ("c-pg", "PG probe policy"), row
print("(iii-pg) downgrades to 0011 PASS (L10: both archives hold rows)")
command.upgrade(cfg_for(), "head")
assert version(eng) == "0015"
with eng.connect() as conn:
    assert conn.execute(text(
        "SELECT COUNT(*) FROM incidents WHERE id='inc-pg'")).scalar_one() == 1
    assert conn.execute(text(
        "SELECT COUNT(*) FROM containment_policies WHERE id='pol-pg'")).scalar_one() == 1
check_merged_schema(eng, "(iii-pg) re-upgrade to head 0015")
print("(iii-pg) re-upgrade to head 0015 PASS (both rows restored)")

# ---- (ii) path (b): narrow table applied (separate database; a
#      downgrade to base on this DB is not used — on Postgres it fails
#      on the L10 archive's FK to data_sources, a pre-existing L10
#      behaviour outside the required downgrade matrix, see evidence)
URL2 = "postgresql+psycopg2://postgres@/csx_wd_0015b?host=/var/run/postgresql"


def cfg_for2():
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = URL2
    return cfg


eng2 = create_engine(URL2)
command.upgrade(cfg_for2(), "0007")
assert version(eng2) == "0007"
with eng2.begin() as conn:
    conn.execute(text(
        "INSERT INTO users (id, email, name, password_hash, created_at)"
        " VALUES ('u1', 'a@b.c', 'n', 'h', 1.0)"))
    conn.execute(text(
        "INSERT INTO telemetry_events (id, kind, message, details, created_at)"
        " VALUES ('ev1', 'k', 'm', '{}', 1.0), ('ev2', 'k', 'm', '{}', 2.0)"))
    conn.execute(text(NARROW_DDL))
    conn.execute(text(
        "CREATE INDEX ix_incidents_created_id ON incidents (created_at, id)"))
    conn.execute(text(
        "INSERT INTO incidents (id, event_id, status, created_by, created_at)"
        " VALUES ('inc-b1', 'ev1', 'open', 'u1', 3.0),"
        " ('inc-b2', 'ev2', 'resolved', 'u1', 4.0)"))
    conn.execute(text("UPDATE alembic_version SET version_num='0008'"))
assert version(eng2) == "0008"
print("(ii-pg) fixture: Mac narrow table applied at version 0008, 2 rows PASS")
# Prove the Postgres inspector sees the auto-named unique (the transform
# relies on it to drop the uniqueness).
ucs = inspect(eng2).get_unique_constraints("incidents")
print("(ii-pg) narrow unique constraints seen by inspector:", ucs)
assert any(u.get("column_names") == ["event_id"] for u in ucs)
for rev in ("0009", "0010", "0011", "0012", "0013", "0014", "0015"):
    command.upgrade(cfg_for2(), rev)
    assert version(eng2) == rev, (rev, version(eng2))
    print(f"(ii-pg) step upgrade -> {rev} PASS")
check_merged_schema(eng2, "(ii-pg) head 0015 after narrow upgrade")
with eng2.connect() as conn:
    rows = conn.execute(text(
        "SELECT id, event_id, status, created_by, title, kind, severity"
        " FROM incidents ORDER BY id")).fetchall()
assert [tuple(r) for r in rows] == [
    ("inc-b1", "ev1", "open", "u1", "", "", "medium"),
    ("inc-b2", "ev2", "resolved", "u1", "", "", "medium"),
], rows
print("(ii-pg) narrow rows preserved with event associations + status"
      " history PASS")
with eng2.connect() as conn:
    views = {r[0] for r in conn.execute(text(
        "SELECT viewname FROM pg_views WHERE schemaname='public'"))}
assert "_0015_incidents_origin" in views
print("(ii-pg) marker view present after narrow transform PASS")
command.downgrade(cfg_for2(), "0014")
assert version(eng2) == "0014"
cols = {c["name"] for c in inspect(eng2).get_columns("incidents")}
assert cols == {"id", "event_id", "status", "created_by", "created_at"}, cols
colmap = {c["name"]: c for c in inspect(eng2).get_columns("incidents")}
assert colmap["event_id"]["nullable"] is False
assert colmap["created_by"]["nullable"] is False
ucs = inspect(eng2).get_unique_constraints("incidents")
assert any(u.get("column_names") == ["event_id"] for u in ucs), ucs
checks = {c["name"]: check_values(c["sqltext"])
          for c in inspect(eng2).get_check_constraints("incidents")}
assert checks.get("ck_incident_status") == {"open", "resolved"}, checks
with eng2.connect() as conn:
    rows = conn.execute(text(
        "SELECT id, event_id, status, created_by FROM incidents"
        " ORDER BY id")).fetchall()
    assert [tuple(r) for r in rows] == [("inc-b1", "ev1", "open", "u1"),
                                        ("inc-b2", "ev2", "resolved", "u1")], rows
try:
    with eng2.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by, created_at)"
            " VALUES ('inc-dup', 'ev1', 'open', 'u1', 5.0)"))
    raise AssertionError("duplicate event_id accepted after narrow-reverse")
except IntegrityError:
    pass
print("(ii-pg) downgrade 0015 -> 0014 PASS (narrow shape restored:"
      " 5 cols, event_id NOT NULL UNIQUE, created_by NOT NULL,"
      " open/resolved check, rows preserved)")
command.upgrade(cfg_for2(), "head")
assert version(eng2) == "0015"
check_merged_schema(eng2, "(ii-pg) re-upgrade to head 0015")
with eng2.connect() as conn:
    assert conn.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one() == 2
command.check(cfg_for2())
check_autogen(eng2, "(ii-pg) re-upgraded head 0015")
print("(ii-pg) narrow-reverse downgrade + re-upgrade: ALL PASS")
print("ALL POSTGRES 0015 MATRIX CHECKS PASSED")
