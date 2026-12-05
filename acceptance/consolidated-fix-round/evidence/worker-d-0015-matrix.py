"""Worker D 0015 matrix (throwaway SQLite, dev/ only).

(i)   fresh-DB upgrade to head 0015; alembic check clean; autogenerate empty;
      merged incidents schema inspected.
(ii)  path (a): step-upgrade 0007->...->0015 (seed incident+policy at 0012);
      downgrades 0015->0014->0013->0012->0011 (L10 archive check); re-upgrade.
(iii) explicit 0013-against-merged-table: 0014 -> DROP incidents -> 0015
      (create path) -> seed open+contained rows -> downgrade to 0012 ->
      re-upgrade 0013->0014->0015; plus the empty create-path variant.
(iv)  path (b): fixture DB with the Mac narrow incidents table applied
      (version 0008) -> stepwise upgrade to 0015 -> downgrade 0015->0014
      (narrow-reverse) -> re-upgrade to 0015.
(v)   merged schema == create_all model schema (inspector comparison).
"""
import sys
from pathlib import Path

ROOT = Path("/home/hatch/workspace/eri_data_collection/dev")
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from backend.app.database import Base

TMP = Path("/tmp/worker-d-0015")
TMP.mkdir(exist_ok=True)

EXPECTED_COLS = ["id", "source_id", "kind", "severity", "status", "title",
                 "message", "resource_id", "finding_id", "details",
                 "created_by", "created_at", "resolved_at", "event_id"]
EXPECTED_INDEXES = {"ix_incidents_created_id", "ix_incidents_source_id",
                    "ix_incidents_kind", "ix_incidents_status",
                    "ix_incidents_resource_id", "ix_incidents_created_at"}
NEW_STATUS = "status IN ('open', 'investigating', 'contained', 'resolved')"
SEVERITY_CHECK = "severity IN ('low', 'medium', 'high', 'critical')"

NARROW_DDL = """
CREATE TABLE incidents (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    event_id VARCHAR(36) NOT NULL UNIQUE REFERENCES telemetry_events(id),
    status VARCHAR(16) NOT NULL,
    created_by VARCHAR(36) NOT NULL REFERENCES users(id),
    created_at FLOAT NOT NULL,
    CONSTRAINT ck_incident_status CHECK (status IN ('open', 'resolved'))
)
"""
NARROW_IDX = "CREATE INDEX ix_incidents_created_id ON incidents (created_at, id)"


def cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def version(engine):
    with engine.connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def tables(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}


def cols(engine, table="incidents"):
    return [c["name"] for c in inspect(engine).get_columns(table)]


def check_autogen(engine, label):
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == [], (label, diffs)
    print(f"{label}: autogenerate diff EMPTY PASS")


def check_merged_schema(engine, label):
    insp = inspect(engine)
    got_cols = cols(engine)
    # Column ORDER differs by path (0013 appends finding_id, 0015 appends
    # event_id; create_all uses model order) — autogenerate does not
    # compare order, and the diff is empty on all paths. Compare the set.
    assert sorted(got_cols) == sorted(EXPECTED_COLS), (label, got_cols)
    colmap = {c["name"]: c for c in insp.get_columns("incidents")}
    assert colmap["event_id"]["nullable"] is True, label
    assert colmap["created_by"]["nullable"] is True, label
    assert colmap["title"]["nullable"] is False, label
    assert colmap["kind"]["nullable"] is False, label
    checks = {c["name"]: c["sqltext"] for c in insp.get_check_constraints("incidents")}
    assert checks.get("ck_incident_status") == NEW_STATUS, (label, checks)
    assert checks.get("ck_incident_severity") == SEVERITY_CHECK, (label, checks)
    idx = {i["name"] for i in insp.get_indexes("incidents")}
    assert idx == EXPECTED_INDEXES, (label, idx)
    fks = {(f["constrained_columns"][0], f["referred_table"], f["referred_columns"][0])
           for f in insp.get_foreign_keys("incidents")}
    assert ("event_id", "telemetry_events", "id") in fks, (label, fks)
    assert ("finding_id", "vulnerability_findings", "id") in fks, (label, fks)
    assert ("source_id", "data_sources", "id") in fks, (label, fks)
    assert ("created_by", "users", "id") in fks, (label, fks)
    print(f"{label}: merged schema verified"
          " (14 cols, event_id+created_by nullable, 4-value status check,"
          " severity check, 6 indexes, 4 FKs) PASS")


def fresh_db(name):
    p = TMP / name
    if p.exists():
        p.unlink()
    return f"sqlite:///{p}", create_engine(f"sqlite:///{p}")


def seed_parents(engine, user="u-wd"):
    md = MetaData()
    md.reflect(engine)
    with engine.begin() as conn:
        conn.execute(md.tables["users"].insert(), [
            {"id": user, "email": "wd@b.c", "name": "n",
             "password_hash": "h", "created_at": 1764560000.0}])
        conn.execute(md.tables["inventories"].insert(), [
            {"id": "inv-wd", "name": "n", "account_id": "a",
             "regions": [], "source": "import", "payload": {},
             "resource_count": 0, "gap_count": 0, "created_by": user,
             "created_at": 1764560000.0}])
        conn.execute(md.tables["recovery_contracts"].insert(), [
            {"id": "c-wd", "name": "n", "snapshot_id": "inv-wd",
             "body": {}, "version": 1, "created_by": user,
             "created_at": 1764560000.0, "updated_at": 1764560000.0}])


def seed_merged_rows(engine):
    md = MetaData()
    md.reflect(engine)
    with engine.begin() as conn:
        conn.execute(md.tables["incidents"].insert(), [
            {"id": "inc-wd", "kind": "manual", "severity": "high",
             "status": "open", "title": "WD probe incident", "message": "m",
             "created_by": "u-wd", "created_at": 1764560000.0,
             "event_id": None}])
        conn.execute(md.tables["containment_policies"].insert(), [
            {"id": "pol-wd", "contract_id": "c-wd",
             "name": "WD probe policy", "operations": ["isolate"],
             "status": "active", "created_by": "u-wd",
             "created_at": 1764560000.0}])


# ============ (i) fresh install to head 0015 ============
url, eng = fresh_db("fresh.db")
command.upgrade(cfg_for(url), "head")
assert version(eng) == "0015", version(eng)
print("(i) fresh install -> head: 0015 PASS")
command.check(cfg_for(url))
print("(i) alembic check on head DB: CLEAN PASS")
check_autogen(eng, "(i) fresh head 0015")
check_merged_schema(eng, "(i) fresh head 0015")

# ============ (ii) path (a): step-upgrade from 0007 ============
url2, eng2 = fresh_db("step.db")
command.upgrade(cfg_for(url2), "0007")
assert version(eng2) == "0007"
print("(ii-a) upgrade -> 0007 PASS")
for rev in ("0008", "0009", "0010", "0011", "0012", "0013", "0014", "0015"):
    command.upgrade(cfg_for(url2), rev)
    assert version(eng2) == rev, (rev, version(eng2))
    print(f"(ii-a) step upgrade -> {rev} PASS")
check_merged_schema(eng2, "(ii-a) head 0015 after step-upgrade")
# L10 seed at 0012-equivalent state is not possible now (already at 0015);
# seed rows at head, then downgrade through 0012->0011 to check the archive.
seed_parents(eng2)
seed_merged_rows(eng2)
command.downgrade(cfg_for(url2), "0014")
assert version(eng2) == "0014"
assert "pg_destinations" in tables(eng2)  # 0014's tables stay at 0014
assert "event_id" not in cols(eng2), "0015 downgrade must drop event_id"
print("(ii) downgrade 0015 -> 0014 PASS (event_id dropped, rows kept,"
      " 0014 tables stay)")
command.downgrade(cfg_for(url2), "0013")
assert version(eng2) == "0013"
assert "pg_destinations" not in tables(eng2)
assert "pg_destination_audit" not in tables(eng2)
print("(ii) downgrade 0014 -> 0013 PASS (pg_destinations +"
      " pg_destination_audit gone)")
command.downgrade(cfg_for(url2), "0012")
assert version(eng2) == "0012"
with eng2.connect() as conn:
    cols12 = {r[1] for r in conn.execute(text("PRAGMA table_info(incidents)"))}
assert "finding_id" not in cols12
print("(ii) downgrade 0013 -> 0012 PASS (finding_id gone, incident kept)")
command.downgrade(cfg_for(url2), "0011")
assert version(eng2) == "0011"
t = tables(eng2)
assert "incidents" not in t and "incidents_0012_archive" in t
assert "containment_policies" not in t and "containment_policies_0012_archive" in t
assert "domain_relationships" not in t
assert "hardening_recommendations" not in t and "release_rebuilds" not in t
with eng2.connect() as conn:
    row = conn.execute(text(
        "SELECT status, title FROM incidents_0012_archive"
        " WHERE id='inc-wd'")).fetchone()
    assert row == ("open", "WD probe incident"), row
    row = conn.execute(text(
        "SELECT contract_id, name, status FROM containment_policies_0012_archive"
        " WHERE id='pol-wd'")).fetchone()
    assert row == ("c-wd", "WD probe policy", "active"), row
print("(ii) downgrade 0012 -> 0011 PASS (L10: both archives hold rows)")
command.upgrade(cfg_for(url2), "head")
assert version(eng2) == "0015"
with eng2.connect() as conn:
    assert conn.execute(text(
        "SELECT COUNT(*) FROM incidents WHERE id='inc-wd'")).scalar_one() == 1
    assert conn.execute(text(
        "SELECT COUNT(*) FROM containment_policies WHERE id='pol-wd'")).scalar_one() == 1
assert "incidents_0012_archive" not in tables(eng2)
assert "containment_policies_0012_archive" not in tables(eng2)
check_merged_schema(eng2, "(ii) re-upgrade to head 0015")
print("(ii) re-upgrade 0011 -> head 0015 PASS (both rows restored)")

# ============ (iii) 0013's alter against a merged-created table ============
url3, eng3 = fresh_db("merged0013.db")
command.upgrade(cfg_for(url3), "0014")
assert version(eng3) == "0014"
with eng3.begin() as conn:
    conn.execute(text("DROP TABLE incidents"))
command.upgrade(cfg_for(url3), "0015")  # create path: 0015 creates incidents
assert version(eng3) == "0015"
check_merged_schema(eng3, "(iii) 0015 create-path table")
seed_parents(eng3)
md = MetaData()
md.reflect(eng3)
with eng3.begin() as conn:
    conn.execute(md.tables["incidents"].insert(), [
        {"id": "inc-m1", "kind": "manual", "severity": "high",
         "status": "open", "title": "merged open", "message": "m",
         "created_by": "u-wd", "created_at": 1764560000.0, "event_id": None},
        {"id": "inc-m2", "kind": "scan_failure", "severity": "critical",
         "status": "contained", "title": "merged contained", "message": "m",
         "created_by": "u-wd", "created_at": 1764560000.0, "event_id": None}])
print("(iii) seeded open + contained rows on the 0015-created table PASS")
command.downgrade(cfg_for(url3), "0014")
assert version(eng3) == "0014"
assert "event_id" not in cols(eng3)
with eng3.connect() as conn:
    assert conn.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one() == 2
print("(iii) downgrade 0015 -> 0014 PASS (rows kept, event_id column dropped)")
command.downgrade(cfg_for(url3), "0013")
command.downgrade(cfg_for(url3), "0012")
assert version(eng3) == "0012"
with eng3.connect() as conn:
    row = conn.execute(text(
        "SELECT status FROM incidents WHERE id='inc-m2'")).fetchone()
    assert row == ("investigating",), row  # 0013 downgrade maps contained
    row = conn.execute(text(
        "SELECT status FROM incidents WHERE id='inc-m1'")).fetchone()
    assert row == ("open",), row
    cols12 = {r[1] for r in conn.execute(text("PRAGMA table_info(incidents)"))}
assert "finding_id" not in cols12
print("(iii) downgrades to 0012 PASS (0013's downgrade acted on the"
      " merged-created table: finding_id gone, contained->investigating)")
command.upgrade(cfg_for(url3), "0013")  # 0013's alter on merged-created table
assert version(eng3) == "0013"
with eng3.connect() as conn:
    cols13 = {r[1] for r in conn.execute(text("PRAGMA table_info(incidents)"))}
assert "finding_id" in cols13
assert "title" in cols13 and "event_id" not in cols13
print("(iii) re-upgrade 0012 -> 0013 PASS (0013's alter applied cleanly to"
      " the merged-created table)")
command.upgrade(cfg_for(url3), "head")
assert version(eng3) == "0015"
check_merged_schema(eng3, "(iii) re-upgrade to head 0015")
with eng3.connect() as conn:
    assert conn.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one() == 2
command.check(cfg_for(url3))
check_autogen(eng3, "(iii) re-upgraded head 0015")
print("(iii) 0013-against-merged-table case: ALL PASS")
# (iii-empty) create-path with no rows: downgrade drops the table,
# re-upgrade 0013 skips the alter, 0015 recreates.
url3b, eng3b = fresh_db("merged0013empty.db")
command.upgrade(cfg_for(url3b), "0014")
with eng3b.begin() as conn:
    conn.execute(text("DROP TABLE incidents"))
command.upgrade(cfg_for(url3b), "0015")
assert version(eng3b) == "0015" and "incidents" in tables(eng3b)
command.downgrade(cfg_for(url3b), "0012")
assert version(eng3b) == "0012"
assert "incidents" not in tables(eng3b)
command.upgrade(cfg_for(url3b), "head")
assert version(eng3b) == "0015"
check_merged_schema(eng3b, "(iii-empty) re-upgrade to head 0015")
check_autogen(eng3b, "(iii-empty) re-upgraded head 0015")
print("(iii-empty) create-path empty-table round-trip: ALL PASS")

# ============ (iv) path (b): Mac narrow table applied ============
url4, eng4 = fresh_db("narrow.db")
command.upgrade(cfg_for(url4), "0007")
assert version(eng4) == "0007"
with eng4.begin() as conn:
    conn.execute(text(
        "INSERT INTO users (id, email, name, password_hash, created_at)"
        " VALUES ('u1', 'a@b.c', 'n', 'h', 1.0)"))
    conn.execute(text(
        "INSERT INTO telemetry_events (id, kind, message, details, created_at)"
        " VALUES ('ev1', 'k', 'm', '{}', 1.0), ('ev2', 'k', 'm', '{}', 2.0)"))
    conn.execute(text(NARROW_DDL))
    conn.execute(text(NARROW_IDX))
    conn.execute(text(
        "INSERT INTO incidents (id, event_id, status, created_by, created_at)"
        " VALUES ('inc-b1', 'ev1', 'open', 'u1', 3.0),"
        " ('inc-b2', 'ev2', 'resolved', 'u1', 4.0)"))
    # Fixture: this applies the Mac 0008's schema transform (the narrow
    # DDL above) and records the version that migration would record.
    # It is fixture construction on a disposable copy, not a stamp of a
    # real database: the schema transform IS applied first.
    conn.execute(text("UPDATE alembic_version SET version_num='0008'"))
assert version(eng4) == "0008"
assert cols(eng4) == ["id", "event_id", "status", "created_by", "created_at"]
print("(iv-b) fixture: Mac narrow table applied at version 0008, 2 rows PASS")
for rev in ("0009", "0010", "0011", "0012", "0013", "0014", "0015"):
    command.upgrade(cfg_for(url4), rev)
    assert version(eng4) == rev, (rev, version(eng4))
    print(f"(iv-b) step upgrade -> {rev} PASS")
check_merged_schema(eng4, "(iv-b) head 0015 after narrow upgrade")
with eng4.connect() as conn:
    rows = conn.execute(text(
        "SELECT id, event_id, status, created_by, title, kind, severity"
        " FROM incidents ORDER BY id")).fetchall()
assert rows == [
    ("inc-b1", "ev1", "open", "u1", "", "", "medium"),
    ("inc-b2", "ev2", "resolved", "u1", "", "", "medium"),
], rows
print("(iv-b) narrow rows preserved with event associations + status"
      " history (open/resolved intact) PASS")
with eng4.connect() as conn:
    views = {r[0] for r in conn.execute(
        text("SELECT name FROM sqlite_master WHERE type='view'"))}
assert "_0015_incidents_origin" in views
print("(iv-b) marker view present after narrow transform PASS")
command.downgrade(cfg_for(url4), "0014")
assert version(eng4) == "0014"
assert cols(eng4) == ["id", "event_id", "status", "created_by", "created_at"]
colmap = {c["name"]: c for c in inspect(eng4).get_columns("incidents")}
assert colmap["event_id"]["nullable"] is False
assert colmap["created_by"]["nullable"] is False
checks = {c["name"]: c["sqltext"]
          for c in inspect(eng4).get_check_constraints("incidents")}
assert checks.get("ck_incident_status") == "status IN ('open', 'resolved')", checks
with eng4.connect() as conn:
    rows = conn.execute(text(
        "SELECT id, event_id, status, created_by FROM incidents"
        " ORDER BY id")).fetchall()
    assert rows == [("inc-b1", "ev1", "open", "u1"),
                    ("inc-b2", "ev2", "resolved", "u1")], rows
    views = {r[0] for r in conn.execute(
        text("SELECT name FROM sqlite_master WHERE type='view'"))}
assert "_0015_incidents_origin" not in views
# uniqueness restored: a duplicate event_id must fail
try:
    with eng4.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by, created_at)"
            " VALUES ('inc-dup', 'ev1', 'open', 'u1', 5.0)"))
    raise AssertionError("duplicate event_id accepted after narrow-reverse")
except IntegrityError:
    print("(iv-b) downgrade 0015 -> 0014 PASS (narrow shape restored:"
          " 5 cols, event_id NOT NULL UNIQUE, created_by NOT NULL,"
          " open/resolved check, rows preserved, view dropped)")
command.upgrade(cfg_for(url4), "head")
assert version(eng4) == "0015"
check_merged_schema(eng4, "(iv-b) re-upgrade to head 0015")
with eng4.connect() as conn:
    assert conn.execute(text("SELECT COUNT(*) FROM incidents")).scalar_one() == 2
command.check(cfg_for(url4))
check_autogen(eng4, "(iv-b) re-upgraded head 0015")
print("(iv-b) narrow-reverse downgrade + re-upgrade: ALL PASS")

# ============ (v) merged schema == create_all model schema ============
url5, eng5 = fresh_db("createall.db")
Base.metadata.create_all(eng5)
insp5 = inspect(eng5)
cols5 = [c["name"] for c in insp5.get_columns("incidents")]
assert sorted(cols5) == sorted(EXPECTED_COLS), cols5
checks5 = {c["name"]: c["sqltext"] for c in insp5.get_check_constraints("incidents")}
assert checks5.get("ck_incident_status") == NEW_STATUS, checks5
assert checks5.get("ck_incident_severity") == SEVERITY_CHECK, checks5
idx5 = {i["name"] for i in insp5.get_indexes("incidents")}
assert idx5 == EXPECTED_INDEXES, idx5
print("(v) create_all model incidents == merged schema"
      " (14 cols, checks, 6 indexes) PASS")

print("ALL 0015 MATRIX CHECKS PASSED")
