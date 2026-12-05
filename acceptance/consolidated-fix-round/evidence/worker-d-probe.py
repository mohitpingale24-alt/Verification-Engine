"""Worker D probes (throwaway SQLite) — answer design questions before
writing 0015:
 P1: what does the inspector report for the Mac narrow table's UNIQUE?
 P2: is a marker VIEW invisible to `alembic check` + compare_metadata?
 P3: does 0013's upgrade fail when incidents is missing?
 P4: does 0012's upgrade fail when a narrow incidents table exists?
 P5: does SQLite batch drop_constraint drop the reflected unique?
"""
import sys
from pathlib import Path

ROOT = Path("/home/hatch/workspace/eri_data_collection/dev")
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text

from backend.app.database import Base

TMP = Path("/tmp/worker-d-probe")
TMP.mkdir(exist_ok=True)


def cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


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

# ---- P1/P5: narrow table inspection + batch unique drop
url = f"sqlite:///{TMP / 'p1.db'}"
if (TMP / "p1.db").exists():
    (TMP / "p1.db").unlink()
eng = create_engine(url)
command.upgrade(cfg_for(url), "0007")
with eng.begin() as conn:
    conn.execute(text(NARROW_DDL))
    conn.execute(text(NARROW_IDX))
    conn.execute(text(
        "INSERT INTO users (id, email, name, password_hash, created_at)"
        " VALUES ('u1', 'a@b.c', 'n', 'h', 1.0)"))
    conn.execute(text(
        "INSERT INTO telemetry_events (id, kind, message, details, created_at)"
        " VALUES ('ev1', 'k', 'm', '{}', 1.0)"))
    conn.execute(text(
        "INSERT INTO incidents (id, event_id, status, created_by, created_at)"
        " VALUES ('inc-n', 'ev1', 'open', 'u1', 2.0)"))
insp = inspect(eng)
print("P1 columns:", [c["name"] for c in insp.get_columns("incidents")])
print("P1 unique:", insp.get_unique_constraints("incidents"))
print("P1 checks:", insp.get_check_constraints("incidents"))
print("P1 indexes:", insp.get_indexes("incidents"))
print("P1 fks:", insp.get_foreign_keys("incidents"))

# ---- P2: marker view vs alembic check / autogenerate
url2 = f"sqlite:///{TMP / 'p2.db'}"
if (TMP / "p2.db").exists():
    (TMP / "p2.db").unlink()
command.upgrade(cfg_for(url2), "head")
eng2 = create_engine(url2)
with eng2.begin() as conn:
    conn.execute(text(
        "CREATE VIEW _0015_incidents_origin AS"
        " SELECT 'narrow-transform' AS path, '0015' AS revision"))
try:
    command.check(cfg_for(url2))
    print("P2 alembic check with marker view: CLEAN")
except Exception as e:  # noqa: BLE001
    print("P2 alembic check with marker view: FAILED:", type(e).__name__, e)
with eng2.connect() as conn:
    diffs = compare_metadata(
        MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
print("P2 autogenerate diff with marker view:", diffs)

# ---- P3: 0013 upgrade with incidents missing
url3 = f"sqlite:///{TMP / 'p3.db'}"
if (TMP / "p3.db").exists():
    (TMP / "p3.db").unlink()
command.upgrade(cfg_for(url3), "0012")
eng3 = create_engine(url3)
with eng3.begin() as conn:
    conn.execute(text("DROP TABLE incidents"))
try:
    command.upgrade(cfg_for(url3), "0013")
    print("P3 0013 upgrade with incidents missing: SUCCEEDED (no tolerance needed?)")
except Exception as e:  # noqa: BLE001
    print("P3 0013 upgrade with incidents missing: FAILED as expected:",
          type(e).__name__, str(e)[:300])

# ---- P4: 0012 upgrade with narrow incidents present
url4 = f"sqlite:///{TMP / 'p4.db'}"
if (TMP / "p4.db").exists():
    (TMP / "p4.db").unlink()
command.upgrade(cfg_for(url4), "0011")
eng4 = create_engine(url4)
with eng4.begin() as conn:
    conn.execute(text(NARROW_DDL))
    conn.execute(text(NARROW_IDX))
try:
    command.upgrade(cfg_for(url4), "0012")
    print("P4 0012 upgrade with narrow incidents present: SUCCEEDED")
except Exception as e:  # noqa: BLE001
    print("P4 0012 upgrade with narrow incidents present: FAILED as expected:",
          type(e).__name__, str(e)[:300])
print("PROBES DONE")
