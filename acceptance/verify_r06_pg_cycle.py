"""PostgreSQL leg for R06 (migration head 0022).

Fresh install to head on a disposable PostgreSQL 16 schema, then the
full supported cycle 0022 -> 0011 -> 0022, with an empty autogenerate
diff at both ends. Mirrors the SQLite cycle in
test_9_migration_reconciliation.py (test_9_full_cycle_0022_to_0011_and_back).

Usage:
  CSX_R06_PG_URL='postgresql+psycopg://user:pw@127.0.0.1:5432/db' \
    .venv/bin/python acceptance/verify_r06_pg_cycle.py
"""
import os
import sys
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]  # dev/
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.app.database import Base


def _cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _version(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()


def _autogen_diffs(engine):
    with engine.connect() as conn:
        return compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)


def main():
    url = os.environ["CSX_R06_PG_URL"]
    supplied = make_url(url)
    schema = "csx_r06pg_" + uuid4().hex[:8]
    options = (f"-c search_path={schema} -c lock_timeout=8000 "
               f"-c statement_timeout=60000")
    scoped = supplied.update_query_dict({"options": options})
    scoped_url = scoped.render_as_string(hide_password=False)
    owner = create_engine(supplied, pool_pre_ping=True)
    try:
        with owner.begin() as conn:
            conn.execute(CreateSchema(schema))
        # Fresh install to head.
        command.upgrade(_cfg_for(scoped_url), "head")
        engine = create_engine(scoped_url)
        assert _version(engine) == "0022", _version(engine)
        command.check(_cfg_for(scoped_url))
        diffs = _autogen_diffs(engine)
        assert diffs == [], diffs
        print("check 1: fresh PG install at head 0022, autogenerate diff empty: PASS")
        # Full cycle down to 0011 and back.
        command.downgrade(_cfg_for(scoped_url), "0011")
        assert _version(engine) == "0011", _version(engine)
        print("check 2: downgrade 0022 -> 0011 on PostgreSQL: PASS")
        command.upgrade(_cfg_for(scoped_url), "head")
        assert _version(engine) == "0022", _version(engine)
        diffs = _autogen_diffs(engine)
        assert diffs == [], diffs
        print("check 3: re-upgrade 0011 -> 0022, autogenerate diff empty: PASS")
        print("R06 PG leg: 3/3 PASS")
    finally:
        with owner.begin() as conn:
            conn.execute(DropSchema(schema, cascade=True))
        owner.dispose()


if __name__ == "__main__":
    main()
