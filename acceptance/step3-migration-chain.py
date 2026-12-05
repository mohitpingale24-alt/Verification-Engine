"""Step 3 migration verification.

Runs, on throwaway SQLite files under a workspace TMPDIR:
  1. Fresh install: empty DB -> migrate to head, verify head 0022, the
     two new tables, incidents.finding_id, the widened status check, and
     an empty autogenerate diff.
  2. Upgrade chain 0012 -> 0013 on a DB seeded at 0012 with an open
     incident and a vulnerability finding: the old incident survives with
     finding_id NULL, and 'contained' becomes a legal status only after
     the upgrade.
  3. Downgrade 0013 -> 0012, then re-upgrade to head.

Usage: TMPDIR=<workspace tmp> .venv/bin/python acceptance/step3-migration-chain.py
Log: acceptance/step3-migration-chain.log
"""
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, create_engine, text
from sqlalchemy.exc import IntegrityError

from backend.app.database import Base

LOG = ROOT / "acceptance" / "step3-migration-chain.log"


def log(line):
    print(line, flush=True)
    with open(LOG, "a") as handle:
        handle.write(line + "\n")


def cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def version(url):
    with create_engine(url).connect() as conn:
        return conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()


def incident_status_check(engine):
    with engine.connect() as conn:
        sql = conn.execute(text(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='incidents'")).scalar_one()
    return sql


def try_insert_contained(engine):
    try:
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO incidents (id, kind, severity, status, title, message, "
                "created_by, created_at) VALUES "
                "('i-contained', 'manual', 'low', 'contained', 't', 'm', 'u1', 1.0)"))
        return True
    except IntegrityError:
        return False


def main():
    LOG.write_text("")
    tmp = Path(tempfile.mkdtemp(prefix="step3-migchain-", dir=ROOT / ".tmp-test"))
    log(f"tmpdir: {tmp}")
    # ---- 1. Fresh install to head
    fresh_url = f"sqlite:///{tmp / 'fresh.db'}"
    command.upgrade(cfg_for(fresh_url), "head")
    assert version(fresh_url) == "0022", version(fresh_url)
    engine = create_engine(fresh_url)
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(text(
            "SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        for table in ("vulnerability_finding_reviews", "recovery_selections"):
            assert table in tables, table
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(incidents)")).fetchall()}
        assert "finding_id" in cols
        assert "contained" in incident_status_check(engine)
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
        assert diffs == [], diffs
    log("1. fresh install: head=0022, 2 new tables present, incidents.finding_id "
        "present, status check widened, autogenerate diff empty: PASS")

    # ---- 2. Upgrade chain from 0012
    chain_url = f"sqlite:///{tmp / 'chain.db'}"
    command.upgrade(cfg_for(chain_url), "0012")
    assert version(chain_url) == "0012"
    engine = create_engine(chain_url)
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u1", "email": "a@b.c", "name": "n", "password_hash": "h", "created_at": 1.0}])
        conn.execute(metadata.tables["incidents"].insert(), [
            {"id": "i-open", "kind": "manual", "severity": "medium", "status": "open",
             "title": "old incident", "message": "m", "created_by": "u1", "created_at": 1.0}])
    assert try_insert_contained(engine) is False
    log("2a. seeded at 0012: open incident kept; 'contained' rejected by the old check: PASS")
    command.upgrade(cfg_for(chain_url), "0013")
    assert version(chain_url) == "0013"
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT status, finding_id FROM incidents WHERE id='i-open'")).fetchone()
        assert row == ("open", None), row
        tables = {r[0] for r in conn.execute(text(
            "SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        assert "vulnerability_finding_reviews" in tables and "recovery_selections" in tables
    assert try_insert_contained(engine) is True
    log("2b. 0012 -> 0013: old incident survives with finding_id NULL, new tables "
        "present, 'contained' now accepted: PASS")
    # ---- 3. Downgrade and re-upgrade
    command.downgrade(cfg_for(chain_url), "0012")
    assert version(chain_url) == "0012"
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(text(
            "SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        assert "vulnerability_finding_reviews" not in tables
        assert "recovery_selections" not in tables
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(incidents)")).fetchall()}
        assert "finding_id" not in cols
        row = conn.execute(text(
            "SELECT status FROM incidents WHERE id='i-open'")).fetchone()
        assert row == ("open",), row
        # The downgrade maps 'contained' back to 'investigating'.
        row = conn.execute(text(
            "SELECT status FROM incidents WHERE id='i-contained'")).fetchone()
        assert row == ("investigating",), row
    assert try_insert_contained(engine) is False
    log("3a. 0013 -> 0012: tables + column dropped, old incident kept, "
        "'contained' rejected again: PASS")
    command.upgrade(cfg_for(chain_url), "head")
    assert version(chain_url) == "0022"
    log("3b. re-upgrade to head: 0022: PASS")
    log("ALL MIGRATION CHAIN CHECKS PASSED")


if __name__ == "__main__":
    main()
