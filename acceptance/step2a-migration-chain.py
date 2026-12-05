"""Step 2a migration verification (follow-up item 2).

Runs, on throwaway SQLite files under a workspace TMPDIR:
  1. Fresh install: empty DB -> migrate to head, verify head 0022, the
     five new tables, and an empty autogenerate diff.
  2. Upgrade chain 0009 -> 0010 -> 0011 -> 0012, verifying each head,
     the 0010 requalification of a defective OSV scan, and the 0011
     sealed-target behaviour (via the app: a secret-bearing scan target
     is stored redacted with the real path sealed).
  3. Downgrades 0012 -> 0011 and 0011 -> 0010, then re-upgrade to head.

Usage: TMPDIR=<workspace tmp> .venv/bin/python acceptance/step2a-migration-chain.py
Log: acceptance/step2a-migration-chain.log
"""
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import MetaData, create_engine, text

from backend.app.database import Base

LOG = ROOT / "acceptance" / "step2a-migration-chain.log"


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


def main():
    LOG.write_text("")
    tmp = Path(tempfile.mkdtemp(prefix="step2a-migchain-", dir=ROOT / ".tmp-test"))
    log(f"tmpdir: {tmp}")
    # ---- 1. Fresh install to head
    fresh_url = f"sqlite:///{tmp / 'fresh.db'}"
    cfg_for(fresh_url)
    command.upgrade(cfg_for(fresh_url), "head")
    assert version(fresh_url) == "0022", version(fresh_url)
    engine = create_engine(fresh_url)
    with engine.connect() as conn:
        tables = {r[0] for r in conn.execute(text(
            "SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        for table in ("domain_relationships", "incidents", "containment_policies",
                      "hardening_recommendations", "release_rebuilds"):
            assert table in tables, table
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
        assert diffs == [], diffs
    log("1. fresh install: head=0022, 5 new tables present, autogenerate diff empty: PASS")

    # ---- 2. Upgrade chain from 0009
    chain_url = f"sqlite:///{tmp / 'chain.db'}"
    command.upgrade(cfg_for(chain_url), "0009")
    assert version(chain_url) == "0009"
    engine = create_engine(chain_url)
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u1", "email": "a@b.c", "name": "n", "password_hash": "h", "created_at": 1.0}])
        conn.execute(metadata.tables["sbom_scans"].insert(), [
            {"id": "scan-defective", "target": "/proj", "tool": "osv", "status": "completed",
             "component_count": 0, "finding_count": 0, "advisory_stale": False,
             "advisory_fetched_at": 1000.0, "created_by": "u1", "created_at": 1.0},
            {"id": "scan-grype", "target": "/proj", "tool": "grype", "status": "completed",
             "component_count": 1, "finding_count": 1, "advisory_stale": False,
             "advisory_fetched_at": 1000.0, "created_by": "u1", "created_at": 1.0}])
    log("2a. seeded at 0009: defective OSV scan + clean grype scan: PASS")
    command.upgrade(cfg_for(chain_url), "0010")
    assert version(chain_url) == "0010"
    with engine.connect() as conn:
        row = conn.execute(text(
            "SELECT status, advisory_stale, advisory_fetched_at, correction_notice, "
            "finding_count FROM sbom_scans WHERE id='scan-defective'")).fetchone()
        assert row[0] == "unknown" and row[1] == 1 and row[2] is None and row[3] is not None
        assert "G2 correction" in row[3] and row[4] == 0
        grype = conn.execute(text(
            "SELECT status, correction_notice FROM sbom_scans WHERE id='scan-grype'")).fetchone()
        assert grype == ("completed", None)
        audits = conn.execute(text(
            "SELECT COUNT(*) FROM audit_events WHERE action='sbom_scan.requalified_g2'")).fetchone()[0]
        assert audits == 1
    log("2b. 0009 -> 0010: defective scan requalified (unknown + notice, history kept), "
        "grype scan untouched, 1 audit event: PASS")
    command.upgrade(cfg_for(chain_url), "0011")
    assert version(chain_url) == "0011"
    with engine.connect() as conn:
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(sbom_scans)")).fetchall()}
        assert "target_sealed" in cols
    log("2c. 0010 -> 0011: target_sealed column present: PASS")
    # 0011 sealed-target behaviour, through the app, against this chain DB.
    from fastapi.testclient import TestClient
    from backend.app.config import Settings
    from backend.app.main import create_app
    settings = Settings(tmp, chain_url, "test-secret-" * 4, ("http://testserver",),
                        frontend_dist=tmp / "frontend", cloud_access_enabled=True)
    app = create_app(settings, worker_enabled=False)
    with TestClient(app) as client:
        setup = client.post("/api/auth/setup", json={
            "name": "Admin", "email": "admin@example.test",
            "password": "Strong test passphrase 42"})
        assert setup.status_code == 201, setup.text
        client.headers["X-CSRF-Token"] = setup.json()["csrf_token"]
        # A scan target must sit inside an approved collection root.
        root = client.post("/api/collection-roots", json={"path": str(tmp)})
        assert root.status_code == 201, root.text
        secret_target = "github_pat_11ABCDEFG0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        assert len(secret_target) > 20
        created = client.post("/api/sbom-scans", json={"target": str(tmp / secret_target)})
        assert created.status_code == 201, created.text
        view = created.json()
        assert secret_target not in view["target"], view
        with engine.connect() as conn:
            sealed = conn.execute(text(
                "SELECT target, target_sealed FROM sbom_scans WHERE id=:id"),
                {"id": view["id"]}).fetchone()
            assert sealed[1] is not None and sealed[0] != str(tmp / secret_target)
    log("2d. 0011 sealed-target via app: secret-bearing target stored redacted, "
        "real path sealed: PASS")
    command.upgrade(cfg_for(chain_url), "head")
    assert version(chain_url) == "0022"
    with engine.connect() as conn:
        assert conn.execute(text(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='domain_relationships'")).scalar_one() == 1
        # The backfill writes no audit row (exact-preservation contract):
        # its result is the edge table itself.
        assert conn.execute(text(
            "SELECT COUNT(*) FROM audit_events WHERE action='relationship.backfilled'")).fetchone()[0] == 0
    log("2e. 0011 -> 0012 -> 0022: head=0022, no backfill audit row (exact preservation): PASS")
    # ---- 3. Downgrades
    command.downgrade(cfg_for(chain_url), "0011")
    assert version(chain_url) == "0011"
    with engine.connect() as conn:
        assert conn.execute(text(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='domain_relationships'")).scalar_one() == 0
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(sbom_scans)")).fetchall()}
        assert "target_sealed" in cols
    log("3a. 0012 -> 0011: domain_relationships dropped, target_sealed kept: PASS")
    command.downgrade(cfg_for(chain_url), "0010")
    assert version(chain_url) == "0010"
    with engine.connect() as conn:
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(sbom_scans)")).fetchall()}
        assert "target_sealed" not in cols
        assert "correction_notice" in cols
    log("3b. 0011 -> 0010: target_sealed dropped, correction_notice kept: PASS")
    command.upgrade(cfg_for(chain_url), "head")
    assert version(chain_url) == "0022"
    log("3c. re-upgrade to head: 0022: PASS")
    log("ALL MIGRATION CHAIN CHECKS PASSED")


if __name__ == "__main__":
    main()
