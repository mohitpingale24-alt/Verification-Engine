"""PostgreSQL leg for the landed migration 0018 (Task R05).

Rebuilds the R05 copy's live-PG leg (6/6, GPT 2-verified) against the
LANDED chain in dev/: the backfill runs at 0017 -> 0018 (not 0016 ->
0018 as in the copy), and the downgrade round-trip is 0022 -> 0017 ->
0022 (the 0018 downgrade is a documented no-op).

Checks (disposable schema on CSX_R05_PG_URL, dropped after):
  1. backfill matrix on real PostgreSQL 16 with dict params — the
     same 14 seeded legacy rows as the SQLite matrix test, same
     expectations (reconstructable live rows keyed, earliest per
     triple, ambiguous / non-live / blocked rows stay NULL, no row
     deleted, no status change);
  2. autogenerate diff empty on the upgraded DB;
  3. downgrade 0022 -> 0017 -> 0022 keeps every backfilled key.

Usage:
  CSX_R05_PG_URL='postgresql+psycopg://user:pw@127.0.0.1:5432/db' \
    .venv/bin/python acceptance/verify_r05_pg_landed.py
"""
import os
import sys
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]  # dev/
sys.path.insert(0, str(ROOT))

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.app.database import Base, User
from sqlalchemy.orm import sessionmaker
from backend.tests.test_r05_legacy_reassessment_dedupe import (  # noqa: F401
    _cfg_for, _version, _seed_legacy_rows, _read_jobs)


def main():
    url = os.environ["CSX_R05_PG_URL"]
    supplied = make_url(url)
    schema = "csx_r05pg_" + uuid4().hex[:8]
    options = (f"-c search_path={schema} -c lock_timeout=8000 "
               f"-c statement_timeout=30000")
    scoped = supplied.update_query_dict({"options": options})
    scoped_url = scoped.render_as_string(hide_password=False)
    owner = create_engine(supplied, pool_pre_ping=True)
    try:
        with owner.begin() as conn:
            conn.execute(CreateSchema(schema))
        # 1. Seed legacy rows at 0017, upgrade to 0018, check matrix.
        command.upgrade(_cfg_for(scoped_url), "0017")
        engine = create_engine(scoped_url)
        assert _version(engine) == "0017", _version(engine)
        # PostgreSQL enforces jobs_created_by_fkey (SQLite does not),
        # so the seed user must exist before _seed_legacy_rows inserts
        # jobs with created_by="seed-user".
        factory = sessionmaker(engine, expire_on_commit=False)
        with factory() as db:
            db.add(User(id="seed-user", email="seed@example.local",
                        name="seed", password_hash="x",
                        role="collaborator"))
            db.commit()
        ids = _seed_legacy_rows(scoped_url)
        before = _read_jobs(scoped_url)
        assert len(before) == 14, before
        command.upgrade(_cfg_for(scoped_url), "head")
        assert _version(engine) == "0022", _version(engine)
        after = _read_jobs(scoped_url)
        assert len(after) == 14, "the backfill must not delete rows"
        for job_id, row in before.items():
            assert after[job_id]["status"] == row["status"], job_id
        assert after[ids["reconstructable_queued"]]["dedupe_key"] == "reassessment:a1:GHSA-1:v1"
        assert after[ids["duplicate_twin"]]["dedupe_key"] is None
        assert after[ids["reconstructable_running"]]["dedupe_key"] == "reassessment:a2:GHSA-2:v2"
        assert after[ids["reconstructable_succeeded"]]["dedupe_key"] == "reassessment:a3:GHSA-3:v3"
        assert after[ids["missing_version"]]["dedupe_key"] is None
        assert after[ids["null_version"]]["dedupe_key"] is None
        assert after[ids["missing_advisory"]]["dedupe_key"] is None
        assert after[ids["null_params"]]["dedupe_key"] is None
        assert after[ids["empty_params"]]["dedupe_key"] is None
        assert after[ids["failed_complete"]]["dedupe_key"] is None
        assert after[ids["cancelled_complete"]]["dedupe_key"] is None
        assert after[ids["empty_version"]]["dedupe_key"] == "reassessment:a9:GHSA-9:"
        assert after[ids["keyed_holder"]]["dedupe_key"] == "reassessment:a10:GHSA-10:v10"
        assert after[ids["blocked_by_keyed_holder"]]["dedupe_key"] is None
        print("check 1: backfill matrix on PostgreSQL: PASS (14 rows)")
        # 2. Autogenerate diff empty on the upgraded DB.
        with engine.connect() as conn:
            diffs = compare_metadata(
                MigrationContext.configure(conn, opts={"compare_type": True}),
                Base.metadata)
        assert diffs == [], diffs
        print("check 2: autogenerate diff empty on upgraded PG DB: PASS")
        # 3. Downgrade 0022 -> 0017 -> 0022 keeps backfilled keys.
        keyed = {label: after[job_id]["dedupe_key"]
                 for label, job_id in ids.items()}
        command.downgrade(_cfg_for(scoped_url), "0017")
        assert _version(engine) == "0017", _version(engine)
        mid = _read_jobs(scoped_url)
        for label, job_id in ids.items():
            assert mid[job_id]["dedupe_key"] == keyed[label], label
        command.upgrade(_cfg_for(scoped_url), "head")
        assert _version(engine) == "0022", _version(engine)
        final = _read_jobs(scoped_url)
        for label, job_id in ids.items():
            assert final[job_id]["dedupe_key"] == keyed[label], label
        print("check 3: 0022 -> 0017 -> 0022 keeps backfilled keys: PASS")
        print("R05 PG leg (landed): 3/3 PASS")
    finally:
        with owner.begin() as conn:
            conn.execute(DropSchema(schema, cascade=True))
        owner.dispose()


if __name__ == "__main__":
    main()
