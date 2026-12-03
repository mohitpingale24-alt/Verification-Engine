"""Task 5B — database-level reassessment deduplication (migration 0016),
as extended by Task R05 (migration 0018, legacy backfill).

Pins the migration mechanics on disposable SQLite files (own TMPDIR
via the tmp_path fixture), following the Task 9 reconciliation
pattern:

- the chain is single and linear through 0018 (one head, no branch,
  no duplicate revision);
- a fresh install reaches head 0018 with an empty autogenerate diff,
  the jobs.dedupe_key column present and the partial unique index in
  place (WHERE status IN ('queued','running','succeeded'));
- downgrade 0018 -> 0017 and re-upgrade is clean, preserves job rows
  and the backfilled key (the 0018 downgrade is a documented no-op:
  the backfill cannot tell its own keys from application-written keys,
  so there is nothing safe to undo; the 0016 -> 0015 drop is covered
  by test_9's full cycle) and leaves an empty autogenerate diff;
- the partial unique index DDL compiles for BOTH supported dialects
  (SQLite and PostgreSQL) with the WHERE clause intact — no live
  Postgres is available in this VM, so this is a compile check, the
  same precedent as the advisory-cache upsert statement.

The 0018 backfill behaviour itself (which rows get keys, which stay
NULL, earliest-per-triple) is pinned in
test_r05_legacy_reassessment_dedupe.py. Behavioural pins
(multi-process race, failed-retry, new revision, worker restart)
live in test_worker_b_nf1_nf3_nf4_restoration.py.
"""
import importlib.util
import sys
from pathlib import Path

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text
from sqlalchemy.schema import CreateIndex

from backend.tests.gate_helpers import sign_in, workspace

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> repo root
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location(
    "m0016_task5b", ROOT / "backend/migrations/versions/0016_reassessment_dedupe.py")
m0016 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(m0016)


def _cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _version(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()


def _columns(engine, table):
    with engine.connect() as conn:
        return {r[1] for r in conn.execute(text(f"PRAGMA table_info({table})"))}


def test_5b_chain_head_0022(tmp_path):
    url = f"sqlite:///{tmp_path / 'chain.db'}"
    script = ScriptDirectory.from_config(_cfg_for(url))
    assert script.get_current_head() == "0022"
    walk = []
    rev = "0022"
    while rev is not None:
        walk.append(rev)
        rev = script.get_revision(rev).down_revision
    # Landed chain is complete: 0022 -> 0021 (gaps job retry)
    # -> 0020 -> 0019 -> 0018 -> ... -> 0001, single and linear
    # with one head.
    assert walk == ["0022"] + [f"{i:04d}" for i in range(21, 0, -1)]
    versions = [f for f in
                (ROOT / "backend/migrations/versions").iterdir()
                if f.suffix == ".py"]
    assert len(versions) == 22
    parents = {}
    for rev_id in walk:
        for child in script.get_revision(rev_id).nextrev:
            parents.setdefault(rev_id, []).append(child)
    assert all(len(v) <= 1 for v in parents.values())


def test_5b_fresh_install_head_0022(tmp_path):
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    command.upgrade(_cfg_for(url), "head")
    engine = create_engine(url)
    assert _version(engine) == "0022"
    command.check(_cfg_for(url))
    from backend.app.database import Base
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == [], diffs
    assert "dedupe_key" in _columns(engine, "jobs")
    with engine.connect() as conn:
        sql = conn.execute(text(
            "SELECT sql FROM sqlite_master WHERE type='index' AND "
            "name='uq_jobs_reassessment_dedupe'")).scalar_one()
    assert "UNIQUE" in sql.upper()
    assert "status IN ('queued', 'running', 'succeeded')" in sql


def test_5b_downgrade_reupgrade_preserves_job_rows(workspace):
    """0022 -> 0021 -> 0022 on the workspace DB: the 0022 downgrade
    only drops the search indexes (job rows survive, the key is intact),
    the re-upgrade re-creates them idempotently, and the autogenerate
    diff stays empty. The 0016 -> 0015 drop is covered by test_9's
    full cycle, not here."""
    from backend.app.database import Base, Job
    from backend.tests.test_worker_b_nf1_nf3_nf4_restoration import _user_id

    client, app, settings, tmp_path = workspace
    sign_in(client)
    factory = app.state.session_factory
    user_id = _user_id(app)
    with factory() as db:
        job = Job(kind="reassessment", dedupe_key="reassessment:a:b:v1",
                  params={"analysis_id": "a", "advisory_id": "b",
                          "advisory_version": "v1"},
                  created_by=user_id)
        db.add(job)
        db.commit()
        job_id = job.id
    root = Path("backend/app/database.py").resolve().parents[2]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "backend/migrations"))
    cfg.attributes["database_url"] = settings.database_url
    engine = create_engine(settings.database_url)
    assert _version(engine) == "0022"
    command.downgrade(cfg, "0021")
    assert _version(engine) == "0021"
    assert "dedupe_key" in _columns(engine, "jobs")
    with factory() as db:
        row = db.get(Job, job_id)
        assert row is not None and row.kind == "reassessment"
        assert row.dedupe_key == "reassessment:a:b:v1", (
            "the 0022 downgrade only drops indexes: the key stays")
    command.upgrade(cfg, "head")
    assert _version(engine) == "0022"
    assert "dedupe_key" in _columns(engine, "jobs")
    with factory() as db:
        row = db.get(Job, job_id)
        assert row is not None and row.kind == "reassessment"
        assert row.dedupe_key == "reassessment:a:b:v1", (
            "re-creating the indexes is a no-op for an already-keyed row")
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == [], diffs


def test_5b_partial_index_compiles_both_dialects():
    """The model's partial unique index renders valid DDL for SQLite
    and PostgreSQL alike, with the WHERE clause intact in both. No
    live Postgres exists in this VM; this is a compile check."""
    from sqlalchemy.dialects import postgresql, sqlite

    from backend.app.database import Job

    idx = next(i for i in Job.__table__.indexes
               if i.name == "uq_jobs_reassessment_dedupe")
    assert idx.unique is True
    for dialect in (sqlite.dialect(), postgresql.dialect()):
        ddl = str(CreateIndex(idx).compile(dialect=dialect))
        assert "uq_jobs_reassessment_dedupe" in ddl, ddl
        assert "status IN ('queued', 'running', 'succeeded')" in ddl, ddl
    # The migration and the model must agree on the WHERE clause
    # exactly, or autogenerate reports a spurious diff.
    assert m0016.DEDUPE_WHERE == "status IN ('queued', 'running', 'succeeded')"
    model_where = str(idx.dialect_kwargs["sqlite_where"])
    assert model_where == m0016.DEDUPE_WHERE, model_where
