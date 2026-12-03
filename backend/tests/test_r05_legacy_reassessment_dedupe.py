"""Task R05 — legacy NULL-dedupe_key reassessment rows (migration 0018).

Migration 0016 (Task 5B) deliberately did not backfill: pre-migration
rows kept NULL keys and relied on the SELECT-based pre-check. R05
verified live that the pre-check covers well-formed legacy rows, and
found the two holes it cannot cover (ambiguous params that the triple
check cannot match; duplicate rows that both execute). Migration 0018
backfills keys ONLY where they can be reliably reconstructed.

Pins the migration mechanics on disposable SQLite files (own TMPDIR
via the tmp_path fixture), following the Task 9 reconciliation
pattern:

- the chain is single and linear through 0018 (one head, no branch,
  no duplicate revision);
- a fresh install reaches head 0018 with an empty autogenerate diff;
- downgrade 0018 -> 0016 and re-upgrade is clean and preserves
  backfilled keys (the downgrade is a documented no-op);
- the backfill matrix, on a DB upgraded 0016 -> 0018 with seeded
  legacy rows: reconstructable live rows get keys; ambiguous rows
  (missing/null version, missing advisory, null/empty params) stay
  NULL; duplicate live rows key the earliest only; failed/cancelled
  rows stay NULL; a key already held by a live keyed row is never
  re-assigned; no row is deleted and no id/status changes.

The runtime corrections (ambiguous pre-check, twin stand-down, orphan
error) are pinned in test_worker_b_nf1_nf3_nf4_restoration.py.
"""
from pathlib import Path
import sys

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from backend.tests.gate_helpers import workspace

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> repo root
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


def _columns(engine, table):
    with engine.connect() as conn:
        return {r[1] for r in conn.execute(text(f"PRAGMA table_info({table})"))}


def test_r05_chain_head_0022(tmp_path):
    url = f"sqlite:///{tmp_path / 'chain.db'}"
    script = ScriptDirectory.from_config(_cfg_for(url))
    assert script.get_current_head() == "0022"
    walk = []
    rev = "0022"
    while rev is not None:
        walk.append(rev)
        rev = script.get_revision(rev).down_revision
    # Landed chain is complete: 0022 -> 0021 -> 0020 -> 0019 -> 0018
    # -> ... -> 0001, single and linear with one head.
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


def test_r05_fresh_install_head_0022(tmp_path):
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


def _seed_legacy_rows(url):
    """Legacy rows as 0016 left them (dedupe_key NULL), on a DB already
    at 0016. Returns {label: id}. created_at is set explicitly so the
    earliest-per-triple rule is deterministic.

    Seeding is raw SQL with the 0016-era column list, NOT the ORM: the
    merged tree's Job model declares the 0021 retry columns
    (gaps_retry mutates Job.__table__ at import, via env.py), so an
    ORM insert on a 0016-schema DB fails with "no column named
    retried_from_job_id". The stored values are identical to what the
    ORM wrote in dev/ (JSON params as text, NULL dedupe_key).
    """
    import json
    import uuid

    engine = create_engine(url)
    rows = {}

    def seed(label, status, params, created_at, dedupe_key=None):
        job_id = str(uuid.uuid4())
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO jobs (id, kind, status, progress, message,"
                " params, dedupe_key, created_by, created_at,"
                " cancel_requested) VALUES (:id, :kind, :status, :progress,"
                " :message, :params, :dedupe_key, :created_by, :created_at,"
                " :cancel_requested)"),
                {"id": job_id, "kind": "reassessment", "status": status,
                 "progress": 0, "message": "Waiting for worker",
                 # Always json.dumps, even for None: the ORM's JSON type
                 # stores Python None as the literal 'null', not SQL
                 # NULL (params is NOT NULL in the DDL).
                 "params": json.dumps(params),
                 "dedupe_key": dedupe_key, "created_by": "seed-user",
                 "created_at": created_at, "cancel_requested": False})
        rows[label] = job_id

    seed("reconstructable_queued", "queued",
         {"analysis_id": "a1", "advisory_id": "GHSA-1",
          "advisory_version": "v1", "depth": 0, "trigger_chain": []}, 1000.0)
    seed("duplicate_twin", "queued",
         {"analysis_id": "a1", "advisory_id": "GHSA-1",
          "advisory_version": "v1", "depth": 0, "trigger_chain": []}, 2000.0)
    seed("reconstructable_running", "running",
         {"analysis_id": "a2", "advisory_id": "GHSA-2",
          "advisory_version": "v2", "depth": 0, "trigger_chain": []}, 1000.0)
    seed("reconstructable_succeeded", "succeeded",
         {"analysis_id": "a3", "advisory_id": "GHSA-3",
          "advisory_version": "v3", "depth": 0, "trigger_chain": []}, 1000.0)
    seed("missing_version", "queued",
         {"analysis_id": "a4", "advisory_id": "GHSA-4",
          "depth": 0, "trigger_chain": []}, 1000.0)
    seed("null_version", "queued",
         {"analysis_id": "a5", "advisory_id": "GHSA-5",
          "advisory_version": None, "depth": 0, "trigger_chain": []}, 1000.0)
    seed("missing_advisory", "queued",
         {"analysis_id": "a6", "depth": 0, "trigger_chain": []}, 1000.0)
    seed("null_params", "queued", None, 1000.0)
    seed("empty_params", "queued", {}, 1000.0)
    seed("failed_complete", "failed",
         {"analysis_id": "a7", "advisory_id": "GHSA-7",
          "advisory_version": "v7", "depth": 0, "trigger_chain": []}, 1000.0)
    seed("cancelled_complete", "cancelled",
         {"analysis_id": "a8", "advisory_id": "GHSA-8",
          "advisory_version": "v8", "depth": 0, "trigger_chain": []}, 1000.0)
    seed("empty_version", "queued",
         {"analysis_id": "a9", "advisory_id": "GHSA-9",
          "advisory_version": "", "depth": 0, "trigger_chain": []}, 1000.0)
    # A live row whose triple is already held by a live KEYED row
    # (hand-inserted): the backfill must not steal the key.
    seed("keyed_holder", "queued",
         {"analysis_id": "a10", "advisory_id": "GHSA-10",
          "advisory_version": "v10", "depth": 0, "trigger_chain": []},
         500.0, dedupe_key="reassessment:a10:GHSA-10:v10")
    seed("blocked_by_keyed_holder", "queued",
         {"analysis_id": "a10", "advisory_id": "GHSA-10",
          "advisory_version": "v10", "depth": 0, "trigger_chain": []}, 1000.0)
    return rows


def _read_jobs(url):
    """Raw-SQL read of the reassessment rows (same reason as
    _seed_legacy_rows: the ORM cannot SELECT a 0016-schema jobs table
    in this tree). Returns {id: {status, dedupe_key, params}} with
    params as a dict, or None for NULL params — the same shape the
    ORM version returned."""
    import json

    engine = create_engine(url)
    with engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id, status, params, dedupe_key FROM jobs"
            " WHERE kind = 'reassessment'")).fetchall()
    out = {}
    for job_id, status, params, dedupe_key in rows:
        if params is None:
            parsed = None
        elif isinstance(params, str):
            parsed = json.loads(params)
        else:
            parsed = params
        out[job_id] = {"status": status, "dedupe_key": dedupe_key,
                       "params": dict(parsed or {}) if parsed is not None else None}
    return out


def test_r05_backfill_matrix(tmp_path):
    """0016 -> 0022 on a DB seeded with legacy rows: only
    reconstructable LIVE rows get keys, earliest per triple; ambiguous
    and non-live rows stay NULL; no row is deleted and no id/status
    changes."""
    url = f"sqlite:///{tmp_path / 'backfill.db'}"
    command.upgrade(_cfg_for(url), "0016")
    assert _version(create_engine(url)) == "0016"
    ids = _seed_legacy_rows(url)
    before = _read_jobs(url)
    assert len(before) == 14, before
    command.upgrade(_cfg_for(url), "head")
    assert _version(create_engine(url)) == "0022"
    after = _read_jobs(url)
    assert len(after) == 14, "the backfill must not delete rows"
    for job_id, row in before.items():
        assert after[job_id]["status"] == row["status"], job_id
    assert after[ids["reconstructable_queued"]]["dedupe_key"] == "reassessment:a1:GHSA-1:v1"
    assert after[ids["duplicate_twin"]]["dedupe_key"] is None, (
        "earliest per triple only — keying both twins would violate the index")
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
    assert after[ids["blocked_by_keyed_holder"]]["dedupe_key"] is None, (
        "a key already held by a live keyed row is never re-assigned")


def test_r05_downgrade_reupgrade_keeps_backfilled_keys(tmp_path):
    """0022 -> 0016 -> 0022: the downgrade is a documented no-op, so
    backfilled keys survive it, and re-running the backfill is a no-op
    (idempotent)."""
    url = f"sqlite:///{tmp_path / 'roundtrip.db'}"
    command.upgrade(_cfg_for(url), "0016")
    ids = _seed_legacy_rows(url)
    command.upgrade(_cfg_for(url), "head")
    assert _version(create_engine(url)) == "0022"
    jobs_before = _read_jobs(url)
    keyed_before = {label: jobs_before[job_id]["dedupe_key"]
                    for label, job_id in ids.items()}
    assert keyed_before["reconstructable_queued"] == "reassessment:a1:GHSA-1:v1"
    command.downgrade(_cfg_for(url), "0016")
    assert _version(create_engine(url)) == "0016"
    mid = _read_jobs(url)
    for label, job_id in ids.items():
        assert mid[job_id]["dedupe_key"] == keyed_before[label], label
    command.upgrade(_cfg_for(url), "head")
    assert _version(create_engine(url)) == "0022"
    after = _read_jobs(url)
    for label, job_id in ids.items():
        assert after[job_id]["dedupe_key"] == keyed_before[label], label
