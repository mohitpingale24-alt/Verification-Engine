"""Task M02 — merged migration chain (dev/ + app-gaps/), head 0022.

Pins the merged chain in this isolated copy (mseries/, dev/ as base)
on disposable SQLite files, following the Task 9 / Task 5B pattern:

- the chain is single and linear through 0022 (one head, no branch,
  no duplicate revision): 22 version files, walk 0022 -> 0001;
- shared revisions 0001-0015 are dev/'s files (0012/0013/0015 carry
  the verified fix-round work; app-gaps' versions are the pre-fix
  copies) — pinned by md5 against the M01 inventory table;
- the four renumbered migrations (app-gaps/ 0016-0019 -> 0019-0022)
  carry their operations intact: everything from ``def upgrade``
  to end-of-file is byte-identical to the app-gaps/ original;
- a fresh install reaches head 0022 with an empty autogenerate
  diff, the dev/ 0016 dedupe column + partial unique index, the
  0019 search indexes, the gaps tables and the jobs retry columns
  all present;
- the head downgrade/re-upgrade cycle (0022 -> 0021 -> 0022) is
  clean and leaves an empty autogenerate diff.

M03/M04 verify fresh installs on SQLite/PostgreSQL formally; M05/M06
verify the Mac-origin upgrades; M07 verifies the full downgrade
matrix. This file is M02's own chain pin, nothing more.
"""
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, text

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> repo root
sys.path.insert(0, str(ROOT))

ERI = ROOT.parent  # .../eri_data_collection
APP_GAPS = ERI / "app-gaps"
DEV = ERI / "dev"

# The two tests below compare this chain against the dev/ and app-gaps/
# source trees. Those trees exist only in the VM workspace; on the Mac the
# ported tree stands alone, so the comparison cannot run there. Skip them
# when either tree is absent instead of failing on a missing path; the
# other three tests use only this tree and still run.
_MISSING_TREES = [name for name, tree in (("dev", DEV), ("app-gaps", APP_GAPS))
                  if not tree.is_dir()]
_REQUIRES_TREES = pytest.mark.skipif(
    bool(_MISSING_TREES),
    reason="missing source tree(s) next to this copy: "
           + ", ".join(_MISSING_TREES) +
           " (Mac layout — the merged-chain comparison cannot run here)")

# md5s from the M01 inventory table (verified from the files, not
# taken as given): dev/'s 0012/0013/0015.
DEV_MD5 = {
    "0012_domain_relationships.py": "c0c453409ae6d7ee8fe50e325f65e674",
    "0013_step3_pages.py": "ed56652583f6c4328b192d1acf7364ea",
    "0015_incidents_merged.py": "023b4ed8a4c1524dafd876ad8f2cf0a9",
}

RENUMBERED = [
    ("0016_gaps_recovery_executions.py", "0019_gaps_recovery_executions.py"),
    ("0017_gaps_notifications.py", "0020_gaps_notifications.py"),
    ("0018_gaps_job_retry.py", "0021_gaps_job_retry.py"),
    ("0019_gaps_search_indexes.py", "0022_gaps_search_indexes.py"),
]

SEARCH_INDEXES = [
    "ix_collected_resources_name",
    "ix_data_sources_name",
    "ix_recovery_contracts_name",
    "ix_vulnerability_findings_component_name",
    "ix_incidents_title",
]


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


def _indexes(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='index'"))}


def _empty_diff(engine):
    from backend.app.database import Base
    with engine.connect() as conn:
        diffs = compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)
    assert diffs == [], diffs


def _diff(engine):
    from backend.app.database import Base
    with engine.connect() as conn:
        return compare_metadata(
            MigrationContext.configure(conn, opts={"compare_type": True}),
            Base.metadata)


def test_m02_chain_head_0028(tmp_path):
    url = f"sqlite:///{tmp_path / 'chain.db'}"
    script = ScriptDirectory.from_config(_cfg_for(url))
    assert script.get_current_head() == "0028"
    assert list(script.get_heads()) == ["0028"]
    walk = []
    rev = "0028"
    while rev is not None:
        walk.append(rev)
        rev = script.get_revision(rev).down_revision
    assert walk == [f"{i:04d}" for i in range(28, 0, -1)]
    versions = [f for f in
                (ROOT / "backend/migrations/versions").iterdir()
                if f.suffix == ".py"]
    assert len(versions) == 28
    parents = {}
    for rev_id in walk:
        for child in script.get_revision(rev_id).nextrev:
            parents.setdefault(rev_id, []).append(child)
    assert all(len(v) <= 1 for v in parents.values())


@_REQUIRES_TREES
def test_m02_shared_revisions_take_dev_files():
    import hashlib
    versions = ROOT / "backend/migrations/versions"
    for name, md5 in DEV_MD5.items():
        digest = hashlib.md5((versions / name).read_bytes()).hexdigest()
        assert digest == md5, (name, digest)
    # And they are NOT app-gaps' versions.
    for name in DEV_MD5:
        assert (versions / name).read_bytes() != (
            APP_GAPS / "backend/migrations/versions" / name).read_bytes()


@_REQUIRES_TREES
def test_m02_renumbered_operations_intact():
    """Only the docstring first line, the provisional note and the
    revision/down_revision assignments changed. Everything from
    ``def upgrade`` to end-of-file is byte-identical to the
    app-gaps/ original — no schema operation was touched."""
    versions = ROOT / "backend/migrations/versions"
    gaps = APP_GAPS / "backend/migrations/versions"
    for old_name, new_name in RENUMBERED:
        old = (gaps / old_name).read_text()
        new = (versions / new_name).read_text()
        old_ops = old[old.index("def upgrade"):]
        new_ops = new[new.index("def upgrade"):]
        assert new_ops == old_ops, new_name
        assert f"revision = " in new and "down_revision = " in new
        # No stale provisional number survives in the new file.
        assert "PROVISIONAL" not in new and "Provisional number" not in new


def test_m02_fresh_install_head_0028(tmp_path):
    url = f"sqlite:///{tmp_path / 'fresh.db'}"
    command.upgrade(_cfg_for(url), "head")
    engine = create_engine(url)
    assert _version(engine) == "0028"
    command.check(_cfg_for(url))
    _empty_diff(engine)
    # dev/ 0016: dedupe column + partial unique index.
    assert "dedupe_key" in _columns(engine, "jobs")
    with engine.connect() as conn:
        sql = conn.execute(text(
            "SELECT sql FROM sqlite_master WHERE type='index' AND "
            "name='uq_jobs_reassessment_dedupe'")).scalar_one()
    assert "UNIQUE" in sql.upper()
    assert "status IN ('queued', 'running', 'succeeded')" in sql
    # app-gaps/ 0016->0019, 0017->0020: the gaps tables.
    assert "recovery_executions" in {
        r[0] for r in engine.connect().execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    assert "notifications" in {
        r[0] for r in engine.connect().execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}
    # app-gaps/ 0018->0021: the jobs retry columns.
    job_cols = _columns(engine, "jobs")
    assert {"retried_from_job_id", "retry_count", "retry_depth"} <= job_cols
    assert "ix_jobs_retried_from_job_id" in _indexes(engine)
    # app-gaps/ 0019->0022: the five search indexes.
    assert set(SEARCH_INDEXES) <= _indexes(engine)


def test_m02_head_downgrade_reupgrade_cycle(tmp_path):
    """0022 -> 0021 -> 0022 on a fresh SQLite DB: the five search
    indexes drop and come back, the version moves, and the
    autogenerate diff stays empty at both ends."""
    url = f"sqlite:///{tmp_path / 'cycle.db'}"
    cfg = _cfg_for(url)
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    assert _version(engine) == "0028"
    assert set(SEARCH_INDEXES) <= _indexes(engine)
    command.downgrade(cfg, "0021")
    assert _version(engine) == "0021"
    assert not (set(SEARCH_INDEXES) & _indexes(engine))
    # The current model also declares the threat and monitoring tables and collector provenance.
    diffs = _diff(engine)
    p8_indexes = {"ix_p8_requalification_runs_" + name for name in (
        "trigger", "result_id", "result_kind", "job_id", "created_at",
    )}
    assert len(diffs) == len(SEARCH_INDEXES) + len(p8_indexes) + 16, diffs
    assert {d[1].name for d in diffs if d[0] == "add_index"} == {
        *SEARCH_INDEXES, *p8_indexes, "ix_threat_intel_cache_fetched_at", "ix_p9_lab_runs_created_at",
        *("ix_proposals_" + suffix for suffix in ("job_id", "inventory_id", "graph_fingerprint", "status",
           "supersedes_id", "created_at", "inventory_status", "status_created", "created_id")),
    }, diffs
    assert {d[1].name for d in diffs if d[0] == "add_table"} == {
        "threat_intel_cache", "p8_requalification_runs", "p9_lab_runs", "proposals",
    }, diffs
    assert [(d[2], d[3].name) for d in diffs if d[0] == "add_column"] == [
        ("inventories", "collector_kind"),
    ], diffs
    command.upgrade(cfg, "head")
    assert _version(engine) == "0028"
    assert set(SEARCH_INDEXES) <= _indexes(engine)
    _empty_diff(engine)
