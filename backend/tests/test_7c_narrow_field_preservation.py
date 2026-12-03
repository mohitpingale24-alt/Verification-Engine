"""Task 7C — incident field preservation on the narrow-schema path.

Task 7B closed the association loss (finding_id / event_id) with
durable side archives, but left one limitation: on a narrow-origin
database, the dev-only column contents (kind/title/message/
severity/source_id/resource_id/details/resolved_at) of rows created
AFTER the merge were dropped by the narrow reverse transform and
refilled with placeholders on re-transform. Only the row, its
associations and its status survived.

The fix (in 0015 only) archives those dev columns in a third durable
side table (``incidents_0015_narrow_archive``) before the reverse
runs, and restores them on the narrow upgrade instead of leaving the
transform's placeholders. The narrow columns themselves
(event_id/status/created_by/created_at) are held by the narrow table
and are never touched by the restore, so legitimate changes made
while at the lower revision are kept: a status flipped down there
stays flipped, a row created down there keeps placeholder fills (it
never had values), a row deleted down there has its archive row
dropped. Rows the narrow table cannot hold at all (status outside
open/resolved, NULL event_id, NULL created_by, duplicate event_id)
are refused explicitly by a pre-check before any archive is written.
The narrow upgrade also restores finding_id from 0013's archive —
0013's upgrade normally consumes it, but on a partial narrow cycle
(0015 -> 0014 -> 0015) it never runs.

Drives alembic directly on throwaway SQLite files (own TMPDIR),
mirroring test_7b_incident_association_preservation.py. Every test
seeds REAL parent rows (a real vulnerability_finding row, a real
telemetry_events row per incident, a real data_sources row, a real
users row) — never a dangling FK — except the dedicated dangling
test, which proves the unrestorable-source path instead. All rows
carry DISTINCT event_id values: the narrow table requires
event_id UNIQUE, so a duplicate is a refusal case, not a seed.
"""
import sys
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import MetaData, create_engine, text

ROOT = Path(__file__).resolve().parents[2]  # backend/tests -> dev root
sys.path.insert(0, str(ROOT))

# Narrow-table DDL, copied from 0015's _NARROW_DDL (the Mac 0008 shape),
# used to simulate a narrow-origin database.
_NARROW_DDL = """CREATE TABLE incidents_narrow (
    id VARCHAR(36) NOT NULL,
    event_id VARCHAR(36) NOT NULL UNIQUE,
    status VARCHAR(16) NOT NULL,
    created_by VARCHAR(36) NOT NULL,
    created_at FLOAT NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY (event_id) REFERENCES telemetry_events (id),
    FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT ck_incident_status CHECK (status IN ('open', 'resolved'))
)"""


def _cfg_for(url):
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _version(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("SELECT version_num FROM alembic_version")).scalar_one()


def _snapshot(engine, table):
    """Every column, in table order, as stored (JSON stays a string)."""
    with engine.connect() as conn:
        cols = [r[1] for r in conn.execute(
            text(f"PRAGMA table_info({table})"))]
        rows = conn.execute(
            text(f"SELECT * FROM {table} ORDER BY id")).fetchall()
    return cols, [tuple(r) for r in rows]


def _tables(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='table'"))}


def _views(engine):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='view'"))}


def _archive_rows(engine, table):
    if table not in _tables(engine):
        return None
    with engine.connect() as conn:
        return conn.execute(
            text(f"SELECT * FROM {table} ORDER BY id")).fetchall()


def _seed_parents(engine):
    """Real parent rows shared by the seeds (one telemetry event per
    incident — the narrow table requires event_id UNIQUE)."""
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u-7c", "email": "7c@b.c", "name": "n",
             "password_hash": "h", "created_at": 1764560000.0}])
        conn.execute(metadata.tables["data_sources"].insert(), [
            {"id": "ds-7c", "name": "src", "kind": "local_directory",
             "config": {}, "status": "never_synced", "enabled": True,
             "schedule_seconds": 0, "coverage": {}, "created_by": "u-7c",
             "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(metadata.tables["inventories"].insert(), [
            {"id": "inv-7c", "name": "n", "account_id": "a",
             "regions": [], "source": "import", "payload": {},
             "resource_count": 0, "gap_count": 0, "created_by": "u-7c",
             "created_at": 1764560000.0}])
        for cid in ("c-7c", "c-7cc"):
            conn.execute(metadata.tables["recovery_contracts"].insert(), [
                {"id": cid, "name": "n", "snapshot_id": "inv-7c",
                 "body": {}, "version": 1, "created_by": "u-7c",
                 "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(metadata.tables["sbom_scans"].insert(), [
            {"id": "scan-7c", "target": "/tmp/x", "tool": "syft",
             "status": "succeeded", "component_count": 0,
             "finding_count": 0, "advisory_stale": True,
             "created_by": "u-7c", "created_at": 1764560000.0}])
        conn.execute(metadata.tables["vulnerability_findings"].insert(), [
            {"id": "f-7c1", "scan_id": "scan-7c",
             "advisory_id": "GHSA-xxxx-yyyy-zzzz", "component_name": "pkg",
             "component_version": "1.0", "severity": "high", "summary": "",
             "created_at": 1764560000.0},
            {"id": "f-7c2", "scan_id": "scan-7c",
             "advisory_id": "GHSA-aaaa-bbbb-cccc", "component_name": "pkg2",
             "component_version": "2.0", "severity": "medium", "summary": "",
             "created_at": 1764560000.0}])
        conn.execute(metadata.tables["telemetry_events"].insert(), [
            {"id": f"ev-7c{i}", "kind": "scan", "message": "m",
             "details": {}, "created_at": 1764560000.0}
            for i in range(1, 7)])
        conn.execute(metadata.tables["containment_policies"].insert(), [
            {"id": "pol-1", "contract_id": "c-7c", "name": "Policy one",
             "operations": ["isolate", {"step": "revoke", "keys": ["k1", "k2"]}],
             "status": "active", "created_by": "u-7c",
             "created_at": 1764560010.0},
            {"id": "pol-2", "contract_id": "c-7cc", "name": "Policy two",
             "operations": [], "status": "superseded", "created_by": "u-7c",
             "created_at": 1764560011.0}])


def _seed_narrow_origin(engine, post_merge=True):
    """Narrow-origin database: upgrade to 0014, swap the incidents
    table for the Mac narrow shape with two Mac rows, upgrade to
    0015 (transform fills placeholders for the Mac rows), then insert
    post-merge rows with DISTINCT non-default dev values so a
    placeholder refill is detectable. Returns the head-0015 snapshot
    (cols, rows)."""
    command.upgrade(_cfg_for(_url(engine)), "0014")
    assert _version(engine) == "0014"
    _seed_parents(engine)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE incidents"))
        conn.execute(text(_NARROW_DDL))
        conn.execute(text("ALTER TABLE incidents_narrow RENAME TO incidents"))
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by,"
            " created_at) VALUES"
            " ('inc-m1', 'ev-7c1', 'open', 'u-7c', 1764560005.0),"
            " ('inc-m2', 'ev-7c2', 'resolved', 'u-7c', 1764560006.0)"))
    command.upgrade(_cfg_for(_url(engine)), "0015")
    assert _version(engine) == "0015"
    if post_merge:
        with engine.begin() as conn:
            conn.execute(text(
                "INSERT INTO incidents (id, source_id, kind, severity,"
                " status, title, message, resource_id, details, created_by,"
                " created_at, resolved_at, finding_id, event_id) VALUES"
                " ('inc-p1', 'ds-7c', 'scan_failure', 'high', 'open',"
                " 'Post-merge one', 'm1', 'res-1',"
                " '{\"a\": [1, 2], \"b\": {\"c\": \"d\"}}', 'u-7c',"
                " 1764560010.0, NULL, 'f-7c1', 'ev-7c3'),"
                " ('inc-p2', NULL, 'vulnerability', 'critical', 'resolved',"
                " 'Un\u00efcode \u2014 probe \u2713', '', NULL, '{}', 'u-7c',"
                " 1764560011.0, 1764569999.0, 'f-7c2', 'ev-7c4'),"
                " ('inc-p3', 'ds-7c', 'manual', 'low', 'open',"
                " 'Third probe', 'm3', 'res-3', '{\"x\": true}', 'u-7c',"
                " 1764560012.0, NULL, NULL, 'ev-7c5')"))
    return _snapshot(engine, "incidents")


def _url(engine):
    return str(engine.url)


def test_7c_narrow_roundtrip_full_rows(tmp_path):
    """Headline: full incident records survive the narrow downgrade
    and re-upgrade — every original field byte-identical — while
    legitimate changes made at the lower revision are kept: inc-p1's
    status flip (open -> resolved) stays flipped, inc-p3 deleted
    down there stays deleted (its archive row is dropped, named in
    the INFO line), and inc-new created down there keeps the
    placeholder fills (it never had values)."""
    url = f"sqlite:///{tmp_path}/roundtrip.db"
    engine = create_engine(url)
    inc_cols, inc_rows = _seed_narrow_origin(engine)
    assert len(inc_rows) == 5, inc_rows

    command.downgrade(_cfg_for(url), "0014")
    assert _version(engine) == "0014"
    n_cols, n_rows = _snapshot(engine, "incidents")
    assert n_cols == ["id", "event_id", "status", "created_by",
                      "created_at"], n_cols
    assert len(n_rows) == 5, n_rows
    assert "_0015_incidents_origin" not in _views(engine)
    narrow = _archive_rows(engine, "incidents_0015_narrow_archive")
    assert narrow is not None, "narrow archive missing at 0014"
    assert len(narrow) == 5, narrow
    by_id = {r[0]: r for r in narrow}
    assert by_id["inc-p1"] == (
        "inc-p1", "ds-7c", "scan_failure", "high", "Post-merge one", "m1",
        "res-1", '{"a": [1, 2], "b": {"c": "d"}}', None), by_id["inc-p1"]
    assert by_id["inc-m1"] == (
        "inc-m1", None, "", "medium", "", "", None, "{}", None), by_id["inc-m1"]
    finding = _archive_rows(engine, "incidents_0013_archive")
    assert finding is not None, "finding archive missing at 0014"
    assert [(r[0], r[1], r[2]) for r in finding] == [
        ("inc-p1", "f-7c1", "open"),
        ("inc-p2", "f-7c2", "resolved"),
    ], finding

    # Legitimate lower-revision changes: flip a status, delete a row,
    # create a row (it never had dev values).
    with engine.begin() as conn:
        conn.execute(text(
            "UPDATE incidents SET status='resolved' WHERE id='inc-p1'"))
        conn.execute(text("DELETE FROM incidents WHERE id='inc-p3'"))
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by,"
            " created_at) VALUES"
            " ('inc-new', 'ev-7c6', 'open', 'u-7c', 1764560020.0)"))

    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    assert "_0015_incidents_origin" in _views(engine)
    tables = _tables(engine)
    assert "incidents_0013_archive" not in tables
    assert "incidents_0015_archive" not in tables
    assert "incidents_0015_narrow_archive" not in tables
    r_cols, r_rows = _snapshot(engine, "incidents")
    assert r_cols == inc_cols, (r_cols, inc_cols)
    by_id = {r[0]: r for r in r_rows}
    orig = {r[0]: r for r in inc_rows}
    si = inc_cols.index("status")
    # Mac rows: placeholders, byte-identical to the post-transform
    # snapshot (they never had values).
    assert by_id["inc-m1"] == orig["inc-m1"], (by_id["inc-m1"], orig["inc-m1"])
    assert by_id["inc-m2"] == orig["inc-m2"], (by_id["inc-m2"], orig["inc-m2"])
    # inc-p2: byte-identical to the original.
    assert by_id["inc-p2"] == orig["inc-p2"], (by_id["inc-p2"], orig["inc-p2"])
    # inc-p1: every dev field byte-identical, status kept as the
    # lower revision left it ('resolved'), not overwritten.
    assert by_id["inc-p1"] == tuple(
        "resolved" if i == si else v
        for i, v in enumerate(orig["inc-p1"])), (
        by_id["inc-p1"], orig["inc-p1"])
    fi, ei = inc_cols.index("finding_id"), inc_cols.index("event_id")
    assert by_id["inc-p1"][fi] == "f-7c1"
    assert by_id["inc-p1"][ei] == "ev-7c3"
    assert by_id["inc-p2"][fi] == "f-7c2"
    assert by_id["inc-p2"][ei] == "ev-7c4"
    # inc-p3 deleted down there stays deleted.
    assert "inc-p3" not in by_id
    # inc-new created down there keeps the placeholder fills.
    new = by_id["inc-new"]
    ki = inc_cols.index("kind")
    assert new[ki] == "" and new[inc_cols.index("severity")] == "medium", new
    assert new[inc_cols.index("title")] == "", new
    assert new[inc_cols.index("message")] == "", new
    assert new[inc_cols.index("details")] == "{}", new
    assert new[inc_cols.index("source_id")] is None, new
    assert new[fi] is None and new[ei] == "ev-7c6", new
    assert len({r[0] for r in r_rows}) == 5
    engine.dispose()


def test_7c_narrow_three_cycles_byte_identical(tmp_path):
    """Three consecutive narrow cycles (0015 -> 0014 -> 0015):
    byte-identical rows at the end, no archive tables left, marker
    present. finding_id survives the partial cycles too — 0015's
    narrow upgrade restores it from 0013's archive, since 0013's
    upgrade never runs on this path."""
    url = f"sqlite:///{tmp_path}/cycles.db"
    engine = create_engine(url)
    inc_cols, inc_rows = _seed_narrow_origin(engine)
    for _ in range(3):
        command.downgrade(_cfg_for(url), "0014")
        assert _version(engine) == "0014"
        command.upgrade(_cfg_for(url), "0015")
        assert _version(engine) == "0015"
    r_cols, r_rows = _snapshot(engine, "incidents")
    assert r_cols == inc_cols
    assert r_rows == inc_rows, (r_rows, inc_rows)
    tables = _tables(engine)
    assert "incidents_0013_archive" not in tables
    assert "incidents_0015_archive" not in tables
    assert "incidents_0015_narrow_archive" not in tables
    assert "_0015_incidents_origin" in _views(engine)
    engine.dispose()


def test_7c_narrow_full_chain_0015_to_0011_and_back(tmp_path):
    """Narrow-origin database through the FULL chain (0015 -> 0011 ->
    0015): the 0012 archive holds the narrow table, the dev values
    live in the side archives at 0011, and the re-upgrade restores
    byte-identical full rows."""
    url = f"sqlite:///{tmp_path}/fullchain.db"
    engine = create_engine(url)
    inc_cols, inc_rows = _seed_narrow_origin(engine)
    pol_cols, pol_rows = _snapshot(engine, "containment_policies")

    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    tables = _tables(engine)
    assert "incidents" not in tables
    a_cols, a_inc = _snapshot(engine, "incidents_0012_archive")
    assert a_cols == ["id", "event_id", "status", "created_by",
                      "created_at"], a_cols
    assert len(a_inc) == 5, a_inc
    narrow = _archive_rows(engine, "incidents_0015_narrow_archive")
    assert narrow is not None and len(narrow) == 5, narrow
    by_id = {r[0]: r for r in narrow}
    assert by_id["inc-p1"][1] == "ds-7c" and by_id["inc-p1"][4] == "Post-merge one"
    assert by_id["inc-m1"][2] == "" and by_id["inc-m1"][4] == ""
    finding = _archive_rows(engine, "incidents_0013_archive")
    assert finding is not None and [(r[0], r[1]) for r in finding] == [
        ("inc-p1", "f-7c1"), ("inc-p2", "f-7c2")], finding
    a_pcols, a_pol = _snapshot(engine, "containment_policies_0012_archive")
    assert a_pcols == pol_cols and a_pol == pol_rows

    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    tables = _tables(engine)
    assert "incidents_0012_archive" not in tables
    assert "incidents_0013_archive" not in tables
    assert "incidents_0015_archive" not in tables
    assert "incidents_0015_narrow_archive" not in tables
    r_cols, r_rows = _snapshot(engine, "incidents")
    r_pcols, r_pol = _snapshot(engine, "containment_policies")
    assert r_cols == inc_cols
    assert r_rows == inc_rows, (r_rows, inc_rows)
    assert r_pcols == pol_cols and r_pol == pol_rows
    engine.dispose()


def _refusal_case(tmp_path, name, extra_row_sql):
    """One refusal case on its own narrow-origin DB: the downgrade
    must raise RuntimeError naming the refusal, the version must stay
    0015, the rows must be intact, and no archive table may be left
    behind (the pre-check runs before any archive is written)."""
    url = f"sqlite:///{tmp_path}/{name}.db"
    engine = create_engine(url)
    inc_cols, inc_rows = _seed_narrow_origin(engine)
    with engine.begin() as conn:
        conn.execute(text(extra_row_sql))
    with pytest.raises(RuntimeError, match="refusing downgrade"):
        command.downgrade(_cfg_for(url), "0014")
    assert _version(engine) == "0015"
    tables = _tables(engine)
    assert "incidents_0013_archive" not in tables
    assert "incidents_0015_archive" not in tables
    assert "incidents_0015_narrow_archive" not in tables
    _, rows = _snapshot(engine, "incidents")
    assert len(rows) == len(inc_rows) + 1, rows
    engine.dispose()


def test_7c_narrow_refuses_unsafe_downgrade(tmp_path):
    """Five refusal cases: 'contained', 'investigating', NULL
    event_id, duplicate event_id, NULL created_by — every row the
    narrow table cannot hold is refused loudly, never silently
    remapped or dropped."""
    _refusal_case(tmp_path, "contained",
                  "INSERT INTO incidents (id, source_id, kind, severity,"
                  " status, title, message, resource_id, details,"
                  " created_by, created_at, resolved_at, finding_id,"
                  " event_id) VALUES ('inc-bad', NULL, 'manual', 'medium',"
                  " 'contained', 'Bad', '', NULL, '{}', 'u-7c',"
                  " 1764560013.0, NULL, NULL, 'ev-7c6')")
    _refusal_case(tmp_path, "investigating",
                  "INSERT INTO incidents (id, source_id, kind, severity,"
                  " status, title, message, resource_id, details,"
                  " created_by, created_at, resolved_at, finding_id,"
                  " event_id) VALUES ('inc-bad', NULL, 'manual', 'medium',"
                  " 'investigating', 'Bad', '', NULL, '{}', 'u-7c',"
                  " 1764560013.0, NULL, NULL, 'ev-7c6')")
    _refusal_case(tmp_path, "null_event",
                  "INSERT INTO incidents (id, source_id, kind, severity,"
                  " status, title, message, resource_id, details,"
                  " created_by, created_at, resolved_at, finding_id,"
                  " event_id) VALUES ('inc-bad', NULL, 'manual', 'medium',"
                  " 'open', 'Bad', '', NULL, '{}', 'u-7c',"
                  " 1764560013.0, NULL, NULL, NULL)")
    _refusal_case(tmp_path, "dup_event",
                  "INSERT INTO incidents (id, source_id, kind, severity,"
                  " status, title, message, resource_id, details,"
                  " created_by, created_at, resolved_at, finding_id,"
                  " event_id) VALUES ('inc-bad', NULL, 'manual', 'medium',"
                  " 'open', 'Bad', '', NULL, '{}', 'u-7c',"
                  " 1764560013.0, NULL, NULL, 'ev-7c3')")
    _refusal_case(tmp_path, "null_creator",
                  "INSERT INTO incidents (id, source_id, kind, severity,"
                  " status, title, message, resource_id, details,"
                  " created_by, created_at, resolved_at, finding_id,"
                  " event_id) VALUES ('inc-bad', NULL, 'manual', 'medium',"
                  " 'open', 'Bad', '', NULL, '{}', NULL,"
                  " 1764560013.0, NULL, NULL, 'ev-7c6')")


def test_7c_dangling_source_kept_and_warned(tmp_path, capsys):
    """source_id whose data source never existed (SQLite lets the
    dangling FK stand, as it does after a source deletion): the other
    dev fields are restored, source_id comes back NULL, the value
    stays in the narrow archive with a loud warning, and a later
    downgrade refuses loudly instead of silently discarding the
    leftover archive."""
    url = f"sqlite:///{tmp_path}/dangling.db"
    engine = create_engine(url)
    _seed_narrow_origin(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity,"
            " status, title, message, resource_id, details, created_by,"
            " created_at, resolved_at, finding_id, event_id) VALUES"
            " ('inc-dangling', 'ds-gone', 'manual', 'medium', 'open',"
            " 'Dangling source', '', NULL, '{}', 'u-7c',"
            " 1764560013.0, NULL, NULL, 'ev-7c6')"))
    command.downgrade(_cfg_for(url), "0014")
    assert _version(engine) == "0014"
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    out = capsys.readouterr().out
    assert "WARNING (Task 7C)" in out, out
    assert "ds-gone" in out, out
    _, rows = _snapshot(engine, "incidents")
    cols, _ = _snapshot(engine, "incidents")
    by_id = {r[0]: r for r in rows}
    dang = by_id["inc-dangling"]
    assert dang[cols.index("title")] == "Dangling source", dang
    assert dang[cols.index("source_id")] is None, dang
    assert dang[cols.index("event_id")] == "ev-7c6", dang
    # The unrestorable value is preserved in the archive, not dropped.
    narrow = _archive_rows(engine, "incidents_0015_narrow_archive")
    assert narrow is not None and [r[0] for r in narrow] == ["inc-dangling"], narrow
    assert narrow[0][1] == "ds-gone"
    # The finding archive was fully consumed (inc-p1 / inc-p2 restored).
    assert "incidents_0013_archive" not in _tables(engine)
    # A later downgrade refuses loudly instead of silently discarding
    # the leftover narrow archive.
    with pytest.raises(RuntimeError, match="refusing downgrade"):
        command.downgrade(_cfg_for(url), "0014")
    assert _version(engine) == "0015"
    engine.dispose()


def test_7c_mac_only_roundtrip(tmp_path):
    """Narrow DB with ONLY Mac rows (no post-merge rows): the round
    trip writes the archive (uniformly — every row), restores the
    same placeholders, and leaves no archive behind. The Mac rows
    are byte-identical to their post-transform snapshot."""
    url = f"sqlite:///{tmp_path}/maconly.db"
    engine = create_engine(url)
    inc_cols, inc_rows = _seed_narrow_origin(engine, post_merge=False)
    assert len(inc_rows) == 2, inc_rows
    command.downgrade(_cfg_for(url), "0014")
    assert _version(engine) == "0014"
    narrow = _archive_rows(engine, "incidents_0015_narrow_archive")
    assert narrow is not None and len(narrow) == 2, narrow
    assert narrow[0] == ("inc-m1", None, "", "medium", "", "", None,
                         "{}", None), narrow[0]
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    r_cols, r_rows = _snapshot(engine, "incidents")
    assert r_cols == inc_cols
    assert r_rows == inc_rows, (r_rows, inc_rows)
    tables = _tables(engine)
    assert "incidents_0015_narrow_archive" not in tables
    assert "incidents_0013_archive" not in tables
    engine.dispose()
