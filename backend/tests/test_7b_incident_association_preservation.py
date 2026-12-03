"""Task 7B — incident association preservation across downgrade/re-upgrade.

Task 7 found (and reproduced on both engines) that on the 0015 -> 0011
path a non-NULL incident ``finding_id`` or ``event_id`` was silently
dropped by the 0013/0015 downgrades before 0012 archived the table:
the row survived, the associations did not. The fix archives the
values in durable side tables before the columns are dropped
(``incidents_0013_archive`` for finding_id + pre-remap status,
``incidents_0015_archive`` for event_id) and restores them on
re-upgrade (finding_id / event_id only where the parent row still
exists and the live value is still NULL).

Drives alembic directly on throwaway SQLite files (own TMPDIR),
mirroring test_l10_incident_downgrade_preserves.py. The headline test
reproduces the Task 7 72-check set (case A 36 + case B 36) with the
adaptations the fix requires:

- case B's archive comparisons are against the expected 12-column
  form (the 0012 archive holds the table as it exists at 0012, after
  the 0013/0015 downgrades dropped the two columns; the associations
  live in the side archives, asserted in test_7b_side_archives_visible_at_0011);
- case B's restored-rows comparison is against the ORIGINAL snapshot
  (byte-identical, including finding_id, event_id and the 'contained'
  status, which the downgrade still remaps in the live table — the old
  check at 0012 forbids 'contained' — but which the archive restores
  on re-upgrade). Pre-7B this check failed (links NULL, status
  'investigating').

Every test seeds REAL parent rows for the associations (a real
vulnerability_findings row for finding_id, a real telemetry_events row
for event_id) — never a dangling FK — except the dedicated dangling
test, which proves the unrestorable path instead.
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
# used only by the narrow-path test to simulate a narrow-origin database.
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


def _indexes(engine, table):
    with engine.connect() as conn:
        return {r[0] for r in conn.execute(
            text("SELECT name FROM sqlite_master WHERE type='index'"
                 " AND tbl_name=:t"), {"t": table})}


def _archive_rows(engine, table):
    if table not in _tables(engine):
        return None
    with engine.connect() as conn:
        return conn.execute(
            text(f"SELECT * FROM {table} ORDER BY id")).fetchall()


def _seed_parents(engine):
    """Real parent rows shared by the association seeds."""
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(metadata.tables["users"].insert(), [
            {"id": "u-7b", "email": "7b@b.c", "name": "n",
             "password_hash": "h", "created_at": 1764560000.0}])
        conn.execute(metadata.tables["data_sources"].insert(), [
            {"id": "ds-7b", "name": "src", "kind": "local_directory",
             "config": {}, "status": "never_synced", "enabled": True,
             "schedule_seconds": 0, "coverage": {}, "created_by": "u-7b",
             "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(metadata.tables["inventories"].insert(), [
            {"id": "inv-7b", "name": "n", "account_id": "a",
             "regions": [], "source": "import", "payload": {},
             "resource_count": 0, "gap_count": 0, "created_by": "u-7b",
             "created_at": 1764560000.0}])
        for cid in ("c-7b", "c-7bb"):
            conn.execute(metadata.tables["recovery_contracts"].insert(), [
                {"id": cid, "name": "n", "snapshot_id": "inv-7b",
                 "body": {}, "version": 1, "created_by": "u-7b",
                 "created_at": 1764560000.0, "updated_at": 1764560000.0}])
        conn.execute(metadata.tables["sbom_scans"].insert(), [
            {"id": "scan-7b", "target": "/tmp/x", "tool": "syft",
             "status": "succeeded", "component_count": 0,
             "finding_count": 0, "advisory_stale": True,
             "created_by": "u-7b", "created_at": 1764560000.0}])
        conn.execute(metadata.tables["vulnerability_findings"].insert(), [
            {"id": "f-7b1", "scan_id": "scan-7b",
             "advisory_id": "GHSA-xxxx-yyyy-zzzz", "component_name": "pkg",
             "component_version": "1.0", "severity": "high", "summary": "",
             "created_at": 1764560000.0},
            {"id": "f-7b2", "scan_id": "scan-7b",
             "advisory_id": "GHSA-aaaa-bbbb-cccc", "component_name": "pkg2",
             "component_version": "2.0", "severity": "medium", "summary": "",
             "created_at": 1764560000.0}])
        conn.execute(metadata.tables["telemetry_events"].insert(), [
            {"id": "ev-7b1", "kind": "scan", "message": "m",
             "details": {}, "created_at": 1764560000.0},
            {"id": "ev-7b2", "kind": "scan", "message": "m",
             "details": {}, "created_at": 1764560000.0}])
        conn.execute(metadata.tables["containment_policies"].insert(), [
            {"id": "pol-1", "contract_id": "c-7b", "name": "Policy one",
             "operations": ["isolate", {"step": "revoke", "keys": ["k1", "k2"]}],
             "status": "active", "created_by": "u-7b",
             "created_at": 1764560010.0},
            {"id": "pol-2", "contract_id": "c-7bb", "name": "Policy two",
             "operations": [], "status": "superseded", "created_by": "u-7b",
             "created_at": 1764560011.0}])


def _seed_case_a(engine):
    """Task 7 case A seeds: 3 incidents, no associations (0012 has no
    finding_id / event_id columns), 2 policies."""
    _seed_parents(engine)
    metadata = MetaData()
    metadata.reflect(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity, status,"
            " title, message, resource_id, details, created_by, created_at,"
            " resolved_at) VALUES"
            " ('inc-1', 'ds-7b', 'scan_failure', 'high', 'open',"
            " 'Probe one', 'm1', 'res-1',"
            " '{\"a\": [1, 2], \"b\": {\"c\": \"d\"}}', 'u-7b',"
            " 1764560001.0, NULL),"
            " ('inc-2', NULL, 'vulnerability', 'critical', 'investigating',"
            " 'Un\u00efcode \u2014 probe \u2713', '', NULL, '{}', NULL,"
            " 1764560002.0, NULL),"
            " ('inc-3', 'ds-7b', 'manual', 'low', 'resolved',"
            " 'Probe three', 'm3', 'res-3', '{\"x\": true}', 'u-7b',"
            " 1764560003.0, 1764569999.0)"))


def _seed_case_b(engine):
    """Task 7 case B seeds at head 0015: the association matrix —
    inc-both (finding_id + event_id, status 'contained'), inc-finding
    (finding_id only), inc-event (event_id only), inc-neither — plus
    the same 2 policies as case A."""
    _seed_parents(engine)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity, status,"
            " title, message, resource_id, details, created_by, created_at,"
            " resolved_at, finding_id, event_id) VALUES"
            " ('inc-both', 'ds-7b', 'scan_failure', 'high', 'contained',"
            " 'Both links', 'm1', 'res-1',"
            " '{\"a\": [1, 2], \"b\": {\"c\": \"d\"}}', 'u-7b',"
            " 1764560001.0, NULL, 'f-7b1', 'ev-7b1'),"
            " ('inc-finding', NULL, 'vulnerability', 'critical',"
            " 'investigating', 'Un\u00efcode \u2014 probe \u2713', '', NULL,"
            " '{}', NULL, 1764560002.0, NULL, 'f-7b2', NULL),"
            " ('inc-event', 'ds-7b', 'manual', 'low', 'resolved',"
            " 'Probe three', 'm3', 'res-3', '{\"x\": true}', 'u-7b',"
            " 1764560003.0, 1764569999.0, NULL, 'ev-7b2'),"
            " ('inc-neither', NULL, 'manual', 'medium', 'open',"
            " 'Probe four', 'm4', NULL, '{}', NULL,"
            " 1764560004.0, NULL, NULL, NULL)"))


class _Checks:
    """Counts every check; the headline test asserts exactly 72."""

    def __init__(self):
        self.names = []
        self.failures = []

    def check(self, name, cond, detail=""):
        self.names.append(name)
        if not cond:
            self.failures.append(name + (f" :: {detail}" if detail else ""))

    def assert_all(self, expect):
        assert len(self.names) == expect, (
            f"expected {expect} checks, ran {len(self.names)}: {self.names}")
        assert not self.failures, (
            f"{len(self.failures)} check(s) failed:\n" + "\n".join(self.failures))


def _run_case(c, tag, engine, url, head, seed, n_inc):
    """One Task 7 run_case: upgrade to head, seed, snapshot, downgrade
    to 0011, compare archives, re-upgrade, compare restored rows.
    Case B (head 0015) compares the 0012 archive against the expected
    12-column form and the restored rows against the ORIGINAL snapshot
    (associations + 'contained' preserved by Task 7B)."""
    command.upgrade(_cfg_for(url), head)
    c.check(f"{tag} at head {head}", _version(engine) == head, _version(engine))
    seed(engine)
    inc_cols, inc_rows = _snapshot(engine, "incidents")
    pol_cols, pol_rows = _snapshot(engine, "containment_policies")
    c.check(f"{tag} seeded {n_inc} incidents", len(inc_rows) == n_inc, str(len(inc_rows)))
    c.check(f"{tag} seeded 2 policies", len(pol_rows) == 2, str(len(pol_rows)))

    if head == "0015":
        # Expected 0012-archive form: the two association columns are
        # dropped by the 0013/0015 downgrades (their values live in the
        # side archives); 'contained' is remapped in the live table.
        keep = [i for i, col in enumerate(inc_cols)
                if col not in ("finding_id", "event_id")]
        exp_cols = [inc_cols[i] for i in keep]
        si = inc_cols.index("status")

        def _proj(rows):
            out = []
            for r in rows:
                vals = []
                for i in keep:
                    v = r[i]
                    if i == si and r[0] == "inc-both":
                        v = "investigating"
                    vals.append(v)
                out.append(tuple(vals))
            return out

        exp_arch_rows = _proj(inc_rows)
        exp_restored_rows = inc_rows
    else:
        exp_cols, exp_arch_rows, exp_restored_rows = inc_cols, inc_rows, inc_rows

    command.downgrade(_cfg_for(url), "0011")
    c.check(f"{tag} at 0011", _version(engine) == "0011", _version(engine))
    tables = _tables(engine)
    c.check(f"{tag} incidents gone at 0011", "incidents" not in tables)
    c.check(f"{tag} policies gone at 0011", "containment_policies" not in tables)
    c.check(f"{tag} incidents archive present", "incidents_0012_archive" in tables)
    c.check(f"{tag} policies archive present", "containment_policies_0012_archive" in tables)
    c.check(f"{tag} domain_relationships dropped", "domain_relationships" not in tables)
    c.check(f"{tag} hardening_recommendations dropped", "hardening_recommendations" not in tables)
    c.check(f"{tag} release_rebuilds dropped", "release_rebuilds" not in tables)
    a_cols, a_inc = _snapshot(engine, "incidents_0012_archive")
    a_pcols, a_pol = _snapshot(engine, "containment_policies_0012_archive")
    c.check(f"{tag} archive incident columns identical", a_cols == exp_cols,
            f"{a_cols} vs {exp_cols}")
    c.check(f"{tag} archive incident rows byte-identical", a_inc == exp_arch_rows,
            f"archive={a_inc} expected={exp_arch_rows}")
    c.check(f"{tag} archive policy columns identical", a_pcols == pol_cols)
    c.check(f"{tag} archive policy rows byte-identical", a_pol == pol_rows,
            f"archive={a_pol} seeded={pol_rows}")

    command.upgrade(_cfg_for(url), head)
    c.check(f"{tag} back at head {head}", _version(engine) == head, _version(engine))
    tables = _tables(engine)
    c.check(f"{tag} incidents archive gone", "incidents_0012_archive" not in tables)
    c.check(f"{tag} policies archive gone", "containment_policies_0012_archive" not in tables)
    r_cols, r_inc = _snapshot(engine, "incidents")
    r_pcols, r_pol = _snapshot(engine, "containment_policies")
    c.check(f"{tag} restored incident columns identical", r_cols == inc_cols,
            f"{r_cols} vs {inc_cols}")
    c.check(f"{tag} restored incident rows byte-identical", r_inc == exp_restored_rows,
            f"restored={r_inc} expected={exp_restored_rows}")
    c.check(f"{tag} restored policy columns identical", r_pcols == pol_cols)
    c.check(f"{tag} restored policy rows byte-identical", r_pol == pol_rows,
            f"restored={r_pol} seeded={pol_rows}")
    c.check(f"{tag} no duplicate incidents", len({r[0] for r in r_inc}) == n_inc)
    c.check(f"{tag} no duplicate policies", len({r[0] for r in r_pol}) == 2)
    idx_inc = _indexes(engine, "incidents")
    idx_pol = _indexes(engine, "containment_policies")
    for want in ("ix_incidents_status", "ix_incidents_created_id",
                 "ix_incidents_source_id", "ix_incidents_kind",
                 "ix_incidents_resource_id", "ix_incidents_created_at"):
        c.check(f"{tag} incident index {want}", want in idx_inc, str(idx_inc))
    for want in ("ix_containment_policies_status",
                 "ix_containment_policies_contract_id",
                 "ix_containment_policies_created_id"):
        c.check(f"{tag} policy index {want}", want in idx_pol, str(idx_pol))
    with engine.connect() as conn:
        for table in ("domain_relationships", "hardening_recommendations",
                      "release_rebuilds"):
            count = conn.execute(
                text(f"SELECT COUNT(*) FROM {table}")).scalar_one()
            c.check(f"{tag} sibling {table} back empty", count == 0, str(count))


def test_7b_sqlite_0015_roundtrip_72_checks(tmp_path):
    """Task 7 72-check set (case A 36 + case B 36), now all green:
    case B's restored rows are byte-identical to the ORIGINAL snapshot
    — finding_id, event_id and the 'contained' status all preserved."""
    c = _Checks()
    url_a = f"sqlite:///{tmp_path}/caseA.db"
    engine_a = create_engine(url_a)
    _run_case(c, "caseA-0012", engine_a, url_a, "0012", _seed_case_a, 3)
    engine_a.dispose()
    url_b = f"sqlite:///{tmp_path}/caseB.db"
    engine_b = create_engine(url_b)
    _run_case(c, "caseB-0015", engine_b, url_b, "0015", _seed_case_b, 4)
    engine_b.dispose()
    c.assert_all(72)


def test_7b_side_archives_visible_at_0011(tmp_path):
    """The side archives themselves: contents at 0011, gone after restore."""
    url = f"sqlite:///{tmp_path}/side.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0015")
    _seed_case_b(engine)
    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    finding = _archive_rows(engine, "incidents_0013_archive")
    assert finding is not None, "finding archive missing at 0011"
    assert [(r[0], r[1], r[2]) for r in finding] == [
        ("inc-both", "f-7b1", "contained"),
        ("inc-finding", "f-7b2", "investigating"),
    ], finding
    event = _archive_rows(engine, "incidents_0015_archive")
    assert event is not None, "event archive missing at 0011"
    assert [(r[0], r[1]) for r in event] == [
        ("inc-both", "ev-7b1"),
        ("inc-event", "ev-7b2"),
    ], event
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    tables = _tables(engine)
    assert "incidents_0013_archive" not in tables
    assert "incidents_0015_archive" not in tables
    _, rows = _snapshot(engine, "incidents")
    by_id = {r[0]: r for r in rows}
    cols, _ = _snapshot(engine, "incidents")
    fi, ei, si = cols.index("finding_id"), cols.index("event_id"), cols.index("status")
    assert by_id["inc-both"][fi] == "f-7b1"
    assert by_id["inc-both"][ei] == "ev-7b1"
    assert by_id["inc-both"][si] == "contained"
    assert by_id["inc-finding"][fi] == "f-7b2"
    assert by_id["inc-finding"][ei] is None
    assert by_id["inc-event"][fi] is None
    assert by_id["inc-event"][ei] == "ev-7b2"
    assert by_id["inc-neither"][fi] is None
    assert by_id["inc-neither"][ei] is None
    engine.dispose()


def test_7b_three_cycles_byte_identical(tmp_path):
    """Three consecutive 0015 -> 0011 -> 0015 cycles: byte-identical
    rows at the end, no archive tables left, no duplicates."""
    url = f"sqlite:///{tmp_path}/cycles.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0015")
    _seed_case_b(engine)
    inc_cols, inc_rows = _snapshot(engine, "incidents")
    pol_cols, pol_rows = _snapshot(engine, "containment_policies")
    for _ in range(3):
        command.downgrade(_cfg_for(url), "0011")
        assert _version(engine) == "0011"
        command.upgrade(_cfg_for(url), "0015")
        assert _version(engine) == "0015"
    r_cols, r_inc = _snapshot(engine, "incidents")
    r_pcols, r_pol = _snapshot(engine, "containment_policies")
    assert r_cols == inc_cols
    assert r_inc == inc_rows, (r_inc, inc_rows)
    assert r_pcols == pol_cols
    assert r_pol == pol_rows
    assert len({r[0] for r in r_inc}) == 4
    tables = _tables(engine)
    assert "incidents_0012_archive" not in tables
    assert "incidents_0013_archive" not in tables
    assert "incidents_0015_archive" not in tables
    engine.dispose()


def test_7b_partial_cycle_0015_to_0013_and_back(tmp_path):
    """Partial cycle: 0015 -> 0013 -> 0015. Only 0015's downgrade runs
    on the way down (event archive) and only 0013's on the way further
    down is skipped; both restores compose on the way back up."""
    url = f"sqlite:///{tmp_path}/partial.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0015")
    _seed_case_b(engine)
    _, inc_rows = _snapshot(engine, "incidents")
    command.downgrade(_cfg_for(url), "0013")
    assert _version(engine) == "0013"
    # At 0013 the event_id column is gone (archived by 0015) while
    # finding_id is still live.
    with engine.connect() as conn:
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(incidents)"))}
    assert "event_id" not in cols
    assert "finding_id" in cols
    assert _archive_rows(engine, "incidents_0015_archive") is not None
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    _, r_inc = _snapshot(engine, "incidents")
    assert r_inc == inc_rows, (r_inc, inc_rows)
    assert "incidents_0015_archive" not in _tables(engine)
    engine.dispose()


def test_7b_dangling_parent_kept_and_warned(tmp_path, capsys):
    """Parent deleted while at the lower version (source deletion and
    rescan both legitimately delete findings / telemetry events, so a
    live incident can already dangle before the downgrade): the
    unrestorable association is NOT restored and NOT invented — the
    value stays in the side archive with a loud warning, the upgrade
    still completes, and a later downgrade refuses loudly instead of
    silently discarding the leftover archive."""
    url = f"sqlite:///{tmp_path}/dangling.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0015")
    _seed_parents(engine)
    with engine.begin() as conn:
        # inc-good has a real parent; inc-dangling points at rows that
        # never existed (SQLite lets the dangling FK stand, as it does
        # after a rescan deletes findings out from under an incident).
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity, status,"
            " title, message, resource_id, details, created_by, created_at,"
            " resolved_at, finding_id, event_id) VALUES"
            " ('inc-good', 'ds-7b', 'manual', 'medium', 'open',"
            " 'Good link', '', NULL, '{}', 'u-7b', 1764560010.0, NULL,"
            " 'f-7b1', 'ev-7b1'),"
            " ('inc-dangling', NULL, 'manual', 'medium', 'open',"
            " 'Dangling link', '', NULL, '{}', NULL, 1764560011.0, NULL,"
            " 'f-gone', 'ev-gone')"))
    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    assert _archive_rows(engine, "incidents_0013_archive") is not None
    assert _archive_rows(engine, "incidents_0015_archive") is not None
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    out = capsys.readouterr().out
    assert "WARNING (Task 7B)" in out, out
    assert "f-gone" in out and "ev-gone" in out, out
    _, rows = _snapshot(engine, "incidents")
    cols, _ = _snapshot(engine, "incidents")
    fi, ei = cols.index("finding_id"), cols.index("event_id")
    by_id = {r[0]: r for r in rows}
    assert by_id["inc-good"][fi] == "f-7b1"
    assert by_id["inc-good"][ei] == "ev-7b1"
    assert by_id["inc-dangling"][fi] is None
    assert by_id["inc-dangling"][ei] is None
    # The unrestorable values are preserved in the archives, not dropped.
    finding = _archive_rows(engine, "incidents_0013_archive")
    assert finding is not None and [r[0] for r in finding] == ["inc-dangling"], finding
    assert finding[0][1] == "f-gone"
    event = _archive_rows(engine, "incidents_0015_archive")
    assert event is not None and [r[0] for r in event] == ["inc-dangling"], event
    assert event[0][1] == "ev-gone"
    # A later downgrade refuses loudly instead of silently discarding
    # the leftover archives.
    with pytest.raises(RuntimeError, match="refusing downgrade"):
        command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0015"
    engine.dispose()


def test_7b_narrow_path_finding_preserved(tmp_path):
    """Narrow-origin database (Mac 0008 shape): the 0015 downgrade
    writes the finding_id values into 0013's side archive before the
    reverse transform drops the column, and the round trip restores
    them. The narrow reverse itself is unchanged (fail-closed on
    'contained'), so the probe incident uses status 'open'.

    KNOWN LIMITATION (pre-existing, not fixed here — see the report):
    dev-only column contents (kind/title/message/details/...) of rows
    created AFTER the merge are dropped by the reverse transform and
    refilled with placeholders on re-transform. Only the row, its
    associations and its status survive this path.

    NOTE (Task 7C): the limitation above is now FIXED — see
    test_7c_narrow_field_preservation.py. The final assertion below
    was updated as a direct consequence of that user-ordered behaviour
    change (the title now survives instead of refilling to '');
    the rest of this test is untouched.
    """
    url = f"sqlite:///{tmp_path}/narrow.db"
    engine = create_engine(url)
    command.upgrade(_cfg_for(url), "0014")
    assert _version(engine) == "0014"
    _seed_parents(engine)
    with engine.begin() as conn:
        # Replace the dev-full incidents table with the Mac narrow shape
        # (create as incidents_narrow, then rename — as 0015's reverse
        # transform does).
        conn.execute(text("DROP TABLE incidents"))
        conn.execute(text(_NARROW_DDL))
        conn.execute(text("ALTER TABLE incidents_narrow RENAME TO incidents"))
        conn.execute(text(
            "INSERT INTO incidents (id, event_id, status, created_by,"
            " created_at) VALUES"
            " ('inc-n1', 'ev-7b1', 'open', 'u-7b', 1764560005.0)"))
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO incidents (id, source_id, kind, severity, status,"
            " title, message, resource_id, details, created_by, created_at,"
            " resolved_at, finding_id, event_id) VALUES"
            " ('inc-n2', 'ds-7b', 'manual', 'medium', 'open',"
            " 'Narrow probe', 'm', NULL, '{}', 'u-7b', 1764560006.0, NULL,"
            " 'f-7b1', 'ev-7b2')"))
    command.downgrade(_cfg_for(url), "0011")
    assert _version(engine) == "0011"
    command.upgrade(_cfg_for(url), "0015")
    assert _version(engine) == "0015"
    _, rows = _snapshot(engine, "incidents")
    cols, _ = _snapshot(engine, "incidents")
    fi, ei = cols.index("finding_id"), cols.index("event_id")
    by_id = {r[0]: r for r in rows}
    assert by_id["inc-n1"][ei] == "ev-7b1"
    assert by_id["inc-n2"][fi] == "f-7b1", by_id["inc-n2"]
    assert by_id["inc-n2"][ei] == "ev-7b2"
    # Task 7C: the limitation this used to pin is now FIXED — the
    # post-merge row's dev-only contents survive the round trip
    # instead of being refilled with placeholders (see
    # test_7c_narrow_field_preservation.py). One assertion updated
    # as a direct consequence of the user-ordered behaviour change.
    ti = cols.index("title")
    assert by_id["inc-n2"][ti] == "Narrow probe", by_id["inc-n2"]
    engine.dispose()
