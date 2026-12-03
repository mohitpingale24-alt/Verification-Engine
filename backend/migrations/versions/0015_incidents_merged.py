"""0015: merge the Mac's 0008_incidents into the dev incidents table.

The 0008 conflict (round-2 verdict §8; user directive 2026-12-01):
dev's 0008_collection_roots (revision '0008', down '0007') and the Mac's
0008_incidents.py (same revision/down-revision, different content) cannot
coexist in one versions directory. Dev's 0008 STAYS 0008 (r4 immutability);
the Mac's incidents migration is renumbered HERE, as 0015 (down 0014), and
schema-MERGED, not just renumbered. The Mac file itself is untouched (dev/
only); its disposition remains open until port time (security track).

The merged incidents table is the dev model in final form PLUS the Mac's
event_id as an OPTIONAL link (nullable FK telemetry_events.id, NOT unique,
NOT NOT NULL — dev creates operator-reported, scan-failure and
finding-linked incidents with no telemetry event; no dev code references
event_id for incidents — verified by grep over backend/app and
backend/migrations, zero hits). Status check = dev's four L1 values
(open/investigating/contained/resolved) with the check constraint kept;
created_by nullable to match the dev model. No new endpoint, no producer
changes, no privilege change: event_id is preserved data, not a new way
to create incidents.

Detection is by ACTUAL SCHEMA (SQLAlchemy inspector), never by the
alembic version number — the two 0008s share a revision number with
different schemas, so the version cannot tell the states apart:
  - no incidents table at all -> create the full merged table.
  - Mac narrow table present (event_id present, title missing: the narrow
    table has only id / event_id NOT NULL UNIQUE / status open|resolved /
    created_by NOT NULL / created_at) -> TRANSFORM in place: add the
    missing columns, relax event_id to nullable and drop its uniqueness,
    widen the status check to the four L1 values, make created_by
    nullable, preserve every row (event associations, status history).
    The table is NEVER dropped/recreated on this path.
  - dev full-model table present (title etc. present, no event_id — from
    create_all, or from the 0012+0013 chain) -> add the event_id column
    only (plus finding_id if it is somehow missing).
  - already merged (event_id + full columns) -> no-op (idempotent).

Fill values for columns the narrow table lacks (placeholders, not
invented data — the Mac rows carried no values for these fields):
kind='', severity='medium' (model default), title='', message='' (model
default), details='{}' (model default); source_id / resource_id /
finding_id / resolved_at NULL.

Downgrade reverses per path WITHOUT destroying pre-existing rows:
  - narrow-transform path -> reverse the transform (restore the narrow
    columns/constraints), preserving rows. The path is recorded in a
    marker VIEW `_0015_incidents_origin` (created only on the narrow
    path); the view is invisible to `alembic check` and to autogenerate
    (views are not reflected by default — verified on SQLite), and the
    downgrade drops it. If post-merge rows violate the narrow
    constraints (e.g. status 'investigating', NULL event_id), the
    reverse statements fail and the transaction rolls back — fail-closed,
    rows untouched.
  - created-table / added-column path (no marker view) -> if the table
    is empty, drop it; if it holds rows, drop only the event_id column
    (and finding_id is left alone: it belongs to 0013, not 0015).
    NOTE: this is a deliberate safety deviation from the letter of the
    spec for one corner — a created-by-0015 table that gained rows after
    the upgrade keeps its rows (column-only drop) instead of being
    dropped. A fully deterministic per-path flag would need a marker
    object outside the model; the view covers the narrow path (the only
    one whose reverse must restore constraints), and the row-count rule
    covers the rest without ever destroying rows.

Dialect notes: SQLite cannot drop an inline UNIQUE via batch mode (the
inspector does not even report the narrow table's column-level UNIQUE),
so the SQLite narrow transform/reverse rebuild the table explicitly
(CREATE new + INSERT SELECT + DROP + RENAME + recreate indexes). Postgres
uses plain ALTER TABLE statements. No table has an FK *to* incidents, so
DROP TABLE incidents is safe on both dialects.

Both-states note: a path-(b) database carries version '0008' from the
Mac migration but never received dev 0008's collection_roots table (the
two 0008s are different schemas), so the dev chain from version 0008
would never create it. 0015 therefore creates collection_roots if it is
missing, so both upgrade paths converge on the same head schema. This is
one-way only: the downgrade never drops it (it belongs to 0008, and
0014 needs it).

Task 7B: the downgrade must NOT silently discard non-NULL event_id
values (non-narrow path, rows present) or finding_id values (narrow
path, where the reverse transform drops the column). Before the column
is dropped it archives them in durable side tables —
``incidents_0015_archive`` (id, event_id) for event_id, and 0013's
``incidents_0013_archive`` (id, finding_id, status) for finding_id on
the narrow path — and the matching upgrade restores them (only where
the parent row still exists and the live value is still NULL) and
drops the archive once fully consumed. Associations whose parent was
deleted while at the lower version are kept in the archive with a loud
warning instead of being dropped or invented. A leftover archive from
an earlier unrestored cycle refuses the downgrade loudly.

Task 7C: the narrow reverse also drops every OTHER dev column
(kind/title/message/severity/source_id/resource_id/details/
resolved_at), and the re-transform refills them with placeholders —
the original values were gone. Before the reverse it now archives
them in a third durable side table,
``incidents_0015_narrow_archive`` (id + the nine dev columns), and
the narrow upgrade restores them after the transform instead of
leaving placeholders. The narrow columns (event_id/status/created_by/
created_at) are held by the narrow table itself and are never touched
by the restore, so legitimate changes made while at the lower
revision (status flips, new rows, deleted rows) are kept: new rows
have no archive row and keep the placeholder fills, deleted rows'
archive rows are dropped (named in an INFO line), and a row whose
source_id parent was deleted keeps its other fields with the
source_id held in the archive under a loud warning. Rows the narrow
table cannot hold at all (status outside open/resolved, NULL
event_id, NULL created_by, duplicate event_id) are refused
EXPLICITLY by a pre-check before any archive is written — the
downgrade raises RuntimeError and the transaction rolls back, data
intact. The narrow upgrade also restores finding_id from 0013's
archive: 0013's upgrade normally consumes it, but on a partial
narrow cycle (0015 -> 0014 -> 0015) it never runs, so without this
the links would stay NULL and the leftover archive would refuse the
next downgrade.
"""
from alembic import op
import sqlalchemy as sa

revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None

NEW_STATUS = "status IN ('open', 'investigating', 'contained', 'resolved')"
OLD_STATUS = "status IN ('open', 'resolved')"
SEVERITY_CHECK = "severity IN ('low', 'medium', 'high', 'critical')"

MARKER_VIEW = "_0015_incidents_origin"

# Task 7B: durable side archives for the associations this migration's
# downgrade would otherwise discard (see module docstring). Plain data
# holders by design — NO foreign keys: an archive must keep values
# whose parent row was deleted, and it must survive 0012 renaming the
# incidents table aside while the chain sits at 0011.
# FINDING_ARCHIVE is 0013's table (same name/DDL as in
# 0013_step3_pages.py — kept in sync by hand, migrations must not
# import each other); only the narrow-path downgrade writes it here,
# and 0013's upgrade is what consumes it.
EVENT_ARCHIVE = "incidents_0015_archive"
FINDING_ARCHIVE = "incidents_0013_archive"

# Task 7C: durable side archive for the dev columns the narrow
# reverse drops (see module docstring). Plain data holder by design —
# NO foreign keys: an archive must keep values whose parent row was
# deleted, and it must survive 0012 renaming the incidents table
# aside while the chain sits at 0011. finding_id is NOT duplicated
# here: it already has its own archive (0013's, written by the
# downgrade above) and its own restore (0013's upgrade, plus
# _restore_finding_archive_narrow below on the narrow upgrade path).
NARROW_ARCHIVE = "incidents_0015_narrow_archive"

# (name, column) for the merged table's indexes; the model declares the
# per-column indexes plus the created_id composite (database.py shared
# loop). event_id deliberately has NO index: the model declares none.
MERGED_INDEXES = [
    ("ix_incidents_created_id", ["created_at", "id"]),
    ("ix_incidents_source_id", ["source_id"]),
    ("ix_incidents_kind", ["kind"]),
    ("ix_incidents_status", ["status"]),
    ("ix_incidents_resource_id", ["resource_id"]),
    ("ix_incidents_created_at", ["created_at"]),
]

# Columns the merged table has that the Mac narrow table lacks, with the
# fill value used for pre-existing rows (see docstring).
NARROW_FILL = [
    ("source_id", sa.String(36), sa.ForeignKey("data_sources.id"), True, None),
    ("kind", sa.String(32), None, False, ""),
    ("severity", sa.String(20), None, False, "medium"),
    ("title", sa.String(500), None, False, ""),
    ("message", sa.Text(), None, False, ""),
    ("resource_id", sa.String(64), None, True, None),
    ("finding_id", sa.String(36),
     sa.ForeignKey("vulnerability_findings.id", name="fk_incidents_finding_id"),
     True, None),
    ("details", sa.JSON(), None, False, "{}"),
    ("resolved_at", sa.Float(), None, True, None),
]


def _columns(bind, table="incidents"):
    insp = sa.inspect(bind)
    if not insp.has_table(table):
        return None
    return {c["name"] for c in insp.get_columns(table)}


def _shape(bind):
    """One of 'absent' | 'narrow' | 'dev-full' | 'merged' (see docstring)."""
    cols = _columns(bind)
    if cols is None:
        return "absent"
    if "event_id" in cols and "title" not in cols:
        return "narrow"
    if "event_id" not in cols:
        return "dev-full"
    return "merged"


def _ensure_indexes(bind):
    existing = {i["name"] for i in sa.inspect(bind).get_indexes("incidents")}
    for name, columns in MERGED_INDEXES:
        if name not in existing:
            op.create_index(name, "incidents", columns)


def _create_merged_table():
    op.create_table(
        "incidents",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("source_id", sa.String(36), sa.ForeignKey("data_sources.id"), nullable=True),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False, server_default="medium"),
        sa.Column("status", sa.String(20), nullable=False, server_default="open"),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("finding_id", sa.String(36),
                  sa.ForeignKey("vulnerability_findings.id", name="fk_incidents_finding_id"),
                  nullable=True),
        sa.Column("details", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.Column("resolved_at", sa.Float(), nullable=True),
        sa.Column("event_id", sa.String(36),
                  sa.ForeignKey("telemetry_events.id",
                                name="fk_incidents_event_id"),
                  nullable=True),
        sa.CheckConstraint(NEW_STATUS, name="ck_incident_status"),
        sa.CheckConstraint(SEVERITY_CHECK, name="ck_incident_severity"),
    )
    _ensure_indexes(op.get_bind())


def _add_column_if_missing(bind, name, type_, fk=None, nullable=True,
                            server_default=None):
    if name in (_columns(bind) or set()):
        return
    args = [name, type_]
    if fk is not None:
        args.append(fk)
    kwargs = {"nullable": nullable}
    if server_default is not None:
        kwargs["server_default"] = server_default
    column = sa.Column(*args, **kwargs)
    if bind.dialect.name == "postgresql":
        op.add_column("incidents", column)
    else:
        # SQLite cannot ADD COLUMN with a foreign key outside batch mode
        # (NotImplementedError from the dialect); batch recreates the
        # table, preserving rows.
        with op.batch_alter_table("incidents", recreate="always") as batch:
            batch.add_column(column)


def _reconcile_checks_pg(bind):
    """Postgres: status check -> 4 L1 values, severity check present."""
    insp = sa.inspect(bind)
    checks = {c["name"]: c["sqltext"] for c in insp.get_check_constraints("incidents")}
    if checks.get("ck_incident_status") != NEW_STATUS:
        if "ck_incident_status" in checks:
            op.drop_constraint("ck_incident_status", "incidents", type_="check")
        op.create_check_constraint("ck_incident_status", "incidents", NEW_STATUS)
    if "ck_incident_severity" not in checks:
        op.create_check_constraint("ck_incident_severity", "incidents", SEVERITY_CHECK)


def _event_unique_name(bind):
    for uc in sa.inspect(bind).get_unique_constraints("incidents"):
        if uc.get("column_names") == ["event_id"]:
            return uc.get("name")
    return None


def _transform_narrow_pg(bind):
    # Add the missing columns (server_default fills pre-existing rows;
    # autogenerate ignores server_default, as 0012 already relies on).
    for name, type_, fk, nullable, fill in NARROW_FILL:
        _add_column_if_missing(bind, name, type_, fk, nullable, fill)
    op.alter_column("incidents", "event_id", nullable=True)
    op.alter_column("incidents", "created_by", nullable=True)
    # The narrow table declares status VARCHAR(16); the dev model uses
    # String(20). Widen it so the merged table matches the model
    # (compare_type would otherwise flag modify_type at head).
    op.alter_column("incidents", "status", type_=sa.String(20))
    unique_name = _event_unique_name(bind)
    if unique_name:
        op.drop_constraint(unique_name, "incidents", type_="unique")
    _reconcile_checks_pg(bind)
    _ensure_indexes(bind)


_MERGED_DDL = """CREATE TABLE incidents_merged (
    id VARCHAR(36) NOT NULL,
    source_id VARCHAR(36),
    kind VARCHAR(32) NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'medium',
    status VARCHAR(20) NOT NULL DEFAULT 'open',
    title VARCHAR(500) NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    resource_id VARCHAR(64),
    finding_id VARCHAR(36),
    details JSON NOT NULL DEFAULT '{}',
    created_by VARCHAR(36),
    created_at FLOAT NOT NULL,
    resolved_at FLOAT,
    event_id VARCHAR(36),
    PRIMARY KEY (id),
    FOREIGN KEY (source_id) REFERENCES data_sources (id),
    CONSTRAINT fk_incidents_finding_id FOREIGN KEY (finding_id) REFERENCES vulnerability_findings (id),
    FOREIGN KEY (created_by) REFERENCES users (id),
    CONSTRAINT fk_incidents_event_id FOREIGN KEY (event_id) REFERENCES telemetry_events (id),
    CONSTRAINT ck_incident_status CHECK (status IN ('open', 'investigating', 'contained', 'resolved')),
    CONSTRAINT ck_incident_severity CHECK (severity IN ('low', 'medium', 'high', 'critical'))
)"""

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


def _transform_narrow_sqlite(bind):
    # SQLite cannot drop the inline UNIQUE via batch mode (the inspector
    # does not report it), so rebuild explicitly. The INSERT maps the
    # narrow columns and fills the new ones (see NARROW_FILL).
    cols = _columns(bind) or set()
    finding = "finding_id" if "finding_id" in cols else "NULL"
    op.execute("DROP TABLE IF EXISTS incidents_merged")
    op.execute(_MERGED_DDL)
    op.execute(sa.text(
        "INSERT INTO incidents_merged (id, source_id, kind, severity, status,"
        " title, message, resource_id, finding_id, details, created_by,"
        " created_at, resolved_at, event_id)"
        " SELECT id, NULL, '', 'medium', status, '', '', NULL, " + finding +
        ", '{}', created_by, created_at, NULL, event_id FROM incidents"))
    op.execute("DROP TABLE incidents")
    op.execute("ALTER TABLE incidents_merged RENAME TO incidents")
    _ensure_indexes(bind)


def _marker_present(bind):
    try:
        return MARKER_VIEW in sa.inspect(bind).get_view_names()
    except Exception:
        return False


def _create_marker():
    op.execute(
        "CREATE VIEW %s AS SELECT 'narrow-transform' AS path,"
        " '0015' AS revision" % MARKER_VIEW)


def _drop_marker():
    op.execute("DROP VIEW IF EXISTS %s" % MARKER_VIEW)


def _write_event_archive(bind):
    """Task 7B: archive non-NULL event_id values BEFORE the downgrade
    drops the column. Refuses loudly if the archive already exists
    (leftover unrestored associations from an earlier cycle — see
    0013's _write_finding_archive). Created only when at least one row
    qualifies, so a downgrade with nothing to preserve leaves no stray
    table behind."""
    insp = sa.inspect(bind)
    if insp.has_table(EVENT_ARCHIVE):
        raise RuntimeError(
            "Task 7B: refusing downgrade: %s already exists with unrestored "
            "incident event links from an earlier downgrade/re-upgrade "
            "cycle (the parent telemetry_events rows were deleted while "
            "at the lower version, e.g. by a source deletion). Inspect the "
            "table, resolve the listed incidents by hand, then drop the "
            "table and retry." % EVENT_ARCHIVE)
    n = bind.execute(sa.text(
        "SELECT COUNT(*) FROM incidents WHERE event_id IS NOT NULL")).scalar_one()
    if n == 0:
        return
    op.create_table(
        EVENT_ARCHIVE,
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("event_id", sa.String(36), nullable=False))
    bind.execute(sa.text(
        "INSERT INTO incidents_0015_archive (id, event_id)"
        " SELECT id, event_id FROM incidents WHERE event_id IS NOT NULL"))


def _restore_event_archive(bind):
    """Task 7B: restore archived event_id values after the upgrade
    re-added the column. Only where the parent telemetry event still
    exists and the live value is still NULL — never invent a parent,
    never overwrite live data. Rows that cannot be restored stay in
    the archive with a loud warning; the table is dropped only once
    fully consumed."""
    insp = sa.inspect(bind)
    if not insp.has_table(EVENT_ARCHIVE):
        return
    if not insp.has_table("incidents"):
        return
    bind.execute(sa.text(
        "UPDATE incidents SET event_id = a.event_id"
        " FROM incidents_0015_archive a"
        " WHERE incidents.id = a.id AND a.event_id IS NOT NULL"
        " AND incidents.event_id IS NULL"
        " AND EXISTS (SELECT 1 FROM telemetry_events e"
        " WHERE e.id = a.event_id)"))
    # Drop fully consumed rows from the archive (live event_id now
    # equals the archived value). What remains is unrestorable.
    # (No alias on the DELETE target: SQLite rejects one.)
    bind.execute(sa.text(
        "DELETE FROM incidents_0015_archive"
        " WHERE EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = incidents_0015_archive.id"
        " AND i.event_id = incidents_0015_archive.event_id)"))
    left = bind.execute(sa.text(
        "SELECT a.id, a.event_id FROM incidents_0015_archive a"
        " WHERE NOT EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = a.id AND i.event_id = a.event_id)")).fetchall()
    if left:
        print("WARNING (Task 7B): %d incident event link(s) could not be "
              "restored because the parent telemetry_events row no longer "
              "exists (deleted while at the lower version); the values are "
              "preserved in %s and the table is left in place — resolve by "
              "hand (re-create the parent event, set incidents.event_id, "
              "then drop the table): %s"
              % (len(left), EVENT_ARCHIVE, [(r[0], r[1]) for r in left]))
        return
    op.drop_table(EVENT_ARCHIVE)


def _write_finding_archive_0013(bind):
    """Task 7B (narrow path only): archive non-NULL finding_id values
    into 0013's side table BEFORE the reverse transform drops the
    column. Same DDL / refuse semantics as 0013's _write_finding_archive
    (status is carried for uniformity — narrow rows can only be
    open/resolved, so the restore is a no-op for status here). 0013's
    downgrade skips the archive entirely when the finding_id column is
    absent, so this write is never clobbered or refused downstream in
    the same chain; 0013's upgrade consumes it."""
    insp = sa.inspect(bind)
    if insp.has_table(FINDING_ARCHIVE):
        raise RuntimeError(
            "Task 7B: refusing downgrade: %s already exists with unrestored "
            "incident finding links from an earlier downgrade/re-upgrade "
            "cycle. Inspect the table, resolve the listed incidents by "
            "hand, then drop the table and retry." % FINDING_ARCHIVE)
    n = bind.execute(sa.text(
        "SELECT COUNT(*) FROM incidents WHERE finding_id IS NOT NULL")).scalar_one()
    if n == 0:
        return
    op.create_table(
        FINDING_ARCHIVE,
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("finding_id", sa.String(36), nullable=True),
        sa.Column("status", sa.String(20), nullable=True))
    bind.execute(sa.text(
        "INSERT INTO incidents_0013_archive (id, finding_id, status)"
        " SELECT id, finding_id, status FROM incidents"
        " WHERE finding_id IS NOT NULL"))


def _check_narrow_reversible(bind):
    """Task 7C: refuse the narrow reverse EXPLICITLY when a row cannot
    be represented in the narrow table — before any archive is written,
    so a refused downgrade leaves no partial state. The reverse itself
    would also fail (fail-closed, transaction rolls back), but with a
    raw constraint error naming nothing; this names the rows and the
    reason. Statuses outside open/resolved, NULL event_id, NULL
    created_by, and duplicate event_id values (the narrow table
    requires event_id UNIQUE, the merged table does not) are all
    refused the same way: the narrow schema cannot hold them, and
    remapping would silently lose data."""
    bad = bind.execute(sa.text(
        "SELECT id, status, event_id, created_by FROM incidents"
        " WHERE status NOT IN ('open', 'resolved')"
        " OR event_id IS NULL OR created_by IS NULL")).fetchall()
    if bad:
        raise RuntimeError(
            "Task 7C: refusing downgrade: %d incident(s) cannot be "
            "represented in the narrow incidents table (status outside "
            "open/resolved, NULL event_id, or NULL created_by) — the "
            "narrow schema cannot hold them, and remapping would silently "
            "lose data. Resolve them first (resolve the incident, link a "
            "telemetry event, or set a created_by), then retry: "
            "[(id, status, event_id, created_by)] = %s"
            % (len(bad), [(r[0], r[1], r[2], r[3]) for r in bad]))
    dups = bind.execute(sa.text(
        "SELECT event_id FROM incidents WHERE event_id IS NOT NULL"
        " GROUP BY event_id HAVING COUNT(*) > 1")).fetchall()
    if dups:
        raise RuntimeError(
            "Task 7C: refusing downgrade: %d event_id value(s) are shared "
            "by more than one incident — the narrow table requires "
            "event_id UNIQUE, and the reverse would fail. Give each "
            "incident its own telemetry event first, then retry: %s"
            % (len(dups), [r[0] for r in dups]))


def _write_narrow_archive(bind):
    """Task 7C: archive every dev-column value the narrow reverse
    would drop, BEFORE the reverse runs. All rows are archived
    (uniformly — a Mac-origin row's placeholders round-trip unchanged,
    a post-merge row's real values round-trip exactly), so the restore
    never has to guess which rows had values. Refuses loudly if the
    archive already exists (leftover unrestored fields from an
    earlier cycle — same pattern as the Task 7B archives). Created
    only when the table is non-empty, so a downgrade with nothing to
    preserve leaves no stray table behind."""
    insp = sa.inspect(bind)
    if insp.has_table(NARROW_ARCHIVE):
        raise RuntimeError(
            "Task 7C: refusing downgrade: %s already exists with unrestored "
            "incident field values from an earlier downgrade/re-upgrade "
            "cycle (a data_sources row was deleted while at the lower "
            "version). Inspect the table, resolve the listed incidents by "
            "hand, then drop the table and retry." % NARROW_ARCHIVE)
    n = bind.execute(sa.text(
        "SELECT COUNT(*) FROM incidents")).scalar_one()
    if n == 0:
        return
    op.create_table(
        NARROW_ARCHIVE,
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("source_id", sa.String(36), nullable=True),
        sa.Column("kind", sa.String(32), nullable=True),
        sa.Column("severity", sa.String(20), nullable=True),
        sa.Column("title", sa.String(500), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("details", sa.JSON(), nullable=True),
        sa.Column("resolved_at", sa.Float(), nullable=True))
    bind.execute(sa.text(
        "INSERT INTO incidents_0015_narrow_archive (id, source_id, kind,"
        " severity, title, message, resource_id, details, resolved_at)"
        " SELECT id, source_id, kind, severity, title, message,"
        " resource_id, details, resolved_at FROM incidents"))


def _restore_narrow_archive(bind):
    """Task 7C: restore the archived dev-column values after the
    narrow transform re-added the columns (with placeholder fills).
    The narrow columns (event_id/status/created_by/created_at) are
    never touched — the transform already carried them across, so a
    status flipped, a row created, or a row deleted while at the
    lower revision is kept exactly as the lower revision left it.
    The seven non-FK dev columns are restored for every surviving
    row: no legitimate lower-revision change can exist for them (the
    columns did not exist at the narrow revision). source_id is
    restored only where the parent data source still exists (or the
    archived value is NULL) — never invent a parent, never violate
    the FK. Archive rows for incidents deleted while down are
    dropped (named in the INFO line — their dev fields have no live
    row to restore into). Rows whose source parent is gone stay in
    the archive with a loud warning; the table is dropped only once
    fully consumed."""
    insp = sa.inspect(bind)
    if not insp.has_table(NARROW_ARCHIVE):
        return
    if not insp.has_table("incidents"):
        return
    bind.execute(sa.text(
        "UPDATE incidents SET kind = a.kind, severity = a.severity,"
        " title = a.title, message = a.message,"
        " resource_id = a.resource_id, details = a.details,"
        " resolved_at = a.resolved_at"
        " FROM incidents_0015_narrow_archive a"
        " WHERE incidents.id = a.id"))
    bind.execute(sa.text(
        "UPDATE incidents SET source_id = a.source_id"
        " FROM incidents_0015_narrow_archive a"
        " WHERE incidents.id = a.id"
        " AND (a.source_id IS NULL"
        " OR EXISTS (SELECT 1 FROM data_sources d"
        " WHERE d.id = a.source_id))"))
    gone = bind.execute(sa.text(
        "SELECT a.id FROM incidents_0015_narrow_archive a"
        " WHERE NOT EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = a.id)")).fetchall()
    if gone:
        print("INFO (Task 7C): dropping %d narrow-archive row(s) for "
              "incidents deleted while at the lower revision (their dev "
              "fields have no live row to restore into): %s"
              % (len(gone), [r[0] for r in gone]))
    # Drop fully consumed rows: incident gone (above), or incident
    # exists and source_id now matches the archived value (or both
    # NULL). What remains is unrestorable by construction.
    # (No alias on the DELETE target: SQLite rejects one.)
    bind.execute(sa.text(
        "DELETE FROM incidents_0015_narrow_archive"
        " WHERE NOT EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = incidents_0015_narrow_archive.id)"
        " OR EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = incidents_0015_narrow_archive.id"
        " AND (i.source_id = incidents_0015_narrow_archive.source_id"
        " OR (i.source_id IS NULL"
        " AND incidents_0015_narrow_archive.source_id IS NULL)))"))
    left = bind.execute(sa.text(
        "SELECT a.id, a.source_id FROM incidents_0015_narrow_archive a"
        " WHERE EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = a.id)")).fetchall()
    if left:
        print("WARNING (Task 7C): %d incident(s) could not have their "
              "source_id restored because the parent data_sources row no "
              "longer exists (deleted while at the lower version); the "
              "other dev fields were restored, and the values are "
              "preserved in %s — resolve by hand (re-create the data "
              "source, set incidents.source_id, then drop the table): %s"
              % (len(left), NARROW_ARCHIVE, [(r[0], r[1]) for r in left]))
        return
    op.drop_table(NARROW_ARCHIVE)


def _restore_finding_archive_narrow(bind):
    """Task 7C: restore archived finding_id values on the narrow
    upgrade path. 0013's upgrade normally consumes 0013's side
    archive, but on a partial narrow cycle (0015 -> 0014 -> 0015) it
    never runs, so without this the finding links would stay NULL
    and the leftover archive would refuse the next downgrade.
    Mirrors 0013's _restore_finding_archive for finding_id only: the
    narrow path cannot hold a 'contained' status (the pre-check
    refuses such rows before the archive is written), so there is no
    status to restore here. Only where the parent finding still
    exists and the live value is still NULL — never invent a parent,
    never overwrite live data. Rows that cannot be restored stay in
    the archive with a loud warning; the table is dropped only once
    fully consumed."""
    insp = sa.inspect(bind)
    if not insp.has_table(FINDING_ARCHIVE):
        return
    if not insp.has_table("incidents"):
        return
    bind.execute(sa.text(
        "UPDATE incidents SET finding_id = a.finding_id"
        " FROM incidents_0013_archive a"
        " WHERE incidents.id = a.id AND a.finding_id IS NOT NULL"
        " AND incidents.finding_id IS NULL"
        " AND EXISTS (SELECT 1 FROM vulnerability_findings f"
        " WHERE f.id = a.finding_id)"))
    # Drop fully consumed rows from the archive: finding_id NULL or
    # finding_id now restored in the live table. What remains is
    # unrestorable by construction. (No alias on the DELETE target:
    # SQLite rejects one.)
    bind.execute(sa.text(
        "DELETE FROM incidents_0013_archive"
        " WHERE finding_id IS NULL"
        " OR EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = incidents_0013_archive.id"
        " AND i.finding_id = incidents_0013_archive.finding_id)"))
    left = bind.execute(sa.text(
        "SELECT a.id, a.finding_id FROM incidents_0013_archive a"
        " WHERE a.finding_id IS NOT NULL"
        " AND NOT EXISTS (SELECT 1 FROM incidents i"
        " WHERE i.id = a.id AND i.finding_id = a.finding_id)")).fetchall()
    if left:
        print("WARNING (Task 7C): %d incident finding link(s) could not be "
              "restored because the parent vulnerability_finding row no "
              "longer exists (deleted while at the lower version); the "
              "values are preserved in %s and the table is left in place — "
              "resolve by hand (re-create the parent finding, set "
              "incidents.finding_id, then drop the table): %s"
              % (len(left), FINDING_ARCHIVE, [(r[0], r[1]) for r in left]))
        return
    op.drop_table(FINDING_ARCHIVE)


def _ensure_collection_roots(bind):
    """Path (b): a database that applied the Mac's 0008_incidents carries
    version '0008' but never received dev 0008's collection_roots table.
    Create it (exactly 0008's DDL) if missing, so both upgrade paths
    converge on the same head schema. One-way: the downgrade never drops
    it — it belongs to 0008, and 0014 needs it."""
    insp = sa.inspect(bind)
    if insp.has_table("collection_roots"):
        return
    op.create_table(
        "collection_roots",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("path", sa.String(4096), nullable=False),
        sa.Column("created_by", sa.String(36), sa.ForeignKey("users.id"),
                  nullable=False),
        sa.Column("created_at", sa.Float(), nullable=False))
    op.create_index("ix_collection_roots_created_at", "collection_roots",
                    ["created_at"])
    op.create_index("ix_collection_roots_created_id", "collection_roots",
                    ["created_at", "id"])


def upgrade():
    bind = op.get_bind()
    shape = _shape(bind)
    if shape == "absent":
        _create_merged_table()
    elif shape == "dev-full":
        _add_column_if_missing(
            bind, "event_id", sa.String(36),
            sa.ForeignKey("telemetry_events.id",
                          name="fk_incidents_event_id"), nullable=True)
        _add_column_if_missing(
            bind, "finding_id", sa.String(36),
            sa.ForeignKey("vulnerability_findings.id",
                          name="fk_incidents_finding_id"), nullable=True)
        _ensure_indexes(bind)
        # Task 7B: restore archived event_id values (no-op when no
        # downgrade wrote the archive).
        _restore_event_archive(bind)
    elif shape == "narrow":
        if bind.dialect.name == "postgresql":
            _transform_narrow_pg(bind)
        else:
            _transform_narrow_sqlite(bind)
        # Task 7C: restore archived finding links (no-op on a full
        # cycle — 0013's upgrade already consumed the archive) and
        # archived dev fields, instead of leaving the transform's
        # placeholder fills.
        _restore_finding_archive_narrow(bind)
        _restore_narrow_archive(bind)
        _create_marker()
    else:  # already merged: idempotent no-op
        pass
    _ensure_collection_roots(bind)


def _reverse_narrow_pg(bind):
    # Drop the columns 0015 added (the severity check goes with its
    # column), then restore the narrow constraints. Any post-merge row
    # violating them (NULL event_id, status outside open/resolved, NULL
    # created_by) fails here and the transaction rolls back: fail-closed.
    for name, _type, _fk, _nullable, _fill in NARROW_FILL:
        op.drop_column("incidents", name)
    op.execute(sa.text(
        "ALTER TABLE incidents ADD CONSTRAINT uq_incidents_event_id"
        " UNIQUE (event_id)"))
    op.alter_column("incidents", "event_id", nullable=False)
    op.alter_column("incidents", "created_by", nullable=False)
    # Restore the narrow VARCHAR(16) for status (the transform widened
    # it to the model's String(20)).
    op.alter_column("incidents", "status", type_=sa.String(16))
    op.drop_constraint("ck_incident_status", "incidents", type_="check")
    op.create_check_constraint("ck_incident_status", "incidents", OLD_STATUS)
    _drop_marker()


def _reverse_narrow_sqlite(bind):
    op.execute("DROP TABLE IF EXISTS incidents_narrow")
    op.execute(_NARROW_DDL)
    op.execute(sa.text(
        "INSERT INTO incidents_narrow (id, event_id, status, created_by,"
        " created_at) SELECT id, event_id, status, created_by, created_at"
        " FROM incidents"))
    op.execute("DROP TABLE incidents")
    op.execute("ALTER TABLE incidents_narrow RENAME TO incidents")
    op.create_index("ix_incidents_created_id", "incidents", ["created_at", "id"])
    _drop_marker()


def downgrade():
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("incidents"):
        _drop_marker()
        return
    if _marker_present(bind):
        # Narrow-transform path: reverse the transform, preserving rows.
        # Task 7C: refuse explicitly when a row cannot be represented
        # in the narrow table — before writing any archive, so a
        # refused downgrade leaves no partial state.
        _check_narrow_reversible(bind)
        # Task 7B: archive non-NULL finding_id values into 0013's side
        # table FIRST — the reverse drops the column outright.
        _write_finding_archive_0013(bind)
        # Task 7C: archive every dev-column value the reverse transform
        # would drop, before the reverse runs.
        _write_narrow_archive(bind)
        if bind.dialect.name == "postgresql":
            _reverse_narrow_pg(bind)
        else:
            _reverse_narrow_sqlite(bind)
        return
    cols = _columns(bind) or set()
    if "event_id" not in cols:
        return  # 0015 added nothing on this database
    # Task 7B: archive non-NULL event_id values BEFORE the column drop
    # below (refuses loudly on a leftover archive).
    _write_event_archive(bind)
    count = bind.execute(
        sa.text("SELECT COUNT(*) FROM incidents")).scalar_one()
    if count == 0:
        op.drop_table("incidents")
    else:
        # Preserve rows: drop only the column 0015 added. (See the
        # docstring note on the created-table-with-rows corner.)
        if bind.dialect.name == "postgresql":
            op.drop_column("incidents", "event_id")
        else:
            with op.batch_alter_table("incidents", recreate="always") as batch:
                batch.drop_column("event_id")
