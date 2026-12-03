"""0017: widen telemetry_events.resource_id to 2048 characters (Task R03).

The ``cloud_import`` adapter stores the full inventory file path as
``telemetry_events.resource_id`` (``adapters.py`` ``_cloud_import``),
and eight more ``_telemetry`` call sites pass a filesystem path or
root the same way (local-dir scan, git, SQLite DB, Postgres DB, log
scan, release artifact, backup, SBOM import). The column was
``VARCHAR(64)``, so a collection run whose path exceeded 64
characters failed on PostgreSQL with ``StringDataRightTruncation:
value too long for type character varying(64)`` — reproduced live
pre-fix (113-char path, run failed, 0 telemetry rows), while SQLite
does not enforce the length and passed. The trigger is pytest
tmp_path nesting (~100-200 chars); real collection roots are tens
of chars, and there is no PATH_MAX in limits.py/boundaries.py.

The fix is column-level, not per-adapter: widen the column to
``String(2048)`` so the exact path is preserved — recoverable, still
filterable by the ``main.py`` ``resource_id ==`` filter, and with
zero identity collisions (two long paths sharing a prefix stay
distinct). 2048 matches the codebase's existing convention
(``SbomScan.target``, ``CollectedResource.external_id``) and keeps
the existing btree index usable (2048 ASCII chars < PostgreSQL's
~2712-byte index-tuple limit). Silent truncation is ruled out: it
would collapse distinct paths into one stored identity, exactly the
collisions the brief forbids. Hashing the path would break recovery
and the exact-match filter.

No backfill: the ALTER only widens the type; existing rows are
untouched and their stored values are unchanged. The downgrade is
fail-closed (7B/7C pattern): it refuses loudly if any stored
``resource_id`` exceeds 64 characters, and only then alters back to
``String(64)`` — never truncate on downgrade. Both dialects:
PostgreSQL uses ``alter_column``; SQLite cannot ALTER a column type
outside batch mode, so it recreates the table once, as 0013 does.
"""
from alembic import op
import sqlalchemy as sa

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name == 'postgresql':
        op.alter_column('telemetry_events', 'resource_id',
                        type_=sa.String(2048),
                        existing_type=sa.String(64), existing_nullable=True)
    else:
        with op.batch_alter_table('telemetry_events', recreate='always') as batch:
            batch.alter_column('resource_id', type_=sa.String(2048),
                               existing_type=sa.String(64), existing_nullable=True)


def downgrade():
    bind = op.get_bind()
    n = bind.execute(sa.text(
        "SELECT COUNT(*) FROM telemetry_events"
        " WHERE resource_id IS NOT NULL AND LENGTH(resource_id) > 64")).scalar_one()
    if n:
        raise RuntimeError(
            "Task R03: refusing downgrade: %d telemetry_events row(s) store a "
            "resource_id longer than 64 characters, which String(64) cannot hold. "
            "Shorten or remove those rows first; this migration never truncates "
            "stored values." % n)
    if bind.dialect.name == 'postgresql':
        op.alter_column('telemetry_events', 'resource_id',
                        type_=sa.String(64),
                        existing_type=sa.String(2048), existing_nullable=True)
    else:
        with op.batch_alter_table('telemetry_events', recreate='always') as batch:
            batch.alter_column('resource_id', type_=sa.String(64),
                               existing_type=sa.String(2048), existing_nullable=True)
