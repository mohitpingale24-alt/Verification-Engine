"""0021: job-retry linkage columns on the jobs table.

Renumbered from provisional 0018 (down 0017) to 0021 (down 0020) at
merge, M02 (see acceptance/m01-migration-conflict-inventory.md).

Adds three columns to ``jobs`` (the ORM side lives in
``backend/app/gaps_retry.py``, which ``database.py`` does not define):
- ``retried_from_job_id``: nullable self-FK to ``jobs.id`` — the
  original job a retry re-runs. NULL for original jobs.
- ``retry_count``: how many retries were created from this job
  (default 0). Only this counter is ever written on an original row.
- ``retry_depth``: 0 for an original job, +1 per retry in its chain
  (capped at 3 by the retry endpoint).

The upgrade is idempotent (each column/index is added only if
missing). SQLite cannot ADD COLUMN with a foreign key outside batch
mode, so the self-FK column is added via batch mode on SQLite and
plain ALTER on Postgres. The downgrade drops the three columns (and
the index) if present; it destroys no rows — a retry row simply loses
its linkage columns, and its ``retried_from`` history survives in the
``job.retried`` audit rows.
"""
from alembic import op
import sqlalchemy as sa

revision = '0021'
down_revision = '0020'
branch_labels = None
depends_on = None

_COLUMNS = [
    ("retried_from_job_id",
     lambda: sa.Column("retried_from_job_id", sa.String(36),
                       sa.ForeignKey("jobs.id",
                                     name="fk_jobs_retried_from_job_id"),
                       nullable=True)),
    ("retry_count",
     lambda: sa.Column("retry_count", sa.Integer(), nullable=False,
                       server_default="0")),
    ("retry_depth",
     lambda: sa.Column("retry_depth", sa.Integer(), nullable=False,
                       server_default="0")),
]


def _columns(bind):
    return {c["name"] for c in sa.inspect(bind).get_columns("jobs")}


def upgrade():
    bind = op.get_bind()
    existing = _columns(bind)
    missing = [name for name, _ in _COLUMNS if name not in existing]
    if missing:
        if bind.dialect.name == "postgresql":
            for name, make in _COLUMNS:
                if name in missing:
                    op.add_column("jobs", make())
        else:
            # SQLite batch mode recreates the table, preserving rows;
            # required for the self-referential foreign key.
            with op.batch_alter_table("jobs", recreate="always") as batch:
                for name, make in _COLUMNS:
                    if name in missing:
                        batch.add_column(make())
    indexes = {i["name"] for i in sa.inspect(bind).get_indexes("jobs")}
    if "ix_jobs_retried_from_job_id" not in indexes:
        op.create_index("ix_jobs_retried_from_job_id", "jobs",
                        ["retried_from_job_id"])


def downgrade():
    bind = op.get_bind()
    existing = _columns(bind)
    indexes = {i["name"] for i in sa.inspect(bind).get_indexes("jobs")}
    if "ix_jobs_retried_from_job_id" in indexes:
        op.drop_index("ix_jobs_retried_from_job_id", table_name="jobs")
    present = [name for name, _ in _COLUMNS if name in existing]
    if not present:
        return
    if bind.dialect.name == "postgresql":
        for name in present:
            op.drop_column("jobs", name)
    else:
        with op.batch_alter_table("jobs", recreate="always") as batch:
            for name in present:
                batch.drop_column(name)
