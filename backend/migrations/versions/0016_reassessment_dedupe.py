"""0016: database-level reassessment deduplication (Task 5B).

Task 5 fixed the NF1 silent skip, the audit misrecord and the
concurrent duplicate WITHIN one process (threading.RLock around the
dedup SELECT + INSERT). The lock is process-local: two independent
worker processes racing the same refresh both SELECT-missed and both
INSERTed — reproduced live, 2 reassessment jobs for one analysis in
3/3 direct-race rounds and 2/3 full-refresh rounds, with the analysis
recorded as queued in BOTH audit rows.

This migration adds the durable arbitrator: a nullable ``dedupe_key``
on ``jobs`` (``reassessment:<analysis_id>:<advisory_id>:<version>``,
set only on reassessment jobs) plus a PARTIAL unique index on it,
``WHERE status IN ('queued', 'running', 'succeeded')``. The partial
clause is the point — it matches the existing SELECT-based dedup
exactly: a succeeded job still blocks a re-queue of the same triple,
while a failed/cancelled job stops blocking, so a retry after a worker
failure keeps working. ``queue_reassessment`` catches the
IntegrityError the index raises for the loser, rolls back, looks the
triple up and returns the winner's id (created=False); if the lookup
finds nothing it re-raises rather than misclassifying.

No backfill: pre-migration reassessment rows keep NULL keys and are
still covered by the SELECT-based pre-check in _propagate (which
compares params, not the key); the constraint arbitrates only new
inserts. No data is deleted or rewritten; historical assessments and
job rows are untouched. Both dialects: the index is created with the
dialect where-clauses (SQLite >= 3.8 and PostgreSQL both support
partial indexes); the downgrade drops the index, then the column.
"""
from alembic import op
import sqlalchemy as sa

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None

# Must match backend/app/database.py (Job dedupe index) exactly —
# autogenerate compares the model's index against the migrated schema.
DEDUPE_WHERE = "status IN ('queued', 'running', 'succeeded')"


def upgrade():
    op.add_column('jobs', sa.Column('dedupe_key', sa.String(500), nullable=True))
    op.create_index('uq_jobs_reassessment_dedupe', 'jobs', ['dedupe_key'],
                    unique=True,
                    sqlite_where=sa.text(DEDUPE_WHERE),
                    postgresql_where=sa.text(DEDUPE_WHERE))


def downgrade():
    op.drop_index('uq_jobs_reassessment_dedupe', table_name='jobs')
    op.drop_column('jobs', 'dedupe_key')
