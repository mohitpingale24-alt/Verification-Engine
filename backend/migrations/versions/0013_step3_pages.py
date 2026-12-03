"""Step 3: operator-action tables for the five new pages.

- ``vulnerability_finding_reviews``: one persisted review per finding
  (Vulnerabilities page "mark reviewed" action + audit event).
- ``recovery_selections``: operator-chosen recovery alternatives from
  analysis plans or lab selection pairs (Recovery Selection page).
  ``status`` is ``selected`` until an owner explicitly approves it;
  approval is a separate action and is never set by the solver.
- ``incidents.finding_id``: nullable link from an incident to the
  vulnerability finding it investigates (Vulnerabilities page
  "link to incident" creates the Incident row with this set).
- ``incidents`` status check: ``contained`` joins the allowed statuses
  (open / investigating / contained / resolved) so the Incidents page
  can record the full investigation lifecycle.

No backfill: all new tables start empty; existing incidents keep
``finding_id`` NULL. Downgrade drops the two tables, the column, and
restores the previous status check.

Task 7B: the downgrade must NOT silently discard non-NULL
``finding_id`` values or the pre-remap ``'contained'`` status. Before
the column is dropped it archives them in the durable side table
``incidents_0013_archive`` (id, finding_id, status); the upgrade
restores them (finding_id only where the parent finding still exists
and the live value is still NULL) and drops the archive once fully
consumed. Associations whose parent finding was deleted while at the
lower version are kept in the archive with a loud warning instead of
being dropped or invented. A leftover archive from an earlier
unrestored cycle refuses the downgrade loudly.
"""
from alembic import op
import sqlalchemy as sa

revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None

NEW_STATUS = "status IN ('open', 'investigating', 'contained', 'resolved')"
OLD_STATUS = "status IN ('open', 'investigating', 'resolved')"

# Task 7B: durable side archive for the values this migration's
# downgrade would otherwise discard (see module docstring). Plain data
# holder by design — NO foreign keys: the archive must keep values
# whose parent finding was deleted, and it must survive 0012 renaming
# the incidents table aside while the chain sits at 0011. The same
# table name/DDL is used by 0015's narrow-path downgrade, which writes
# finding_id values into it before reversing the narrow transform;
# 0013's downgrade never touches it when the finding_id column is
# absent (narrow table), so a 0015-written archive is never clobbered.
FINDING_ARCHIVE = "incidents_0013_archive"


def _write_finding_archive(bind):
    """Task 7B: archive non-NULL finding_id values and pre-remap
    'contained' statuses BEFORE the downgrade remaps/drops them.

    Refuses loudly (no write, transaction rolls back) if the archive
    already exists: that means an earlier cycle left unrestored
    associations behind (parent finding deleted while at the lower
    version), and overwriting the table would silently discard them.
    The table is created only when at least one row qualifies, so a
    downgrade with nothing to preserve leaves no stray table behind.
    """
    insp = sa.inspect(bind)
    if insp.has_table(FINDING_ARCHIVE):
        raise RuntimeError(
            "Task 7B: refusing downgrade: %s already exists with unrestored "
            "incident finding links from an earlier downgrade/re-upgrade "
            "cycle (the parent vulnerability_finding rows were deleted "
            "while at the lower version, e.g. by a source deletion or a "
            "rescan). Inspect the table, resolve the listed incidents by "
            "hand, then drop the table and retry." % FINDING_ARCHIVE)
    n = bind.execute(sa.text(
        "SELECT COUNT(*) FROM incidents"
        " WHERE finding_id IS NOT NULL OR status = 'contained'")).scalar_one()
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
        " WHERE finding_id IS NOT NULL OR status = 'contained'"))


def _restore_finding_archive(bind):
    """Task 7B: restore the archived values after the upgrade re-added
    the finding_id column and widened the status check.

    Status is restored precisely: only rows the downgrade remapped
    (archived 'contained', live 'investigating') get their original
    status back, so a status changed deliberately while at the lower
    version is never clobbered. finding_id is restored only where the
    parent finding still exists and the live value is still NULL —
    never invent a parent, never overwrite live data. Rows that cannot
    be restored (parent finding deleted while at the lower version)
    stay in the archive with a loud warning, and the table is left in
    place; it is dropped only once fully consumed.
    """
    insp = sa.inspect(bind)
    if not insp.has_table(FINDING_ARCHIVE):
        return
    if not insp.has_table("incidents"):
        return
    bind.execute(sa.text(
        "UPDATE incidents SET status = a.status"
        " FROM incidents_0013_archive a"
        " WHERE incidents.id = a.id"
        " AND a.status = 'contained' AND incidents.status = 'investigating'"))
    bind.execute(sa.text(
        "UPDATE incidents SET finding_id = a.finding_id"
        " FROM incidents_0013_archive a"
        " WHERE incidents.id = a.id AND a.finding_id IS NOT NULL"
        " AND incidents.finding_id IS NULL"
        " AND EXISTS (SELECT 1 FROM vulnerability_findings f"
        " WHERE f.id = a.finding_id)"))
    # Drop fully consumed rows from the archive: finding_id NULL (the
    # status was either restored above or superseded by a deliberate
    # change while at the lower version) or finding_id now restored in
    # the live table. What remains is unrestorable by construction.
    # (No alias on the DELETE target: SQLite rejects one.)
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
        print("WARNING (Task 7B): %d incident finding link(s) could not be "
              "restored because the parent vulnerability_finding row no "
              "longer exists (deleted while at the lower version); the "
              "values are preserved in %s and the table is left in place — "
              "resolve by hand (re-create the parent finding, set "
              "incidents.finding_id, then drop the table): %s"
              % (len(left), FINDING_ARCHIVE, [(r[0], r[1]) for r in left]))
        return
    op.drop_table(FINDING_ARCHIVE)


def upgrade():
    op.create_table(
        'vulnerability_finding_reviews',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('finding_id', sa.String(36),
                  sa.ForeignKey('vulnerability_findings.id'), nullable=False),
        sa.Column('reviewed_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=False),
        sa.Column('note', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.UniqueConstraint('finding_id', name='uq_vulnerability_finding_review'),
    )
    op.create_table(
        'recovery_selections',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('source', sa.String(20), nullable=False),
        sa.Column('analysis_id', sa.String(36),
                  sa.ForeignKey('analyses.id'), nullable=True),
        sa.Column('lab_run_id', sa.String(36),
                  sa.ForeignKey('lab_runs.id'), nullable=True),
        sa.Column('contract_id', sa.String(36),
                  sa.ForeignKey('recovery_contracts.id'), nullable=True),
        sa.Column('alternative_id', sa.String(500), nullable=False),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('rationale', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('approved_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=True),
        sa.Column('approved_at', sa.Float(), nullable=True),
        sa.Column('detail', sa.JSON(), nullable=False),
        sa.CheckConstraint("source IN ('analysis', 'lab')",
                           name='ck_recovery_selection_source'),
        sa.CheckConstraint("status IN ('selected', 'approved')",
                           name='ck_recovery_selection_status'),
        sa.CheckConstraint(
            "(analysis_id IS NOT NULL) != (lab_run_id IS NOT NULL)",
            name='ck_recovery_selection_single_source'),
    )
    # Indexes the models declare (database.py): the created_id composite
    # from the shared loop plus the per-column indexes.
    op.create_index('ix_vulnerability_finding_reviews_created_at',
                    'vulnerability_finding_reviews', ['created_at'])
    op.create_index('ix_vulnerability_finding_reviews_created_id',
                    'vulnerability_finding_reviews', ['created_at', 'id'])
    op.create_index('ix_recovery_selections_status',
                    'recovery_selections', ['status'])
    op.create_index('ix_recovery_selections_created_at',
                    'recovery_selections', ['created_at'])
    op.create_index('ix_recovery_selections_created_id',
                    'recovery_selections', ['created_at', 'id'])
    # 0015-merge tolerance (probe-verified NoSuchTableError without it):
    # the incidents table may not exist yet when 0013 runs — e.g. after
    # a 0015 create-path downgrade dropped it, on the way back up through
    # 0013. Skip the alter; 0015 creates the table in final form
    # (finding_id present, status check already widened). The two new
    # tables above are still created unconditionally.
    if not sa.inspect(op.get_bind()).has_table("incidents"):
        return
    if op.get_bind().dialect.name == 'postgresql':
        op.add_column('incidents', sa.Column(
            'finding_id', sa.String(36),
            sa.ForeignKey('vulnerability_findings.id'), nullable=True))
        op.drop_constraint('ck_incident_status', 'incidents', type_='check')
        op.create_check_constraint('ck_incident_status', 'incidents', NEW_STATUS)
    else:
        # SQLite cannot ADD COLUMN with a foreign key, nor ALTER a check
        # constraint, outside batch mode: recreate the table once for
        # both changes.
        with op.batch_alter_table('incidents', recreate='always') as batch:
            batch.add_column(sa.Column(
                'finding_id', sa.String(36),
                sa.ForeignKey('vulnerability_findings.id', name='fk_incidents_finding_id'), nullable=True))
            batch.drop_constraint('ck_incident_status', type_='check')
            batch.create_check_constraint('ck_incident_status', NEW_STATUS)
    # Task 7B: restore archived finding_id values / pre-remap statuses
    # (no-op when no downgrade wrote the archive).
    _restore_finding_archive(op.get_bind())


def downgrade():
    # 0015-merge tolerance: the incidents table may not exist (0015's
    # create-path downgrade drops it, or it was never created); the two
    # Step 3 tables below are still dropped unconditionally.
    # Narrowing the status check cannot keep 'contained' rows: map them
    # back to 'investigating' first so the table recreation never fails
    # on live data (the status itself is not recoverable on re-upgrade).
    bind = op.get_bind()
    if sa.inspect(bind).has_table("incidents"):
        has_finding = any(
            c["name"] == "finding_id"
            for c in sa.inspect(bind).get_columns("incidents"))
        if has_finding:
            # Task 7B: archive non-NULL finding_id values and pre-remap
            # 'contained' statuses BEFORE the remap + column drop below.
            # The live table is still remapped (the old check at 0012
            # forbids 'contained'); the archive restores the originals
            # on re-upgrade. Skipped entirely when the column is absent
            # (narrow table): 0015's downgrade may have just written
            # this same archive on the narrow path, and it must not be
            # clobbered or refused here.
            _write_finding_archive(bind)
        op.execute("UPDATE incidents SET status='investigating' WHERE status='contained'")
        if bind.dialect.name == 'postgresql':
            op.drop_constraint('ck_incident_status', 'incidents', type_='check')
            op.create_check_constraint('ck_incident_status', 'incidents', OLD_STATUS)
            if has_finding:
                op.drop_column('incidents', 'finding_id')
        else:
            with op.batch_alter_table('incidents', recreate='always') as batch:
                batch.drop_constraint('ck_incident_status', type_='check')
                batch.create_check_constraint('ck_incident_status', OLD_STATUS)
                if has_finding:
                    batch.drop_column('finding_id')
    op.drop_table('recovery_selections')
    op.drop_table('vulnerability_finding_reviews')
    # Indexes are dropped with their tables on both dialects.
