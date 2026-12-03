"""R1: seal secret-bearing SBOM scan targets at storage.

Adds sbom_scans.target_sealed (nullable Text). From this revision on, a
scan created with a target that carries a detectable secret stores only
the redacted display copy in `target` and the real path sealed in
`target_sealed` (see main.create_sbom_scan and
service.scan_target). Secret-free targets are unaffected.

No backfill: rows created before this revision keep whatever `target`
they were stored with. A pre-existing secret-bearing target stored
verbatim stays verbatim until that scan is deleted or re-created; the
telemetry redaction-repair endpoint does not cover sbom_scans, so a
repair sweep for pre-revision rows is a separate follow-up if wanted.

Downgrade drops the column only.
"""
from alembic import op
import sqlalchemy as sa

revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('sbom_scans', sa.Column('target_sealed', sa.Text(), nullable=True))


def downgrade():
    op.drop_column('sbom_scans', 'target_sealed')
