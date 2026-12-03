"""SBOM scan completion timestamp (D3: cancelled scans record finished_at)."""
from alembic import op
import sqlalchemy as sa
revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('sbom_scans', sa.Column('finished_at', sa.Float(), nullable=True))


def downgrade():
    op.drop_column('sbom_scans', 'finished_at')
