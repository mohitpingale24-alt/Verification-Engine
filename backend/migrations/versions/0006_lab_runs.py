"""Persist isolated local exercise evidence separately from cloud assessments."""
from alembic import op
import sqlalchemy as sa
revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('lab_runs',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('status', sa.String(40), nullable=False),
        sa.Column('result', sa.JSON(), nullable=False),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_lab_runs_created_at', 'lab_runs', ['created_at'])


def downgrade():
    op.drop_table('lab_runs')
