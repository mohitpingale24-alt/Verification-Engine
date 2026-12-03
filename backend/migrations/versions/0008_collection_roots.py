"""Owner-approved filesystem roots for data collection."""
from alembic import op
import sqlalchemy as sa
revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('collection_roots',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('path', sa.String(4096), nullable=False),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_collection_roots_created_at', 'collection_roots', ['created_at'])
    op.create_index('ix_collection_roots_created_id', 'collection_roots', ['created_at', 'id'])


def downgrade():
    op.drop_table('collection_roots')
