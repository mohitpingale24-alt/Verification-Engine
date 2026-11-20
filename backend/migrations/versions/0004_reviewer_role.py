"""Add explicit read-only reviewer accounts; preserve existing writer access."""
from alembic import op
import sqlalchemy as sa
revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('users') as batch:
        batch.add_column(sa.Column('role', sa.String(20), nullable=False, server_default='collaborator'))
        batch.create_check_constraint('ck_user_role', "role IN ('collaborator', 'reviewer')")


def downgrade():
    with op.batch_alter_table('users') as batch:
        batch.drop_constraint('ck_user_role', type_='check')
        batch.drop_column('role')
