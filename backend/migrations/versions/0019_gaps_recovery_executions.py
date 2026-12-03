"""0019: recovery executions (final-gaps worker A).

Creates the ``recovery_executions`` table only: one durable record per
evaluation or restore of an approved recovery selection
(``backend/app/gaps_recovery.py``). The model lives in that module,
using ``Base`` from ``database.py``; this migration creates exactly
the table the model declares.

Renumbered from provisional 0016 (down 0015) to 0019 (down 0018) at
merge, M02 (see acceptance/m01-migration-conflict-inventory.md).

No backfill: the table starts empty. Downgrade drops the table (and
with it the execution history — executions are evidence of runs that
already happened against disposable lab resources, not operator data
that must survive a downgrade).
"""
from alembic import op
import sqlalchemy as sa

revision = '0019'
down_revision = '0018'
branch_labels = None
depends_on = None

_STATUS_CHECK = ("status IN ('evaluating', 'approved', 'running', 'succeeded', "
                 "'failed', 'cancelled', 'blocked', 'unsupported')")


def upgrade():
    op.create_table(
        'recovery_executions',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('selection_id', sa.String(36),
                  sa.ForeignKey('recovery_selections.id'), nullable=False),
        sa.Column('adapter', sa.String(20), nullable=False),
        sa.Column('status', sa.String(20), nullable=False,
                  server_default='evaluating'),
        sa.Column('progress', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('current_operation', sa.String(200), nullable=True),
        sa.Column('started_at', sa.Float(), nullable=True),
        sa.Column('finished_at', sa.Float(), nullable=True),
        sa.Column('duration_ms', sa.Integer(), nullable=True),
        sa.Column('data_loss', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('validation', sa.JSON(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('detail', sa.JSON(), nullable=False, server_default='{}'),
        sa.Column('created_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('approved_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=True),
        sa.Column('approved_at', sa.Float(), nullable=True),
        sa.CheckConstraint("adapter IN ('sqlite', 'postgres')",
                           name='ck_recovery_execution_adapter'),
        sa.CheckConstraint(_STATUS_CHECK,
                           name='ck_recovery_execution_status'),
    )
    op.create_index('ix_recovery_executions_selection_id',
                    'recovery_executions', ['selection_id'])
    op.create_index('ix_recovery_executions_status',
                    'recovery_executions', ['status'])
    op.create_index('ix_recovery_executions_created_at',
                    'recovery_executions', ['created_at'])


def downgrade():
    op.drop_table('recovery_executions')
