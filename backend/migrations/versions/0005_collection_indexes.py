"""Composite keyset indexes for bounded workspace browsing."""
from alembic import op
revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None
TABLES = ('inventories', 'recovery_contracts', 'analyses', 'jobs', 'audit_events',
          'evidence_sources', 'evidence_submissions', 'evidence_monitors', 'evidence_monitor_runs', 'evidence_reviews', 'users')


def upgrade():
    for table in TABLES:
        op.create_index('ix_' + table + '_created_id', table, ['created_at', 'id'])


def downgrade():
    for table in reversed(TABLES):
        op.drop_index('ix_' + table + '_created_id', table_name=table)
