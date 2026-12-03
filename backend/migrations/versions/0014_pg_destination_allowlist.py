"""Migration 0014: PostgreSQL destination allowlist.

POLICY CHANGE (2026-12-01, user decision Option 2): the r4 fail-closed
public-only policy for postgres destinations is REPLACED by explicit
allowlist authorization. A postgres DSN is now authorized only when
every effective (host, port) it names matches an active (non-revoked)
``pg_destinations`` row exactly — no wildcards, no unrestricted
private-network access. A public destination with no allowlist entry is
rejected exactly like a private one. The public-only check
(``validate_postgres_host``) survives only as the fallback for direct
adapter calls made without an allowlist; every application path
(create/test/sync/connect) consults the allowlist.

Tables:
- ``pg_destinations``: one approved destination per row. ``host`` is
  the approved host string as the operator wrote it (hostname or IP
  literal); ``resolved_addresses`` is the address set it resolved to
  at approval time, which connect-time re-resolution is compared
  against (DNS-rebinding protection). Host/port are authorization
  data, stored in plaintext by design — no DSN or password is ever
  stored here.
- ``pg_destination_audit``: one row per approval, revocation, use
  (successful test/sync/connect) and denial. ``detail`` holds counts
  and kinds only, never a DSN or credential.

Also adds ``data_sources.destination_revoked``: a visible flag set
when a postgres source's destination stops being authorized (revoked
after creation, or never allowlisted), cleared when it authorizes
again. No backfill: existing sources start unflagged and are
re-evaluated on their next test/sync/connect.
"""
from alembic import op
import sqlalchemy as sa

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'pg_destinations',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('host', sa.String(253), nullable=False),
        sa.Column('port', sa.Integer(), nullable=False),
        sa.Column('kind', sa.String(20), nullable=False),
        sa.Column('resolved_addresses', sa.JSON(), nullable=False),
        sa.Column('label', sa.String(160), nullable=True),
        sa.Column('approved_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=False),
        sa.Column('approved_at', sa.Float(), nullable=False),
        sa.Column('revoked_at', sa.Float(), nullable=True),
        sa.Column('revoked_by', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=True),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.CheckConstraint("kind IN ('localhost', 'private', 'public')",
                           name='ck_pg_destination_kind'),
        sa.CheckConstraint('port >= 1 AND port <= 65535',
                           name='ck_pg_destination_port'),
    )
    op.create_table(
        'pg_destination_audit',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('destination_id', sa.String(36),
                  sa.ForeignKey('pg_destinations.id'), nullable=True),
        sa.Column('actor', sa.String(36),
                  sa.ForeignKey('users.id'), nullable=True),
        sa.Column('action', sa.String(20), nullable=False),
        sa.Column('detail', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.CheckConstraint("action IN ('approve', 'revoke', 'use', 'deny')",
                           name='ck_pg_destination_audit_action'),
    )
    op.create_index('ix_pg_destinations_created_at',
                    'pg_destinations', ['created_at'])
    op.create_index('ix_pg_destinations_created_id',
                    'pg_destinations', ['created_at', 'id'])
    op.create_index('ix_pg_destination_audit_destination_id',
                    'pg_destination_audit', ['destination_id'])
    op.create_index('ix_pg_destination_audit_created_at',
                    'pg_destination_audit', ['created_at'])
    op.create_index('ix_pg_destination_audit_created_id',
                    'pg_destination_audit', ['created_at', 'id'])
    if op.get_bind().dialect.name == 'postgresql':
        op.add_column('data_sources', sa.Column(
            'destination_revoked', sa.Boolean(), nullable=False,
            server_default=sa.false()))
    else:
        # SQLite: add_column cannot carry a non-constant server default
        # in older versions; a plain boolean column with a 0 default is
        # equivalent (False == 0) and matches the model default.
        op.add_column('data_sources', sa.Column(
            'destination_revoked', sa.Boolean(), nullable=False,
            server_default=sa.text('0')))


def downgrade():
    if op.get_bind().dialect.name == 'postgresql':
        op.drop_column('data_sources', 'destination_revoked')
    else:
        with op.batch_alter_table('data_sources', recreate='always') as batch:
            batch.drop_column('destination_revoked')
    op.drop_table('pg_destination_audit')
    op.drop_table('pg_destinations')
