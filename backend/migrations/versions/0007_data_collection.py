"""Persist data sources, collection history, telemetry and SBOM scans."""
from alembic import op
import sqlalchemy as sa
revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('data_sources',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('name', sa.String(160), nullable=False),
        sa.Column('kind', sa.String(32), nullable=False),
        sa.Column('config', sa.JSON(), nullable=False),
        sa.Column('config_sealed', sa.Text(), nullable=True),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('schedule_seconds', sa.Integer(), nullable=False),
        sa.Column('next_due_at', sa.Float(), nullable=True),
        sa.Column('last_success_at', sa.Float(), nullable=True),
        sa.Column('last_error', sa.Text(), nullable=True),
        sa.Column('coverage', sa.JSON(), nullable=False),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False),
        sa.CheckConstraint('schedule_seconds = 0 OR schedule_seconds >= 60', name='ck_data_source_schedule'))
    op.create_index('ix_data_sources_kind', 'data_sources', ['kind'])
    op.create_index('ix_data_sources_status', 'data_sources', ['status'])
    op.create_index('ix_data_sources_next_due_at', 'data_sources', ['next_due_at'])
    op.create_index('ix_data_sources_created_at', 'data_sources', ['created_at'])
    op.create_table('collection_runs',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('source_id', sa.String(36), sa.ForeignKey('data_sources.id'), nullable=False),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('started_at', sa.Float(), nullable=False),
        sa.Column('finished_at', sa.Float(), nullable=True),
        sa.Column('discovered', sa.Integer(), nullable=False),
        sa.Column('new_count', sa.Integer(), nullable=False),
        sa.Column('changed_count', sa.Integer(), nullable=False),
        sa.Column('removed_count', sa.Integer(), nullable=False),
        sa.Column('inventory_id', sa.String(36), sa.ForeignKey('inventories.id'), nullable=True),
        sa.Column('summary', sa.JSON(), nullable=False),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_collection_runs_source_id', 'collection_runs', ['source_id'])
    op.create_index('ix_collection_runs_status', 'collection_runs', ['status'])
    op.create_index('ix_collection_runs_inventory_id', 'collection_runs', ['inventory_id'])
    op.create_index('ix_collection_runs_created_at', 'collection_runs', ['created_at'])
    op.create_table('collected_resources',
        sa.Column('id', sa.String(64), primary_key=True),
        sa.Column('source_id', sa.String(36), sa.ForeignKey('data_sources.id'), nullable=False),
        sa.Column('kind', sa.String(40), nullable=False),
        sa.Column('external_id', sa.String(2048), nullable=False),
        sa.Column('name', sa.String(500), nullable=False),
        sa.Column('content_sha256', sa.String(64), nullable=False),
        sa.Column('first_seen_at', sa.Float(), nullable=False),
        sa.Column('last_seen_at', sa.Float(), nullable=False),
        sa.Column('last_change', sa.String(20), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.UniqueConstraint('source_id', 'kind', 'external_id', name='uq_collected_resource_identity'))
    op.create_index('ix_collected_resources_source_id', 'collected_resources', ['source_id'])
    op.create_index('ix_collected_resources_kind', 'collected_resources', ['kind'])
    op.create_index('ix_collected_resources_last_change', 'collected_resources', ['last_change'])
    op.create_index('ix_collected_resources_created_at', 'collected_resources', ['created_at'])
    op.create_table('resource_observations',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('resource_id', sa.String(64), sa.ForeignKey('collected_resources.id'), nullable=False),
        sa.Column('run_id', sa.String(36), sa.ForeignKey('collection_runs.id'), nullable=False),
        sa.Column('change_kind', sa.String(20), nullable=False),
        sa.Column('content_sha256', sa.String(64), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('observed_at', sa.Float(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_resource_observations_resource_id', 'resource_observations', ['resource_id'])
    op.create_index('ix_resource_observations_run_id', 'resource_observations', ['run_id'])
    op.create_index('ix_resource_observations_change_kind', 'resource_observations', ['change_kind'])
    op.create_index('ix_resource_observations_observed_at', 'resource_observations', ['observed_at'])
    op.create_table('telemetry_events',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('source_id', sa.String(36), sa.ForeignKey('data_sources.id'), nullable=True),
        sa.Column('kind', sa.String(32), nullable=False),
        sa.Column('resource_id', sa.String(64), nullable=True),
        sa.Column('message', sa.String(500), nullable=False),
        sa.Column('details', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_telemetry_events_source_id', 'telemetry_events', ['source_id'])
    op.create_index('ix_telemetry_events_kind', 'telemetry_events', ['kind'])
    op.create_index('ix_telemetry_events_resource_id', 'telemetry_events', ['resource_id'])
    op.create_index('ix_telemetry_events_created_at', 'telemetry_events', ['created_at'])
    op.create_table('sbom_scans',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('source_id', sa.String(36), sa.ForeignKey('data_sources.id'), nullable=True),
        sa.Column('target', sa.String(2048), nullable=False),
        sa.Column('tool', sa.String(40), nullable=False),
        sa.Column('tool_version', sa.String(40), nullable=True),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('component_count', sa.Integer(), nullable=False),
        sa.Column('finding_count', sa.Integer(), nullable=False),
        sa.Column('advisory_fetched_at', sa.Float(), nullable=True),
        sa.Column('advisory_stale', sa.Boolean(), nullable=False),
        sa.Column('sbom_sha256', sa.String(64), nullable=True),
        sa.Column('sbom', sa.JSON(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_sbom_scans_source_id', 'sbom_scans', ['source_id'])
    op.create_index('ix_sbom_scans_status', 'sbom_scans', ['status'])
    op.create_index('ix_sbom_scans_created_at', 'sbom_scans', ['created_at'])
    op.create_table('sbom_components',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('scan_id', sa.String(36), sa.ForeignKey('sbom_scans.id'), nullable=False),
        sa.Column('name', sa.String(500), nullable=False),
        sa.Column('version', sa.String(128), nullable=False),
        sa.Column('ecosystem', sa.String(40), nullable=False),
        sa.Column('purl', sa.String(1024), nullable=True),
        sa.Column('digest', sa.String(128), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_sbom_components_scan_id', 'sbom_components', ['scan_id'])
    op.create_table('vulnerability_findings',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('scan_id', sa.String(36), sa.ForeignKey('sbom_scans.id'), nullable=False),
        sa.Column('advisory_id', sa.String(128), nullable=False),
        sa.Column('component_name', sa.String(500), nullable=False),
        sa.Column('component_version', sa.String(128), nullable=False),
        sa.Column('severity', sa.String(20), nullable=False),
        sa.Column('fixed_version', sa.String(128), nullable=True),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False))
    op.create_index('ix_vulnerability_findings_scan_id', 'vulnerability_findings', ['scan_id'])
    op.create_index('ix_vulnerability_findings_advisory_id', 'vulnerability_findings', ['advisory_id'])
    op.create_table('advisory_cache',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('advisory_id', sa.String(128), nullable=False),
        sa.Column('ecosystem', sa.String(40), nullable=False),
        sa.Column('package', sa.String(500), nullable=False),
        sa.Column('version', sa.String(128), nullable=False),
        sa.Column('payload', sa.JSON(), nullable=False),
        sa.Column('fetched_at', sa.Float(), nullable=False),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.UniqueConstraint('advisory_id', 'ecosystem', 'package', 'version', name='uq_advisory_cache_entry'))
    op.create_index('ix_advisory_cache_advisory_id', 'advisory_cache', ['advisory_id'])
    op.create_index('ix_advisory_cache_fetched_at', 'advisory_cache', ['fetched_at'])
    op.create_table('live_environments',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('started_at', sa.Float(), nullable=True),
        sa.Column('stopped_at', sa.Float(), nullable=True),
        sa.Column('transaction_count', sa.Integer(), nullable=False),
        sa.Column('order_count', sa.Integer(), nullable=False),
        sa.Column('payment_count', sa.Integer(), nullable=False),
        sa.Column('auth_event_count', sa.Integer(), nullable=False),
        sa.Column('last_tick_at', sa.Float(), nullable=True),
        sa.Column('health', sa.JSON(), nullable=False),
        sa.Column('db_path', sa.String(1024), nullable=True),
        sa.Column('log_path', sa.String(1024), nullable=True),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=True),
        sa.Column('created_at', sa.Float(), nullable=False),
        sa.Column('updated_at', sa.Float(), nullable=False))
    op.create_index('ix_live_environments_status', 'live_environments', ['status'])
    op.create_index('ix_live_environments_created_at', 'live_environments', ['created_at'])
    op.create_index('ix_data_sources_created_id', 'data_sources', ['created_at', 'id'])
    op.create_index('ix_collection_runs_created_id', 'collection_runs', ['created_at', 'id'])
    op.create_index('ix_collected_resources_created_id', 'collected_resources', ['created_at', 'id'])
    op.create_index('ix_resource_observations_created_id', 'resource_observations', ['created_at', 'id'])
    op.create_index('ix_telemetry_events_created_id', 'telemetry_events', ['created_at', 'id'])
    op.create_index('ix_sbom_scans_created_id', 'sbom_scans', ['created_at', 'id'])
    op.create_index('ix_sbom_components_created_at', 'sbom_components', ['created_at'])
    op.create_index('ix_sbom_components_created_id', 'sbom_components', ['created_at', 'id'])
    op.create_index('ix_vulnerability_findings_created_at', 'vulnerability_findings', ['created_at'])
    op.create_index('ix_vulnerability_findings_created_id', 'vulnerability_findings', ['created_at', 'id'])
    op.create_index('ix_advisory_cache_created_at', 'advisory_cache', ['created_at'])
    op.create_index('ix_advisory_cache_created_id', 'advisory_cache', ['created_at', 'id'])
    op.create_index('ix_live_environments_created_id', 'live_environments', ['created_at', 'id'])


def downgrade():
    for table in ('live_environments', 'advisory_cache', 'vulnerability_findings', 'sbom_components',
                  'sbom_scans', 'telemetry_events', 'resource_observations', 'collected_resources',
                  'collection_runs', 'data_sources'):
        op.drop_table(table)
