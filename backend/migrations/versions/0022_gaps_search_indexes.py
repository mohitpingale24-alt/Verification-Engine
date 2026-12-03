"""0022: indexes for the natural global-search columns (final-gaps item 5).

The gaps global search is specified as bounded searches over INDEXED
columns only. The natural name/title fields users actually search for
(resource name, data-source name, contract name, finding component
name, incident title) had no index, so the search could only match
ids/statuses/kinds. This migration adds exactly those five indexes;
the ORM models carry the matching ``index=True`` (database.py), so the
metadata-vs-DB comparison stays empty. Renumbered from provisional
0019 (down 0018) to 0022 (down 0021) at merge, M02. No existing
migration touched.
"""

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None

INDEXES = [
    ("ix_collected_resources_name", "collected_resources", ["name"]),
    ("ix_data_sources_name", "data_sources", ["name"]),
    ("ix_recovery_contracts_name", "recovery_contracts", ["name"]),
    ("ix_vulnerability_findings_component_name", "vulnerability_findings",
     ["component_name"]),
    ("ix_incidents_title", "incidents", ["title"]),
]


def upgrade():
    from alembic import op

    for name, table, columns in INDEXES:
        op.create_index(name, table, columns)


def downgrade():
    from alembic import op

    for name, table, _columns in reversed(INDEXES):
        op.drop_index(name, table_name=table)
