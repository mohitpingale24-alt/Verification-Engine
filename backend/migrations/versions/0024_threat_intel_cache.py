"""0024: threat_intel_cache table (P6 threat-intel wiring).

One cached threat-intel payload per (source, key), mirroring
AdvisoryCache (migration 0010 / database.py): source is kev / epss /
attack / nvd / cve_org; key is the catalog version (kev), the model
run (epss), the repo commit sha (attack), or a CVE id (nvd, cve_org);
payload is the validated JSON the read route serves; source_version
is the feed's own version/date; sha256 is the retrieved bytes' hash
(kev / epss / attack) or the canonical stored-payload hash (nvd /
cve_org, whose fetchers return parsed records, not raw bytes).

The ATT&CK row holds the parsed compact index (techniques by T-id,
mitigations, counts) — never the 49 MB raw bundle. The KEV row holds
the full catalog, so any CVE resolves; the EPSS row holds the bulk
metadata only, with per-CVE score rows for the advisories the app
knows (the 419,895-row score table is not one row).

Downgrade drops the table: every row is derived and re-fetchable by
re-running the refresh job (the 0012 rule for derived rows). No other
table is touched, and 0023 is untouched.
"""

from alembic import op
import sqlalchemy as sa

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "threat_intel_cache",
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("key", sa.String(128), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("fetched_at", sa.Float(), nullable=False),
        sa.Column("source_version", sa.String(128), nullable=True),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.PrimaryKeyConstraint("source", "key", name="pk_threat_intel_cache"),
    )
    op.create_index("ix_threat_intel_cache_fetched_at", "threat_intel_cache",
                    ["fetched_at"])


def downgrade():
    # Derived rows only (0012 rule): re-running the refresh job rebuilds
    # every row from its feed, so the table may be dropped.
    op.drop_index("ix_threat_intel_cache_fetched_at",
                  table_name="threat_intel_cache")
    op.drop_table("threat_intel_cache")
