"""G2 requalification: correct stored OSV scans from the defective correlator.

Adds sbom_scans.correction_notice and requalifies every stored scan that
claims a verified OSV verdict (tool 'osv', status 'completed',
advisory_stale false). Those scans ran with the correlator that matched
vulnerabilities on an 'affected' block real /v1/querybatch responses never
carry, so every advisory was dropped and a 0-finding verdict is not
evidence of anything. Requalification resets them to status 'unknown'
with advisory evidence cleared and stores an explicit correction notice
on the row; the original finding_count and VulnerabilityFinding rows are
preserved untouched as history, and one audit event per scan records the
change. No Analysis or RecoveryContract row references a SbomScan, so no
approval is invalidated by reference — the invalidation is the verdict
itself, which now reads unknown instead of completed-clean.

Downgrade drops the column only; the status reset is intentionally
one-way (re-running the corrected scanner is the way back to a verified
verdict, not a schema downgrade).
"""
import json
import time
import uuid

from alembic import op
import sqlalchemy as sa

revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None

# Self-contained copy of service.G2_CORRECTION_NOTICE: migrations must not
# import application code, which may have moved on by the time this runs.
NOTICE = (
    "G2 correction (2026-11-29): this OSV scan completed under the defective correlator, "
    "which matched vulnerabilities on an 'affected' block that real /v1/querybatch responses "
    "never carry, so every advisory was dropped and the scan could report 0 findings regardless "
    "of the components' real advisories. Its verdict is unqualified: status reset to unknown, "
    "advisory evidence cleared, original finding count preserved as history only. Re-run the scan "
    "to obtain a verified result.")


def upgrade():
    op.add_column('sbom_scans', sa.Column('correction_notice', sa.Text(), nullable=True))
    connection = op.get_bind()
    defective = connection.execute(sa.text(
        "SELECT id, finding_count FROM sbom_scans "
        "WHERE tool = 'osv' AND status = 'completed' AND advisory_stale = :stale"),
        {"stale": False}).fetchall()
    now = time.time()
    for scan_id, finding_count in defective:
        connection.execute(sa.text(
            "UPDATE sbom_scans SET status = 'unknown', advisory_stale = :stale, "
            "advisory_fetched_at = NULL, correction_notice = :notice WHERE id = :id"),
            {"stale": True,
             "notice": f"{NOTICE} Original finding_count preserved: {finding_count}.",
             "id": scan_id})
        connection.execute(sa.text(
            "INSERT INTO audit_events (id, actor_id, action, target_id, details, created_at) "
            "VALUES (:id, NULL, 'sbom_scan.requalified_g2', :target_id, :details, :created_at)"),
            {"id": str(uuid.uuid4()), "target_id": scan_id,
             "details": json.dumps({"original_finding_count": finding_count, "migration": "0010"}),
             "created_at": now})


def downgrade():
    op.drop_column('sbom_scans', 'correction_notice')
