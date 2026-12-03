"""0018: backfill reassessment dedupe keys for legacy rows (Task R05).

Migration 0016 (Task 5B) added the durable arbitrator — a nullable
``dedupe_key`` plus a partial unique index on it — but deliberately did
NOT backfill: pre-migration reassessment rows kept NULL keys and were
covered only by the SELECT-based pre-check, which compares params, not
the key. R05 verified live that the pre-check covers well-formed
legacy rows, and found the two holes it cannot cover:

1. Ambiguous rows: a live NULL-key row whose params cannot be matched
   by triple (advisory_version missing or JSON null, advisory_id
   missing/null, params null/empty) is invisible to the triple
   pre-check, so the direct queue path queues a second live job for
   the same analysis+advisory. (The _propagate path is not affected:
   its per-analysis check catches rows that carry analysis_id.)
2. Duplicate rows: two live NULL-key rows for one triple (the Task 5
   race could create exactly these pre-0016) both execute — the
   pre-check only prevents a THIRD job.

This migration backfills keys ONLY where they can be reliably
reconstructed: params is a dict with analysis_id + advisory_id
(non-empty strings) AND advisory_version present and a string (""
counts — the writer normalises None to "" — so a missing or JSON-null
version is NOT reconstructable and the row stays NULL). Only LIVE rows
(queued/running/succeeded), earliest (created_at, id) per triple, and
a key already held by a live keyed row is never re-assigned (guards
hand-inserted rows). Failed/cancelled rows stay NULL — they never
block a retry, so keying them adds no dedup value. Ambiguous and
duplicate-leftover rows stay NULL and are handled at runtime instead:
the ambiguous pre-check in _queue_reassessment_detailed (R05) stops
new jobs for them, and the worker's reassessment handler stands the
later twin down (R05).

No schema change, no data deleted, no job id/status/history touched —
only dedupe_key is written, on the rows above. Idempotent: re-running
the backfill is a no-op (already-keyed rows are no longer NULL).

Downgrade: a documented no-op. The backfill cannot tell its own keys
from keys the application wrote after 0016, so there is nothing safe
to undo here. A full revert is the 0016 downgrade, which drops the
column and the index together. Downgrade/re-upgrade still round-trips
because re-running the backfill is a no-op.

Revision note: landed in dev/ with down_revision '0017',
after R03's 0017 (telemetry width); landing order is R03 first,
then R05 (GPT 2). In the R05 isolated copy the down_revision was
'0016' so the copy's chain stayed linear and testable (no 0017
existed in the copy).
"""
import json

from alembic import op
import sqlalchemy as sa
from sqlalchemy import text

revision = '0018'
down_revision = '0017'
branch_labels = None
depends_on = None

_LIVE = ("queued", "running", "succeeded")


def _reconstructable_key(params):
    """dedupe_key for a legacy row, or None when it cannot be reliably
    reconstructed. A missing or JSON-null advisory_version is NOT
    reconstructable — the triple's version is unknown, so no key can
    represent it faithfully (backfilling "" would let a later queue for
    the real version slip past the index)."""
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except (ValueError, TypeError):
            return None
    if not isinstance(params, dict):
        return None
    analysis_id = params.get("analysis_id")
    advisory_id = params.get("advisory_id")
    version = params.get("advisory_version")
    if not isinstance(analysis_id, str) or not analysis_id:
        return None
    if not isinstance(advisory_id, str) or not advisory_id:
        return None
    if not isinstance(version, str):
        return None
    return f"reassessment:{analysis_id}:{advisory_id}:{version}"


def upgrade():
    conn = op.get_bind()
    # Keys already held by LIVE keyed rows — never re-assign one.
    taken = {row[0] for row in conn.execute(text(
        "SELECT dedupe_key FROM jobs WHERE kind = 'reassessment' "
        "AND dedupe_key IS NOT NULL "
        "AND status IN ('queued', 'running', 'succeeded')")).fetchall()}
    seen = set()
    rows = conn.execute(text(
        "SELECT id, status, params FROM jobs "
        "WHERE kind = 'reassessment' AND dedupe_key IS NULL "
        "ORDER BY created_at, id")).fetchall()
    for job_id, status, params in rows:
        if status not in _LIVE:
            continue
        key = _reconstructable_key(params)
        if key is None or key in taken or key in seen:
            continue
        seen.add(key)
        conn.execute(text("UPDATE jobs SET dedupe_key = :key WHERE id = :id"),
                     {"key": key, "id": job_id})


def downgrade():
    # One-way data repair (see module docstring): the backfill cannot
    # tell its own keys from keys the application wrote after 0016, so
    # there is nothing safe to undo here. A full revert is the 0016
    # downgrade, which drops the column and the index together.
    pass
