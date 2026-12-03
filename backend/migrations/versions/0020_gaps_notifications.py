"""0020: notifications table for the final-gaps notification centre.

Renumbered from provisional 0017 (down 0016) to 0020 (down 0019) at
merge, M02 (see acceptance/m01-migration-conflict-inventory.md).

Creates ONLY the ``notifications`` table (model:
``backend/app/gaps_notify.py`` ``Notification``). One row per real
event, written by ``notify()`` at the event site alongside its audit
row; ``dedupe_key`` is unique so a repeated event can never storm
the centre. No existing table is touched.
"""
from alembic import op
import sqlalchemy as sa

revision = '0020'
down_revision = '0019'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "notifications",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("kind", sa.String(40), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("body", sa.Text(), nullable=False, server_default=""),
        sa.Column("link", sa.String(1024), nullable=False, server_default=""),
        sa.Column("record_id", sa.String(36), nullable=True),
        sa.Column("dedupe_key", sa.String(160), nullable=False),
        sa.Column("is_read", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.Float(), nullable=False),
        sa.UniqueConstraint("dedupe_key", name="uq_notifications_dedupe_key"),
    )
    op.create_index("ix_notifications_kind", "notifications", ["kind"])
    op.create_index("ix_notifications_dedupe_key", "notifications", ["dedupe_key"])
    op.create_index("ix_notifications_user_id", "notifications", ["user_id"])
    op.create_index("ix_notifications_record_id", "notifications", ["record_id"])
    op.create_index("ix_notifications_is_read", "notifications", ["is_read"])
    op.create_index("ix_notifications_created_at", "notifications", ["created_at"])
    op.create_index("ix_notifications_created_id", "notifications", ["created_at", "id"])


def downgrade():
    op.drop_table("notifications")
