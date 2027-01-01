"""Add persistent in-app notifications."""
from alembic import op
import sqlalchemy as sa
revision = "0005_notifications"
down_revision = "0004_receipts_cash_closing"
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("notifications"):
        op.create_table(
            "notifications",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("recipient_role", sa.String(20), nullable=False),
            sa.Column("notification_type", sa.String(40), nullable=False),
            sa.Column("title", sa.String(160), nullable=False),
            sa.Column("message", sa.String(500), nullable=False),
            sa.Column("target", sa.String(160), nullable=False, server_default=""),
            sa.Column("dedupe_key", sa.String(180), nullable=False, unique=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.Column("read_at", sa.DateTime(), nullable=True),
        )
        op.create_index("ix_notifications_recipient_role", "notifications", ["recipient_role"])
        op.create_index("ix_notifications_notification_type", "notifications", ["notification_type"])
        op.create_index("ix_notifications_dedupe_key", "notifications", ["dedupe_key"], unique=True)
        op.create_index("ix_notifications_created_at", "notifications", ["created_at"])

def downgrade():
    # Preserve notification history when rolling back application code.
    pass
