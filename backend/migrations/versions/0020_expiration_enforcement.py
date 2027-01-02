"""Track idempotent FreeRADIUS expiry enforcement and NAS disconnect delivery."""
from alembic import op
import sqlalchemy as sa

revision = "0020_expiration_enforcement"
down_revision = "0019_vpn_telemetry"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("subscriptions"):
        raise RuntimeError("subscriptions table is required before expiration enforcement")
    columns = {item["name"] for item in sa.inspect(bind).get_columns("subscriptions")}
    if "radius_enforced_at" not in columns:
        op.add_column("subscriptions", sa.Column("radius_enforced_at", sa.DateTime(), nullable=True))
    if "disconnect_sent_at" not in columns:
        op.add_column("subscriptions", sa.Column("disconnect_sent_at", sa.DateTime(), nullable=True))


def downgrade():
    raise RuntimeError("Expiration enforcement timestamps are retained to preserve production audit state.")
