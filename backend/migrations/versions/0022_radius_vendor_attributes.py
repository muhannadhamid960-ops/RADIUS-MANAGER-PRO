"""Add subscriber binding and multi-vendor RADIUS plan attributes."""
from alembic import op
import sqlalchemy as sa

revision = "0022_radius_vendor_attributes"
down_revision = "0021_plan_data_quotas"
branch_labels = None
depends_on = None


def _add(table, name, column):
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns(table)}
    if name not in columns:
        op.add_column(table, column)


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("subscribers") or not inspector.has_table("plans"):
        raise RuntimeError("subscribers and plans tables must exist before RADIUS vendor attributes")
    _add("subscribers", "calling_station_id", sa.Column("calling_station_id", sa.String(32), nullable=False, server_default=""))
    _add("subscribers", "framed_ip_address", sa.Column("framed_ip_address", sa.String(45), nullable=False, server_default=""))
    _add("plans", "mikrotik_address_list", sa.Column("mikrotik_address_list", sa.String(64), nullable=False, server_default=""))
    _add("plans", "framed_pool", sa.Column("framed_pool", sa.String(64), nullable=False, server_default=""))
    _add("plans", "idle_timeout", sa.Column("idle_timeout", sa.Integer(), nullable=False, server_default="0"))
    _add("plans", "mikrotik_recv_limit_bytes", sa.Column("mikrotik_recv_limit_bytes", sa.BigInteger(), nullable=False, server_default="0"))
    _add("plans", "mikrotik_xmit_limit_bytes", sa.Column("mikrotik_xmit_limit_bytes", sa.BigInteger(), nullable=False, server_default="0"))


def downgrade():
    raise RuntimeError("Subscriber binding and vendor-specific RADIUS policy columns are retained.")
