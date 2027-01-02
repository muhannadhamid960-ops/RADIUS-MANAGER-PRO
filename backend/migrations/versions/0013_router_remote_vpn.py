"""Add remote VPN onboarding allocation fields to MikroTik routers."""
from alembic import op
import sqlalchemy as sa

revision = "0013_router_remote_vpn"
down_revision = "0012_vpn_sstp_key_path"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("mikrotik_routers")}
    additions = [
        sa.Column("vpn_protocol", sa.String(20), nullable=True),
        sa.Column("vpn_ip", sa.String(15), nullable=True),
        sa.Column("wg_public_key", sa.String(128), nullable=False, server_default=""),
        sa.Column("encrypted_wg_private_key", sa.String(4096), nullable=False, server_default=""),
        sa.Column("vpn_username", sa.String(64), nullable=False, server_default=""),
        sa.Column("encrypted_vpn_password", sa.String(4096), nullable=False, server_default=""),
        sa.Column("remote_api_port", sa.Integer(), nullable=True),
        sa.Column("remote_winbox_port", sa.Integer(), nullable=True),
        sa.Column("connection_status", sa.String(20), nullable=False, server_default="pending"),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
    ]
    for column in additions:
        if column.name not in columns:
            op.add_column("mikrotik_routers", column)
    indexes = {item["name"] for item in sa.inspect(bind).get_indexes("mikrotik_routers")}
    for name, column, unique in [
        ("uq_mikrotik_routers_vpn_ip", "vpn_ip", True),
        ("uq_mikrotik_routers_remote_api_port", "remote_api_port", True),
        ("uq_mikrotik_routers_remote_winbox_port", "remote_winbox_port", True),
        ("ix_mikrotik_routers_connection_status", "connection_status", False),
    ]:
        if name not in indexes:
            op.create_index(name, "mikrotik_routers", [column], unique=unique)


def downgrade():
    bind = op.get_bind()
    indexes = {item["name"] for item in sa.inspect(bind).get_indexes("mikrotik_routers")}
    for name in ("ix_mikrotik_routers_connection_status", "uq_mikrotik_routers_remote_winbox_port",
                 "uq_mikrotik_routers_remote_api_port", "uq_mikrotik_routers_vpn_ip"):
        if name in indexes:
            op.drop_index(name, table_name="mikrotik_routers")
    columns = {column["name"] for column in sa.inspect(bind).get_columns("mikrotik_routers")}
    for name in ("last_seen_at", "connection_status", "remote_winbox_port", "remote_api_port",
                 "encrypted_vpn_password", "vpn_username", "encrypted_wg_private_key",
                 "wg_public_key", "vpn_ip", "vpn_protocol"):
        if name in columns:
            op.drop_column("mikrotik_routers", name)
