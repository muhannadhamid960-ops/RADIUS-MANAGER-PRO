"""Remove the retired VPN module schema while preserving migration history."""
from alembic import op
import sqlalchemy as sa

revision = "0017_remove_vpn_module"
down_revision = "0016_remote_winbox_enabled"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = set(inspector.get_table_names())

    # Remove dependent VPN records before the parent/router columns.
    for table in ("vpn_clients", "vpn_profiles", "vpn_server_settings"):
        if table in tables:
            op.drop_table(table)

    inspector = sa.inspect(bind)
    for table, names in {
        "mikrotik_routers": (
            "ix_mikrotik_routers_vpn_ip",
            "uq_mikrotik_routers_vpn_ip",
            "uq_mikrotik_routers_remote_api_port",
            "uq_mikrotik_routers_remote_winbox_port",
            "ix_mikrotik_routers_connection_status",
        ),
        "staff_users": ("ix_staff_users_vpn_ip", "uq_staff_users_vpn_ip"),
    }.items():
        if table not in set(inspector.get_table_names()):
            continue
        indexes = {item["name"] for item in inspector.get_indexes(table)}
        for name in names:
            if name in indexes:
                op.drop_index(name, table_name=table)

    inspector = sa.inspect(bind)
    for table, names in {
        "mikrotik_routers": (
            "remote_winbox_enabled", "remote_access_cidr", "remote_forward_active",
            "last_seen_at", "connection_status", "remote_winbox_port",
            "remote_api_port", "encrypted_vpn_password", "vpn_username",
            "encrypted_wg_private_key", "wg_public_key", "vpn_ip", "vpn_protocol",
        ),
        "staff_users": (
            "last_seen_at", "connection_status", "remote_access_cidr",
            "remote_forward_active", "remote_winbox_port", "remote_api_port",
            "encrypted_vpn_password", "vpn_username", "encrypted_wg_private_key",
            "wg_public_key", "vpn_ip", "vpn_protocol",
        ),
    }.items():
        if table not in set(inspector.get_table_names()):
            continue
        columns = {item["name"] for item in inspector.get_columns(table)}
        for name in names:
            if name in columns:
                op.drop_column(table, name)
                columns.remove(name)


def downgrade():
    raise RuntimeError("The retired VPN module schema is intentionally not recreated.")
