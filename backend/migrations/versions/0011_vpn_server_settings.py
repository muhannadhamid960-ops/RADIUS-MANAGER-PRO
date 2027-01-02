"""Add per-protocol VPN server settings."""
from alembic import op
import sqlalchemy as sa

revision = "0011_vpn_server_settings"
down_revision = "0010_vpn_clients"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("vpn_server_settings"):
        op.create_table(
            "vpn_server_settings",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("protocol", sa.String(20), nullable=False, unique=True),
            sa.Column("endpoint", sa.String(255), nullable=False, server_default=""),
            sa.Column("listen_port", sa.Integer(), nullable=False),
            sa.Column("server_interface", sa.String(64), nullable=False),
            sa.Column("client_pool", sa.String(64), nullable=False),
            sa.Column("dns_servers", sa.String(128), nullable=False, server_default="1.1.1.1,8.8.8.8"),
            sa.Column("mtu", sa.Integer(), nullable=False, server_default="1420"),
            sa.Column("domain", sa.String(255), nullable=False, server_default=""),
            sa.Column("certificate_path", sa.String(512), nullable=False, server_default=""),
            sa.Column("public_key", sa.String(128), nullable=False, server_default=""),
            sa.Column("encrypted_private_key", sa.String(4096), nullable=False, server_default=""),
            sa.Column("encrypted_secret", sa.String(4096), nullable=False, server_default=""),
            sa.Column("updated_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_vpn_server_settings_protocol", "vpn_server_settings", ["protocol"], unique=True)


def downgrade():
    bind = op.get_bind()
    if sa.inspect(bind).has_table("vpn_server_settings"):
        indexes = {x["name"] for x in sa.inspect(bind).get_indexes("vpn_server_settings")}
        if "ix_vpn_server_settings_protocol" in indexes:
            op.drop_index("ix_vpn_server_settings_protocol", table_name="vpn_server_settings")
        op.drop_table("vpn_server_settings")
