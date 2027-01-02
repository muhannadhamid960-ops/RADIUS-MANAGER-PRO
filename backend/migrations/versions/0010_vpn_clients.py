"""Create independent VPN client records while preserving legacy profiles."""
from alembic import op
import sqlalchemy as sa

revision = "0010_vpn_clients"
down_revision = "0009_vpn_profiles"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("vpn_clients"):
        op.create_table(
            "vpn_clients",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("router_id", sa.Integer(), sa.ForeignKey("mikrotik_routers.id"), nullable=False),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("protocol", sa.String(20), nullable=False),
            sa.Column("client_type", sa.String(20), nullable=False, server_default="managed_nas"),
            sa.Column("tunnel_ip", sa.String(45), nullable=False),
            sa.Column("endpoint", sa.String(255), nullable=False),
            sa.Column("endpoint_port", sa.Integer(), nullable=False),
            sa.Column("server_public_key", sa.String(128), nullable=False, server_default=""),
            sa.Column("client_public_key", sa.String(128), nullable=False, server_default=""),
            sa.Column("encrypted_credentials", sa.String(4096), nullable=False),
            sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
            sa.Column("created_at", sa.DateTime(), nullable=False),
            sa.UniqueConstraint("protocol", "tunnel_ip", name="uq_vpn_clients_protocol_tunnel_ip"),
        )
    indexes = {item["name"] for item in sa.inspect(bind).get_indexes("vpn_clients")}
    for name, column in [
        ("ix_vpn_clients_router_id", "router_id"),
        ("ix_vpn_clients_protocol", "protocol"),
        ("ix_vpn_clients_client_type", "client_type"),
        ("ix_vpn_clients_status", "status"),
    ]:
        if name not in indexes:
            op.create_index(name, "vpn_clients", [column])


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("vpn_clients"):
        indexes = {item["name"] for item in sa.inspect(bind).get_indexes("vpn_clients")}
        for name in ("ix_vpn_clients_status", "ix_vpn_clients_client_type",
                     "ix_vpn_clients_protocol", "ix_vpn_clients_router_id"):
            if name in indexes:
                op.drop_index(name, table_name="vpn_clients")
        op.drop_table("vpn_clients")
