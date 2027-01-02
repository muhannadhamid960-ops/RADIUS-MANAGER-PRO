"""Store encrypted remote VPN connection profiles for MikroTik routers."""
from alembic import op
import sqlalchemy as sa

revision = "0009_vpn_profiles"
down_revision = "0008_login_attempts"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("vpn_profiles"):
        op.create_table(
            "vpn_profiles",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("router_id", sa.Integer(), sa.ForeignKey("mikrotik_routers.id"), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("protocol", sa.String(length=20), nullable=False),
            sa.Column("endpoint", sa.String(length=255), nullable=False),
            sa.Column("endpoint_port", sa.Integer(), nullable=False),
            sa.Column("interface_address", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("allowed_addresses", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("server_public_key", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("encrypted_credentials", sa.String(length=4096), nullable=False),
            sa.Column("status", sa.String(length=20), nullable=False, server_default="draft"),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
    indexes = {item["name"] for item in sa.inspect(bind).get_indexes("vpn_profiles")}
    if "ix_vpn_profiles_router_id" not in indexes:
        op.create_index("ix_vpn_profiles_router_id", "vpn_profiles", ["router_id"])
    if "ix_vpn_profiles_protocol" not in indexes:
        op.create_index("ix_vpn_profiles_protocol", "vpn_profiles", ["protocol"])
    if "ix_vpn_profiles_status" not in indexes:
        op.create_index("ix_vpn_profiles_status", "vpn_profiles", ["status"])


def downgrade():
    op.drop_table("vpn_profiles")
