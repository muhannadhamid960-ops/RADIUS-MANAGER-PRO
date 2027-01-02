"""Persist VPN peer traffic counters and latest WireGuard handshake."""
from alembic import op
import sqlalchemy as sa

revision = "0019_vpn_telemetry"
down_revision = "0018_restore_vpn_module"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("vpn_clients"):
        raise RuntimeError("vpn_clients table is missing; apply 0018_restore_vpn_module first")
    columns = {item["name"] for item in sa.inspect(bind).get_columns("vpn_clients")}
    if "rx_bytes" not in columns:
        op.add_column("vpn_clients", sa.Column("rx_bytes", sa.BigInteger(), nullable=False, server_default="0"))
    if "tx_bytes" not in columns:
        op.add_column("vpn_clients", sa.Column("tx_bytes", sa.BigInteger(), nullable=False, server_default="0"))
    if "last_handshake_at" not in columns:
        op.add_column("vpn_clients", sa.Column("last_handshake_at", sa.DateTime(), nullable=True))


def downgrade():
    raise RuntimeError("VPN telemetry migration is forward-only to protect production peer history.")
