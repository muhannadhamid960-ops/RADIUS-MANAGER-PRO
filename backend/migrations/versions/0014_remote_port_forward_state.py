"""Track explicit remote port-forward activation state."""
from alembic import op
import sqlalchemy as sa

revision = "0014_remote_port_forward_state"
down_revision = "0013_router_remote_vpn"
branch_labels = None
depends_on = None


def upgrade():
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns("mikrotik_routers")}
    if "remote_forward_active" not in columns:
        op.add_column("mikrotik_routers", sa.Column("remote_forward_active", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade():
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns("mikrotik_routers")}
    if "remote_forward_active" in columns:
        op.drop_column("mikrotik_routers", "remote_forward_active")
