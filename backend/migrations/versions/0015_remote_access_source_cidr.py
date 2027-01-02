"""Store the trusted source network for remote router access."""
from alembic import op
import sqlalchemy as sa

revision = "0015_remote_access_source_cidr"
down_revision = "0014_remote_port_forward_state"
branch_labels = None
depends_on = None


def upgrade():
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns("mikrotik_routers")}
    if "remote_access_cidr" not in columns:
        op.add_column("mikrotik_routers", sa.Column("remote_access_cidr", sa.String(64), nullable=False, server_default=""))


def downgrade():
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns("mikrotik_routers")}
    if "remote_access_cidr" in columns:
        op.drop_column("mikrotik_routers", "remote_access_cidr")
