"""Add per-router remote Winbox forwarding toggle."""
from alembic import op
import sqlalchemy as sa

revision = "0016_remote_winbox_enabled"
down_revision = "0015_remote_access_source_cidr"
branch_labels = None
depends_on = None


def upgrade():
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns("mikrotik_routers")}
    if "remote_winbox_enabled" not in columns:
        op.add_column("mikrotik_routers", sa.Column("remote_winbox_enabled", sa.Boolean(), nullable=False, server_default=sa.true()))


def downgrade():
    columns = {item["name"] for item in sa.inspect(op.get_bind()).get_columns("mikrotik_routers")}
    if "remote_winbox_enabled" in columns:
        op.drop_column("mikrotik_routers", "remote_winbox_enabled")
