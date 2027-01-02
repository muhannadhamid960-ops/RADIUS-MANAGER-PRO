"""Add separate SSTP certificate private-key path."""
from alembic import op
import sqlalchemy as sa

revision = "0012_vpn_sstp_key_path"
down_revision = "0011_vpn_server_settings"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("vpn_server_settings")}
    if "certificate_key_path" not in columns:
        op.add_column("vpn_server_settings", sa.Column("certificate_key_path", sa.String(512), nullable=False, server_default=""))


def downgrade():
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("vpn_server_settings")}
    if "certificate_key_path" in columns:
        op.drop_column("vpn_server_settings", "certificate_key_path")
