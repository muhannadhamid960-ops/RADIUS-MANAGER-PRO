"""Recreate VPN schema retired by 0017, using the restored application metadata."""
from alembic import op
import sqlalchemy as sa
from app.main import Base

revision = "0018_restore_vpn_module"
down_revision = "0017_remove_vpn_module"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    # Recreate VPN-owned tables from the same ORM metadata as the API.
    # Existing application tables and their data are left untouched.
    Base.metadata.create_all(bind=bind, checkfirst=True)

    # create_all does not add columns to tables that already existed before 0017.
    for table_name in ("mikrotik_routers", "staff_users"):
        model_table = Base.metadata.tables[table_name]
        existing = {item["name"] for item in sa.inspect(bind).get_columns(table_name)}
        for column in model_table.columns:
            if column.name in existing or column.primary_key:
                continue
            server_default = column.server_default
            if server_default is None and not column.nullable and column.default is not None:
                value = column.default.arg
                if not callable(value):
                    if isinstance(value, bool):
                        value = "1" if value else "0"
                    server_default = sa.text(str(value) if isinstance(value, (int, float)) else "'" + str(value).replace("'", "''") + "'")
            op.add_column(
                table_name,
                sa.Column(
                    column.name,
                    column.type,
                    nullable=column.nullable,
                    server_default=server_default,
                ),
            )
            existing.add(column.name)

    # Recreate regular ORM indexes and named uniqueness guards after restoring columns.
    for table_name in ("mikrotik_routers", "staff_users"):
        for index in Base.metadata.tables[table_name].indexes:
            index.create(bind=bind, checkfirst=True)

    unique_indexes = {
        "mikrotik_routers": (
            ("uq_mikrotik_routers_vpn_ip", ("vpn_ip",)),
            ("uq_mikrotik_routers_remote_api_port", ("remote_api_port",)),
            ("uq_mikrotik_routers_remote_winbox_port", ("remote_winbox_port",)),
        ),
        "staff_users": (
            ("uq_staff_users_vpn_ip", ("vpn_ip",)),
            ("uq_staff_users_remote_api_port", ("remote_api_port",)),
            ("uq_staff_users_remote_winbox_port", ("remote_winbox_port",)),
        ),
    }
    for table_name, definitions in unique_indexes.items():
        existing_indexes = {item["name"] for item in sa.inspect(bind).get_indexes(table_name)}
        for name, columns in definitions:
            if name not in existing_indexes:
                op.create_index(name, table_name, list(columns), unique=True)


def downgrade():
    raise RuntimeError("VPN restoration is intentionally forward-only; do not remove production VPN data.")
