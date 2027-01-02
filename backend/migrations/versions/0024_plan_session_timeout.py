"""Add the standard RADIUS Session-Timeout plan attribute."""
from alembic import op
import sqlalchemy as sa

revision = "0024_plan_session_timeout"
down_revision = "0023_resellers_prepaid_vouchers"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("plans"):
        raise RuntimeError("plans table is required")
    columns = {item["name"] for item in inspector.get_columns("plans")}
    if "session_timeout" not in columns:
        op.add_column("plans", sa.Column("session_timeout", sa.Integer(), nullable=False, server_default="0"))


def downgrade():
    raise RuntimeError("RADIUS Session-Timeout plan policy is retained in production.")
