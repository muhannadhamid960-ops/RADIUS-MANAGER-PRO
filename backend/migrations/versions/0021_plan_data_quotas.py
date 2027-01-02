"""Add plan data quotas and subscription FUP state."""
from alembic import op
import sqlalchemy as sa

revision = "0021_plan_data_quotas"
down_revision = "0020_expiration_enforcement"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("plans") or not inspector.has_table("subscriptions"):
        raise RuntimeError("plans and subscriptions tables must exist before adding quota enforcement")
    plan_columns = {item["name"] for item in inspector.get_columns("plans")}
    for name, column in (
        ("daily_quota_bytes", sa.Column("daily_quota_bytes", sa.BigInteger(), nullable=False, server_default="0")),
        ("monthly_quota_bytes", sa.Column("monthly_quota_bytes", sa.BigInteger(), nullable=False, server_default="0")),
        ("fup_download_mbps", sa.Column("fup_download_mbps", sa.Integer(), nullable=False, server_default="0")),
        ("fup_upload_mbps", sa.Column("fup_upload_mbps", sa.Integer(), nullable=False, server_default="0")),
    ):
        if name not in plan_columns:
            op.add_column("plans", column)
    subscription_columns = {item["name"] for item in sa.inspect(bind).get_columns("subscriptions")}
    if "fup_applied" not in subscription_columns:
        op.add_column("subscriptions", sa.Column("fup_applied", sa.Boolean(), nullable=False, server_default=sa.false()))
    if "fup_updated_at" not in subscription_columns:
        op.add_column("subscriptions", sa.Column("fup_updated_at", sa.DateTime(), nullable=True))


def downgrade():
    raise RuntimeError("Quota and FUP audit state is retained in production.")
