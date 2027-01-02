"""Add reseller wallets, auditable ledger and prepaid voucher lifecycle."""
from alembic import op
import sqlalchemy as sa

revision = "0023_resellers_prepaid_vouchers"
down_revision = "0022_radius_vendor_attributes"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("plans") or not inspector.has_table("subscribers") or not inspector.has_table("subscriptions"):
        raise RuntimeError("Core subscriber, plan and subscription tables are required")

    if not inspector.has_table("resellers"):
        op.create_table(
            "resellers",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False, unique=True),
            sa.Column("parent_reseller_id", sa.Integer(), sa.ForeignKey("resellers.id"), nullable=True),
            sa.Column("commission_percent", sa.Numeric(5, 2), nullable=False, server_default="0"),
            sa.Column("wallet_balance", sa.Numeric(12, 2), nullable=False, server_default="0"),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_resellers_parent_reseller_id", "resellers", ["parent_reseller_id"])
    if not inspector.has_table("reseller_ledger"):
        op.create_table(
            "reseller_ledger",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("reseller_id", sa.Integer(), sa.ForeignKey("resellers.id"), nullable=False),
            sa.Column("entry_type", sa.String(24), nullable=False),
            sa.Column("amount", sa.Numeric(12, 2), nullable=False),
            sa.Column("balance_after", sa.Numeric(12, 2), nullable=False),
            sa.Column("reference_type", sa.String(32), nullable=False, server_default=""),
            sa.Column("reference_id", sa.Integer(), nullable=True),
            sa.Column("note", sa.String(300), nullable=False, server_default=""),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_reseller_ledger_reseller_id", "reseller_ledger", ["reseller_id"])
        op.create_index("ix_reseller_ledger_created_at", "reseller_ledger", ["created_at"])
    if not inspector.has_table("prepaid_vouchers"):
        op.create_table(
            "prepaid_vouchers",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("code_hash", sa.String(64), nullable=False, unique=True),
            sa.Column("code_last4", sa.String(4), nullable=False),
            sa.Column("plan_id", sa.Integer(), sa.ForeignKey("plans.id"), nullable=False),
            sa.Column("reseller_id", sa.Integer(), sa.ForeignKey("resellers.id"), nullable=True),
            sa.Column("expires_at", sa.DateTime(), nullable=False),
            sa.Column("redeemed_at", sa.DateTime(), nullable=True),
            sa.Column("subscriber_id", sa.Integer(), sa.ForeignKey("subscribers.id"), nullable=True),
            sa.Column("subscription_id", sa.Integer(), sa.ForeignKey("subscriptions.id"), nullable=True),
            sa.Column("radius_synced_at", sa.DateTime(), nullable=True),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_prepaid_vouchers_code_hash", "prepaid_vouchers", ["code_hash"], unique=True)
        op.create_index("ix_prepaid_vouchers_plan_id", "prepaid_vouchers", ["plan_id"])
        op.create_index("ix_prepaid_vouchers_reseller_id", "prepaid_vouchers", ["reseller_id"])
        op.create_index("ix_prepaid_vouchers_expires_at", "prepaid_vouchers", ["expires_at"])


def downgrade():
    raise RuntimeError("Reseller financial records and voucher redemption history are retained in production.")
