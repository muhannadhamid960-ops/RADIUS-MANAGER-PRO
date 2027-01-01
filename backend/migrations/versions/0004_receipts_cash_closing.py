"""Add payment receipts and immutable daily cash closings."""
from alembic import op
import sqlalchemy as sa

revision = "0004_receipts_cash_closing"
down_revision = "0003_expenses"
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("payment_receipts"):
        op.create_table(
            "payment_receipts",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("payment_id", sa.Integer(), sa.ForeignKey("payments.id"), nullable=False, unique=True),
            sa.Column("receipt_number", sa.String(40), nullable=False, unique=True),
            sa.Column("issued_by", sa.String(64), nullable=False),
            sa.Column("issued_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_payment_receipts_payment_id", "payment_receipts", ["payment_id"], unique=True)
        op.create_index("ix_payment_receipts_receipt_number", "payment_receipts", ["receipt_number"], unique=True)
    if not inspector.has_table("cash_closings"):
        op.create_table(
            "cash_closings",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("closing_date", sa.Date(), nullable=False, unique=True),
            sa.Column("cash_received", sa.Numeric(12, 2), nullable=False),
            sa.Column("cash_expenses", sa.Numeric(12, 2), nullable=False),
            sa.Column("expected_cash", sa.Numeric(12, 2), nullable=False),
            sa.Column("counted_cash", sa.Numeric(12, 2), nullable=False),
            sa.Column("difference", sa.Numeric(12, 2), nullable=False),
            sa.Column("note", sa.String(300), nullable=False, server_default=""),
            sa.Column("created_by", sa.String(64), nullable=False),
            sa.Column("created_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_cash_closings_closing_date", "cash_closings", ["closing_date"], unique=True)

def downgrade():
    # Keep receipts and cash-closing history intact during rollback.
    pass
