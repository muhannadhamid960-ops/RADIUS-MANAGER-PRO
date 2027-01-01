"""Add operating expenses for cashbox and financial reporting."""
from alembic import op
import sqlalchemy as sa

revision = "0003_expenses"
down_revision = "0002_staff_audit"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table(
        "expenses",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("category", sa.String(80), nullable=False),
        sa.Column("description", sa.String(240), nullable=False, server_default=""),
        sa.Column("amount", sa.Numeric(12, 2), nullable=False),
        sa.Column("method", sa.String(30), nullable=False, server_default="cash"),
        sa.Column("reference", sa.String(120), nullable=False, server_default=""),
        sa.Column("expense_date", sa.Date(), nullable=False),
        sa.Column("created_by", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_expenses_category", "expenses", ["category"])
    op.create_index("ix_expenses_expense_date", "expenses", ["expense_date"])

def downgrade():
    # Preserve financial records during production rollback.
    pass
