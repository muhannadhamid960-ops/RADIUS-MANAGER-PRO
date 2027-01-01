"""Add a singleton mutex row to serialize cashbox operations."""
from alembic import op
import sqlalchemy as sa

revision = "0007_cashbox_mutex"
down_revision = "0006_subscriber_portal"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("cashbox_mutex"):
        op.create_table(
            "cashbox_mutex",
            sa.Column("id", sa.Integer(), primary_key=True),
        )
    bind.execute(sa.text("INSERT INTO cashbox_mutex (id) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM cashbox_mutex WHERE id = 1)"))


def downgrade():
    # The mutex contains no business data; removing it does not affect cash history.
    op.drop_table("cashbox_mutex")
