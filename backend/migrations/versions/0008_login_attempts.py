"""Persist failed login attempts for staff and subscriber portal throttling."""
from alembic import op
import sqlalchemy as sa

revision = "0008_login_attempts"
down_revision = "0007_cashbox_mutex"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("login_attempts"):
        op.create_table(
            "login_attempts",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("attempt_key", sa.String(length=64), nullable=False),
            sa.Column("attempted_at", sa.DateTime(), nullable=False),
        )
        inspector = sa.inspect(bind)
    existing = {item["name"] for item in inspector.get_indexes("login_attempts")}
    if "ix_login_attempts_attempt_key" not in existing:
        op.create_index("ix_login_attempts_attempt_key", "login_attempts", ["attempt_key"])
    if "ix_login_attempts_attempted_at" not in existing:
        op.create_index("ix_login_attempts_attempted_at", "login_attempts", ["attempted_at"])


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("login_attempts"):
        existing = {item["name"] for item in inspector.get_indexes("login_attempts")}
        if "ix_login_attempts_attempted_at" in existing:
            op.drop_index("ix_login_attempts_attempted_at", table_name="login_attempts")
        if "ix_login_attempts_attempt_key" in existing:
            op.drop_index("ix_login_attempts_attempt_key", table_name="login_attempts")
        op.drop_table("login_attempts")
