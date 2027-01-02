"""Persist per-session RADIUS octet baselines and quota deltas."""
from alembic import op
import sqlalchemy as sa

revision = "0025_radius_usage_sampling"
down_revision = "0024_plan_session_timeout"
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("subscribers"):
        raise RuntimeError("subscribers table is required for RADIUS usage sampling")
    if not inspector.has_table("radius_usage_sessions"):
        op.create_table(
            "radius_usage_sessions",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("session_key", sa.String(64), nullable=False, unique=True),
            sa.Column("username", sa.String(64), nullable=False),
            sa.Column("nasipaddress", sa.String(45), nullable=False),
            sa.Column("acctsessionid", sa.String(128), nullable=False),
            sa.Column("last_input_bytes", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("last_output_bytes", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("last_sampled_at", sa.DateTime(), nullable=False),
        )
        op.create_index("ix_radius_usage_sessions_username", "radius_usage_sessions", ["username"])
        op.create_index("ix_radius_usage_sessions_last_sampled_at", "radius_usage_sessions", ["last_sampled_at"])
    if not inspector.has_table("radius_usage_samples"):
        op.create_table(
            "radius_usage_samples",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("session_key", sa.String(64), nullable=False),
            sa.Column("username", sa.String(64), nullable=False),
            sa.Column("sampled_at", sa.DateTime(), nullable=False),
            sa.Column("daily_bytes", sa.BigInteger(), nullable=False, server_default="0"),
            sa.Column("monthly_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        )
        op.create_index("ix_radius_usage_samples_username", "radius_usage_samples", ["username"])
        op.create_index("ix_radius_usage_samples_sampled_at", "radius_usage_samples", ["sampled_at"])
        op.create_index("ix_radius_usage_samples_username_sampled_at", "radius_usage_samples", ["username", "sampled_at"])


def downgrade():
    raise RuntimeError("RADIUS accounting usage history is retained for quota auditability.")
