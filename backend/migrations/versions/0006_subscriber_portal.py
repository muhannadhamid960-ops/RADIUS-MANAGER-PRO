"""Add subscriber portal credentials and renewal requests."""
from alembic import op
import sqlalchemy as sa
revision = "0006_subscriber_portal"
down_revision = "0005_notifications"
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("subscriber_portal_credentials"):
        op.create_table("subscriber_portal_credentials",
            sa.Column("id",sa.Integer(),primary_key=True),
            sa.Column("subscriber_id",sa.Integer(),sa.ForeignKey("subscribers.id"),nullable=False,unique=True),
            sa.Column("password_hash",sa.String(512),nullable=False),
            sa.Column("updated_at",sa.DateTime(),nullable=False))
        op.create_index("ix_subscriber_portal_credentials_subscriber_id","subscriber_portal_credentials",["subscriber_id"],unique=True)
    if not inspector.has_table("portal_renewal_requests"):
        op.create_table("portal_renewal_requests",
            sa.Column("id",sa.Integer(),primary_key=True),
            sa.Column("subscriber_id",sa.Integer(),sa.ForeignKey("subscribers.id"),nullable=False),
            sa.Column("note",sa.String(300),nullable=False,server_default=""),
            sa.Column("status",sa.String(20),nullable=False,server_default="pending"),
            sa.Column("requested_at",sa.DateTime(),nullable=False),
            sa.Column("handled_by",sa.String(64),nullable=False,server_default=""),
            sa.Column("handled_at",sa.DateTime(),nullable=True))
        op.create_index("ix_portal_renewal_requests_subscriber_id","portal_renewal_requests",["subscriber_id"])
        op.create_index("ix_portal_renewal_requests_status","portal_renewal_requests",["status"])
        op.create_index("ix_portal_renewal_requests_requested_at","portal_renewal_requests",["requested_at"])

def downgrade():
    # Preserve portal credentials and request history during rollback.
    pass
