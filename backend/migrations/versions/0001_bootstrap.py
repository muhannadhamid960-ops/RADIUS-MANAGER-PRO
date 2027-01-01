"""Bootstrap all current application tables without replacing existing data."""
from alembic import op
from app.main import Base

revision = "0001_bootstrap"
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    Base.metadata.create_all(bind=op.get_bind(), checkfirst=True)

def downgrade():
    # Deliberately non-destructive: production data must never be dropped by a downgrade.
    pass
