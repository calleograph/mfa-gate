"""Веб-шлюз: публикация внутренних сайтов, каталог по группам, сеансы сайтов

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sso_apps", sa.Column("groups", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("sso_apps", sa.Column("category", sa.String(64), nullable=False, server_default=""))
    op.add_column("sso_apps", sa.Column("gateway", JSONB()))
    op.add_column("admin_sessions", sa.Column("resource_id", sa.Uuid(), sa.ForeignKey("resources.id", ondelete="CASCADE")))
    op.add_column("admin_sessions", sa.Column("parent_id", sa.String(64)))
    op.create_index("ix_admin_sessions_parent_id", "admin_sessions", ["parent_id"])


def downgrade() -> None:
    op.execute("DELETE FROM admin_sessions WHERE kind = 'site'")
    op.execute("DELETE FROM resources WHERE id IN (SELECT resource_id FROM sso_apps WHERE protocol IN ('web', 'rdp', 'ssh'))")
    op.drop_index("ix_admin_sessions_parent_id", "admin_sessions")
    op.drop_column("admin_sessions", "parent_id")
    op.drop_column("admin_sessions", "resource_id")
    op.drop_column("sso_apps", "gateway")
    op.drop_column("sso_apps", "category")
    op.drop_column("sso_apps", "groups")
