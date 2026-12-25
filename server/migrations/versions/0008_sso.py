"""Единый вход: приложения OpenID Connect и SAML, способ и время подтверждения сессии кабинета

Revision ID: 0008
Revises: 0007
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sso_apps",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("resource_id", sa.Uuid(), sa.ForeignKey("resources.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("protocol", sa.String(8), nullable=False),
        sa.Column("client_id", sa.String(512), nullable=False, unique=True),
        sa.Column("secret_hash", sa.String(64)),
        sa.Column("redirect_uris", JSONB(), nullable=False),
        sa.Column("launch_url", sa.String(1024), nullable=False, server_default=""),
        sa.Column("name_id", sa.String(16), nullable=False, server_default="login"),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.add_column("admin_sessions", sa.Column("method", sa.String(16)))
    op.add_column("admin_sessions", sa.Column("confirmed_at", sa.DateTime(timezone=True)))
    op.add_column("one_time_tokens", sa.Column("data", JSONB()))


def downgrade() -> None:
    op.drop_column("one_time_tokens", "data")
    op.drop_column("admin_sessions", "confirmed_at")
    op.drop_column("admin_sessions", "method")
    op.drop_table("sso_apps")
