"""Telegram и MAX: привязанные учётные записи мессенджеров и отправленные им запросы

Revision ID: 0007
Revises: 0006
"""
import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "messenger_links",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("external_id", sa.String(64), nullable=False),
        sa.Column("name", sa.String(128), nullable=False, server_default=""),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("kind", "external_id"),
    )
    op.add_column("auth_requests", sa.Column("message_ref", sa.String(128)))
    op.create_index("ix_auth_requests_message", "auth_requests", ["id"], postgresql_where=sa.text("message_ref <> ''"))


def downgrade() -> None:
    op.drop_index("ix_auth_requests_message", table_name="auth_requests")
    op.drop_column("auth_requests", "message_ref")
    op.drop_table("messenger_links")
