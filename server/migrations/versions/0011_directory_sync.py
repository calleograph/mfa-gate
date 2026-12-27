"""Смена доменного пароля в кабинете, синхронизация пользователей с группами каталога

Revision ID: 0011
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0011"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ldap_directories", sa.Column("password_change", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("ldap_directories", sa.Column("password_reset", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("ldap_directories", sa.Column("sync_groups", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("ldap_directories", sa.Column("sync_hours", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("ldap_directories", sa.Column("sync_disable", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("ldap_directories", sa.Column("sync_max_loss", sa.Integer(), nullable=False, server_default="20"))
    op.add_column("ldap_directories", sa.Column("sync_at", sa.DateTime(timezone=True)))
    op.add_column("ldap_directories", sa.Column("sync_result", JSONB()))
    op.add_column("users", sa.Column("disabled_by_sync", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.execute("DELETE FROM admin_sessions WHERE kind IN ('expired', 'reset')")
    op.drop_column("users", "disabled_by_sync")
    for name in ("sync_result", "sync_at", "sync_max_loss", "sync_disable", "sync_hours", "sync_groups", "password_reset", "password_change"):
        op.drop_column("ldap_directories", name)
