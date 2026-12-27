"""Единый вход: свои атрибуты SAML и адрес выхода; параметры аппаратных токенов; ключи безопасности

Revision ID: 0013
Revises: 0012
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sso_apps", sa.Column("attributes", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))
    op.add_column("sso_apps", sa.Column("logout_url", sa.String(1024), nullable=False, server_default=""))
    op.create_table(
        "security_keys", sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("name", sa.String(128), nullable=False), sa.Column("rp_id", sa.String(255), nullable=False),
        sa.Column("credential_id", sa.String(64), nullable=False, unique=True), sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), nullable=False), sa.Column("last_used_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()))
    op.add_column("totp_factors", sa.Column("params", JSONB()))


def downgrade() -> None:
    op.execute("DELETE FROM totp_factors WHERE params IS NOT NULL")   # прежний код проверял бы их неверно
    op.drop_column("totp_factors", "params")
    op.drop_table("security_keys")
    op.drop_column("sso_apps", "logout_url")
    op.drop_column("sso_apps", "attributes")
