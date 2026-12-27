"""Единый вход: свои атрибуты SAML и адрес выхода; параметры аппаратных токенов

Revision ID: 0013
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0013"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sso_apps", sa.Column("attributes", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))
    op.add_column("sso_apps", sa.Column("logout_url", sa.String(1024), nullable=False, server_default=""))
    op.add_column("totp_factors", sa.Column("params", JSONB()))


def downgrade() -> None:
    op.execute("DELETE FROM totp_factors WHERE params IS NOT NULL")   # прежний код проверял бы их неверно
    op.drop_column("totp_factors", "params")
    op.drop_column("sso_apps", "logout_url")
    op.drop_column("sso_apps", "attributes")
