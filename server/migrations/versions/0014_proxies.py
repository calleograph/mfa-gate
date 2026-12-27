"""Посредник LDAP: его клиенты; проверка пароля RADIUS-клиента на другом RADIUS-сервере

Revision ID: 0014
Revises: 0013
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ldap_proxy_clients", sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("resource_id", sa.Uuid(), sa.ForeignKey("resources.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("directory_id", sa.Uuid(), sa.ForeignKey("ldap_directories.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("name", sa.String(255), nullable=False), sa.Column("addresses", JSONB(), nullable=False),
        sa.Column("service_accounts", JSONB(), nullable=False), sa.Column("allow_plain", sa.Boolean(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False), sa.Column("last_seen_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()))
    op.add_column("radius_clients", sa.Column("upstream", JSONB()))


def downgrade() -> None:
    op.execute("DELETE FROM radius_clients WHERE first_factor = 'radius'")   # прежний код проверял бы их пароль сам
    op.drop_column("radius_clients", "upstream")
    op.drop_table("ldap_proxy_clients")
