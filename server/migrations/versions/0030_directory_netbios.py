"""Краткое (NetBIOS) имя домена у каталога: ActiveSync принимает ДОМЕН\\логин

Revision ID: 0030
Revises: 0029
"""
import sqlalchemy as sa
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ldap_directories", sa.Column("netbios", sa.String(64), nullable=False, server_default=""))


def downgrade() -> None:
    op.drop_column("ldap_directories", "netbios")
