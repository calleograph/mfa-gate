"""Сверка числа при подтверждении на телефоне, свои роли администраторов, настройка фактора в окне VPN

Revision ID: 0015
Revises: 0013
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0015"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("devices", sa.Column("number_match", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("auth_requests", sa.Column("number", sa.SmallInteger()))
    op.add_column("auth_requests", sa.Column("number_tries", sa.SmallInteger(), nullable=False, server_default="0"))
    op.add_column("radius_clients", sa.Column("offer_setup", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        "admin_roles", sa.Column("id", sa.Uuid(), primary_key=True), sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("permissions", JSONB(), nullable=False), sa.Column("group_ids", JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()))


def downgrade() -> None:
    op.execute("UPDATE users SET admin_role = NULL WHERE admin_role IN (SELECT replace(id::text, '-', '') FROM admin_roles)")   # прежний код таких ролей не знает
    op.drop_table("admin_roles")
    op.drop_column("radius_clients", "offer_setup")
    op.drop_column("auth_requests", "number_tries")
    op.drop_column("auth_requests", "number")
    op.drop_column("devices", "number_match")
