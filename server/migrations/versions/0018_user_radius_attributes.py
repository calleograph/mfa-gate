"""Атрибуты ответа RADIUS у сотрудника и пауза перед отказом у клиента RADIUS

Revision ID: 0018
Revises: 0017
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("radius_attributes", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("radius_clients", sa.Column("reject_delay", sa.Integer(), nullable=False, server_default=sa.text("0")))


def downgrade() -> None:
    op.drop_column("radius_clients", "reject_delay")
    op.drop_column("users", "radius_attributes")
