"""Условие правила входа по устройству (Calling-Station-Id из RADIUS)

Revision ID: 0019
Revises: 0018
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("policies", sa.Column("devices", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))


def downgrade() -> None:
    # без условия послабление стало бы действовать для всех и всегда, как и при откате условий сетей
    op.execute("UPDATE policies SET enabled = false WHERE action = 'allow' AND devices <> '[]'::jsonb")
    op.execute("UPDATE policies SET on_unavailable = 'deny' WHERE devices <> '[]'::jsonb")
    op.drop_column("policies", "devices")
