"""Устройство в запросе входа: браузер и ОС или Calling-Station-Id

Revision ID: 0029
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_requests", sa.Column("device", sa.String(255), nullable=True))


def downgrade() -> None:
    op.drop_column("auth_requests", "device")
