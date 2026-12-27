"""Код по SMS: сколько раз по запросу вводили неверный код

Revision ID: 0016
Revises: 0015
"""
import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("auth_requests", sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    op.execute("DELETE FROM settings WHERE key IN ('sms', 'cluster')")
    op.execute("UPDATE auth_requests SET status = 'expired', reason = 'push_expired', decided_at = now() WHERE status = 'pending' AND method = 'sms'")
    op.drop_column("auth_requests", "attempts")
