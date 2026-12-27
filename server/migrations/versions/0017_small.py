"""Срок сеанса кабинета по группе и свои поля сотрудника

Revision ID: 0017
Revises: 0016
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("groups", sa.Column("session_minutes", sa.Integer(), nullable=True))
    op.add_column("users", sa.Column("extra", JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))


def downgrade() -> None:
    op.execute("DELETE FROM totp_factors WHERE params->>'period' = '0'")   # токены по счётчику прежняя версия проверить не сможет
    op.drop_column("users", "extra")
    op.drop_column("groups", "session_minutes")
