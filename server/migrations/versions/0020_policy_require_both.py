"""Правило «код и подтверждение на телефоне» (require_both) и отметка принятого кода у транзакции

Revision ID: 0020
Revises: 0019
"""
import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("policies", sa.Column("require_both", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("auth_requests", sa.Column("code_ok", sa.Boolean(), nullable=False, server_default=sa.text("false")))


def downgrade() -> None:
    # старая версия не знает требования: правило с ним стало бы обычным вторым фактором, поэтому такие правила выключаем
    op.execute("UPDATE policies SET enabled = false WHERE require_both")
    op.drop_column("auth_requests", "code_ok")
    op.drop_column("policies", "require_both")
