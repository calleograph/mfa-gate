"""Проверка браузера перед входом: погашенные задачи (одноразовость)

Revision ID: 0025
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0021"   # принимающий сборку цепочки поправит родителя
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "pow_spent",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_pow_spent_expires_at", "pow_spent", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_pow_spent_expires_at", table_name="pow_spent")
    op.drop_table("pow_spent")
