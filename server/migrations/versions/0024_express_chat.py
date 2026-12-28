"""eXpress: адрес личной переписки сотрудника с ботом

Revision ID: 0024
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("messenger_links", sa.Column("chat_id", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("messenger_links", "chat_id")
