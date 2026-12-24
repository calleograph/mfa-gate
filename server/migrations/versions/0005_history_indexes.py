"""индексы истории входов и очереди push: очистка по сроку, списки и каскадное удаление без полного просмотра таблиц

Revision ID: 0005
Revises: 0004
"""
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_auth_requests_created_at", "auth_requests", ["created_at"])
    op.create_index("ix_push_outbox_auth_request_id", "push_outbox", ["auth_request_id"])
    op.create_index("ix_push_outbox_queued", "push_outbox", ["id"], postgresql_where=sa.text("status = 'queued'"))


def downgrade() -> None:
    op.drop_index("ix_push_outbox_queued", table_name="push_outbox")
    op.drop_index("ix_push_outbox_auth_request_id", table_name="push_outbox")
    op.drop_index("ix_auth_requests_created_at", table_name="auth_requests")
