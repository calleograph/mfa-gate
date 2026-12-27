"""Условия правил входа (сети, дни, часы, «не спрашивать повторно»), выбор способа по RADIUS

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("policies", sa.Column("networks", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("policies", sa.Column("weekdays", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("policies", sa.Column("time_from", sa.String(5)))
    op.add_column("policies", sa.Column("time_to", sa.String(5)))
    op.add_column("policies", sa.Column("remember_hours", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("radius_clients", sa.Column("ask_method", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("users", sa.Column("remember_from", sa.DateTime(timezone=True)))


def downgrade() -> None:
    # без условий послабление стало бы действовать для всех и всегда
    limited = "networks <> '[]'::jsonb OR weekdays <> '[]'::jsonb OR time_from IS NOT NULL"
    op.execute(f"UPDATE policies SET enabled = false WHERE action = 'allow' AND ({limited})")
    op.execute(f"UPDATE policies SET on_unavailable = 'deny' WHERE {limited}")
    op.drop_column("users", "remember_from")
    op.drop_column("radius_clients", "ask_method")
    for name in ("remember_hours", "time_to", "time_from", "weekdays", "networks"):
        op.drop_column("policies", name)
