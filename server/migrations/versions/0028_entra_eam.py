"""Microsoft Entra ID как внешний метод второго фактора: настройки (одна строка, по умолчанию выключено)

Revision ID: 0028
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = "0028"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "entra_eam",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default=""),
        sa.Column("client_id", sa.String(64), nullable=False, server_default=""),
        sa.Column("match_claim", sa.String(32), nullable=False, server_default="preferred_username"),
        sa.Column("match_field", sa.String(8), nullable=False, server_default="email"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )


def downgrade() -> None:
    op.drop_table("entra_eam")
