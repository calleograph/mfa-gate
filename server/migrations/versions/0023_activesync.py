"""Почтовые устройства ActiveSync у сайтов с режимом «ActiveSync»: ожидают подтверждения или одобрены

Revision ID: 0023
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "0023"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "activesync_devices",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("resource_id", UUID(as_uuid=True), sa.ForeignKey("resources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", sa.String(64), nullable=False),
        sa.Column("source_ip", sa.String(64)),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("resource_id", "user_id", "device_id"),
    )
    op.create_index("ix_activesync_devices_user_id", "activesync_devices", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_activesync_devices_user_id", table_name="activesync_devices")
    op.drop_table("activesync_devices")
