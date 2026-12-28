"""Атрибуты RADIUS из каталога: пары домена и значения, сохранённые у сотрудника

Revision ID: 0021
Revises: 0019
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0021"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ldap_directories", sa.Column("radius_map", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))
    op.add_column("users", sa.Column("directory_radius_attributes", JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")))


def downgrade() -> None:
    op.drop_column("users", "directory_radius_attributes")
    op.drop_column("ldap_directories", "radius_map")
