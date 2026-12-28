"""Вход в кабинет через внешний SAML-поставщик: запросы и принятые утверждения (одноразовость)

Revision ID: 0027
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = "0027"
down_revision = "0021"   # принимающий ветку поправит цепочку при слиянии
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("saml_requests",
                    sa.Column("id", sa.String(64), primary_key=True),
                    sa.Column("browser", sa.String(64), nullable=False),
                    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True))
    op.create_table("saml_assertions",
                    sa.Column("id", sa.String(64), primary_key=True),
                    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True))


def downgrade() -> None:
    op.drop_table("saml_assertions")
    op.drop_table("saml_requests")
