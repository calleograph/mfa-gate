"""Вход по Kerberos в личном кабинете: переключатель, область домена и зашифрованный keytab каталога

Revision ID: 0022
Revises: 0021
"""
import sqlalchemy as sa
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ldap_directories", sa.Column("kerberos", sa.Boolean(), nullable=False, server_default=sa.text("false")))
    op.add_column("ldap_directories", sa.Column("kerberos_realm", sa.String(length=255), nullable=True))
    op.add_column("ldap_directories", sa.Column("kerberos_keytab_enc", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("ldap_directories", "kerberos_keytab_enc")
    op.drop_column("ldap_directories", "kerberos_realm")
    op.drop_column("ldap_directories", "kerberos")
