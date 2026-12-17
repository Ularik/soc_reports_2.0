"""Удаление полей отчёта «Протоколы и порты» (protocols_ports) и «Потенциальные последствия» (potential_impact).

Значения удаляются без переноса — перед миграцией сделайте бэкап (pg_dump), если они нужны.
При откате колонки создаются заново пустыми.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-17
"""
import sqlalchemy as sa
from alembic import op

revision = '0012'
down_revision = '0011'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.drop_column('protocols_ports')
        batch.drop_column('potential_impact')


def downgrade():
    # как в 0001 (схема Django-проекта): NOT NULL, у существующих отчётов — пустая строка
    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('protocols_ports', sa.String(200), nullable=False, server_default=''))
        batch.add_column(sa.Column('potential_impact', sa.Text(), nullable=False, server_default=''))
