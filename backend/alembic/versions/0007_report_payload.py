"""Отдельное поле payload у отчёта (форма создания инцидента: Data и Payload раздельно).

У старых отчётов пустое: их payload по-прежнему лежит в data_or_payload.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-16
"""
import sqlalchemy as sa
from alembic import op

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('payload', sa.Text(), nullable=False, server_default=''))


def downgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.drop_column('payload')
