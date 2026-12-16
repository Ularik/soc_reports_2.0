"""Отправка инцидента в MISP и выбор полей корреляции для отдельного инцидента.

misp_sent_at — время последней успешной отправки события в MISP (пусто — не отправлялся).
correlation_fields — список полей, по которым коррелирует этот инцидент (в приложении и в MISP —
флаг disable_correlation у атрибутов). NULL — действуют общие настройки (таблица correlation_fields).

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-16
"""
import sqlalchemy as sa
from alembic import op

revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('incidents') as batch:
        batch.add_column(sa.Column('misp_sent_at', sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column('correlation_fields', sa.JSON(), nullable=True))


def downgrade():
    with op.batch_alter_table('incidents') as batch:
        batch.drop_column('correlation_fields')
        batch.drop_column('misp_sent_at')
