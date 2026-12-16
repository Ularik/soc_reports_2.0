"""Отправка отчёта во внешние сервисы по желанию.

auto_send — отправлять ли отчёт автоматически (в базу киберугроз при создании, в cert.gov.kg при
скачивании PDF). У отчётов, созданных вместе с инцидентом напрямую, false: их отправляют кнопкой.
database_gov_sent_at / cert_gov_sent_at — время последней успешной отправки (у старых отчётов пустое).

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-16
"""
import sqlalchemy as sa
from alembic import op

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('auto_send', sa.Boolean(), nullable=False, server_default=sa.true()))
        batch.add_column(sa.Column('database_gov_sent_at', sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column('cert_gov_sent_at', sa.DateTime(timezone=True), nullable=True))


def downgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.drop_column('cert_gov_sent_at')
        batch.drop_column('database_gov_sent_at')
        batch.drop_column('auto_send')
