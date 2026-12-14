"""Индекс reports_report.detection_date.

В Django-схеме его нет, а все списки, аналитика и ежемесячный отчёт фильтруют по этому полю.
Дополнительный индекс Django-проекту не мешает.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-11
"""
from alembic import op

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None

INDEX = 'reports_report_detection_date_idx'


def upgrade():
    op.create_index(INDEX, 'reports_report', ['detection_date'], if_not_exists=True)


def downgrade():
    op.drop_index(INDEX, table_name='reports_report', if_exists=True)
