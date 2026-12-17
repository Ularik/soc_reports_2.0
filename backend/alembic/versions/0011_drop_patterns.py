"""Удаление справочника шаблонов атак (reports_pattern) и reports_report.pattern_id.

Форма отчёта больше не заполняется шаблоном: по типу угрозы она берёт данные последнего отчёта
или инцидента с тем же типом (GET /api/reports/prefill). Шаблоны удаляются без переноса —
перед миграцией сделайте бэкап (pg_dump), если они нужны.

При откате таблица и колонка создаются заново пустыми.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-17
"""
import sqlalchemy as sa
from alembic import op

revision = '0011'
down_revision = '0010'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
FK_NAME = 'reports_report_pattern_id_643388cc_fk_reports_pattern_id'
INDEX_NAME = 'reports_report_pattern_id_643388cc'


def upgrade():
    op.drop_index(INDEX_NAME, table_name='reports_report')
    with op.batch_alter_table('reports_report') as batch:
        batch.drop_constraint(FK_NAME, type_='foreignkey')
        batch.drop_column('pattern_id')
    op.drop_table('reports_pattern')


def downgrade():
    # как в 0001 (схема Django-проекта)
    op.create_table(
        'reports_pattern',
        sa.Column('id', BigId, sa.Identity(), primary_key=True),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('attack_type', sa.String(100), nullable=True),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('methods', sa.String(200), nullable=True),
        sa.Column('detection_tool', sa.String(10), nullable=True),
        sa.Column('protocols_ports', sa.String(100), nullable=False),
        sa.Column('risk_assessment', sa.String(12), nullable=False),
        sa.Column('potential_impact', sa.Text(), nullable=True),
        sa.Column('data_or_payload', sa.Text(), nullable=True),
        sa.Column('response_actions', sa.Text(), nullable=True),
        sa.Column('country', sa.String(100), nullable=True),
        sa.PrimaryKeyConstraint('id', name='reports_pattern_pkey'),
    )
    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('pattern_id', BigId, nullable=True))
        batch.create_foreign_key(FK_NAME, 'reports_pattern', ['pattern_id'], ['id'],
                                 deferrable=True, initially='DEFERRED')
    op.create_index(INDEX_NAME, 'reports_report', ['pattern_id'])
