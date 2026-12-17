"""Атрибуты отчёта (гибридная схема, как у инцидента) вместо статичных полей.

- report_attributes: значения отчёта, не входящие в ключевые поля (страна, CVE, хост, payload, URL, хэши…),
  тех же типов, что и атрибуты инцидента;
- удаляются reports_report.country/cve/host/payload и methods (methods — без переноса: поле убрано совсем).
  Ключевые колонки отчёта (source_ip, destination_ip, destination_port, attack_type, detection_tool)
  остаются: по ним отчёт группируется в инцидент.

Данные переносятся теми же функциями нормализации, что и при создании отчёта: CVE из строки
'CVE-1, CVE-2' — отдельные атрибуты, хост-IP — IP назначения, нераспознанные значения пропускаются.
Атрибуты инцидентов (incident_attributes) уже построены из этих полей миграцией 0008 и не меняются.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-17
"""
from collections import defaultdict

import sqlalchemy as sa
from alembic import op

from app import normalize
from app.services.incidents import InvalidAttribute, normalize_attribute

revision = '0010'
down_revision = '0009'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
BATCH = 1000

reports = sa.table(
    'reports_report',
    sa.column('id', BigId), sa.column('country', sa.String), sa.column('cve', sa.String),
    sa.column('host', sa.String), sa.column('payload', sa.Text), sa.column('methods', sa.String),
)
attributes = sa.table(
    'report_attributes',
    sa.column('id', BigId), sa.column('report_id', BigId), sa.column('type', sa.String),
    sa.column('value', sa.Text), sa.column('value_normalized', sa.String), sa.column('comment', sa.Text),
)


def _report_values(country, cve, host, payload):
    """[(тип, значение)] старых полей отчёта, в порядке, в котором они шли в форме."""
    values = [('country', country)]
    values += [('vulnerability', item) for item in normalize.cve_ids(cve)]
    values += [('hostname', host), ('payload', (payload or '').strip())]
    return [(type_, value) for type_, value in values if value and value.strip()]


def _copy_to_attributes(conn):
    query = sa.select(reports.c.id, reports.c.country, reports.c.cve, reports.c.host, reports.c.payload).where(
        sa.or_(*(sa.func.coalesce(column, '') != '' for column in
                 (reports.c.country, reports.c.cve, reports.c.host, reports.c.payload)))
    ).order_by(reports.c.id)
    batch = []
    for report_id, country, cve, host, payload in conn.execute(query):
        seen = set()
        for type_, value in _report_values(country, cve, host, payload):
            try:
                type_, shown, normalized = normalize_attribute(type_, value)
            except InvalidAttribute:
                continue
            if (type_, normalized) not in seen:
                seen.add((type_, normalized))
                batch.append({'report_id': report_id, 'type': type_, 'value': shown,
                              'value_normalized': normalized, 'comment': ''})
        if len(batch) >= BATCH:
            conn.execute(attributes.insert(), batch)
            batch = []
    if batch:
        conn.execute(attributes.insert(), batch)


def _copy_from_attributes(conn):
    """Обратно в поля: первая страна и хост, CVE через запятую (до 50 символов), payload построчно.
    Остальные атрибуты (URL, хэши…) и methods теряются."""
    values = defaultdict(lambda: defaultdict(list))
    query = sa.select(attributes.c.report_id, attributes.c.type, attributes.c.value).order_by(attributes.c.id)
    for report_id, type_, value in conn.execute(query):
        values[report_id][type_].append(value)
    rows = [{
        'rid': report_id,
        'country': next(iter(by_type['country']), None),
        'cve': ', '.join(by_type['vulnerability'])[:50] or None,
        # хост-IP при переносе стал ip-dst (IP назначения отчёта атрибутом не дублируется)
        'host': (next(iter(by_type['hostname'] + by_type['ip-dst']), '') or '')[:50] or None,
        'payload': '\n'.join(by_type['payload']),
    } for report_id, by_type in values.items()]
    update = reports.update().where(reports.c.id == sa.bindparam('rid')).values(
        country=sa.bindparam('country'), cve=sa.bindparam('cve'), host=sa.bindparam('host'),
        payload=sa.bindparam('payload'))
    for start in range(0, len(rows), BATCH):
        conn.execute(update, rows[start:start + BATCH])


def upgrade():
    op.create_table(
        'report_attributes',
        sa.Column('id', BigId, sa.Identity(), primary_key=True),
        sa.Column('report_id', BigId, nullable=False),
        sa.Column('type', sa.String(50), nullable=False),
        sa.Column('value', sa.Text(), nullable=False),
        sa.Column('value_normalized', sa.String(255), nullable=False),
        sa.Column('comment', sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint('id', name='report_attributes_pkey'),
        sa.ForeignKeyConstraint(['report_id'], ['reports_report.id'], name='report_attributes_report_id_fkey',
                                ondelete='CASCADE'),
        sa.UniqueConstraint('report_id', 'type', 'value_normalized',
                            name='report_attributes_report_id_type_value_normalized_key'),
    )
    _copy_to_attributes(op.get_bind())

    with op.batch_alter_table('reports_report') as batch:
        batch.drop_column('country')
        batch.drop_column('cve')
        batch.drop_column('host')
        batch.drop_column('payload')
        batch.drop_column('methods')


def downgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('country', sa.String(100), nullable=True))
        batch.add_column(sa.Column('cve', sa.String(50), nullable=True))
        batch.add_column(sa.Column('host', sa.String(50), nullable=True))
        # methods не восстанавливается — колонка возвращается пустой
        batch.add_column(sa.Column('methods', sa.String(200), nullable=False, server_default=''))
        batch.add_column(sa.Column('payload', sa.Text(), nullable=False, server_default=''))
    _copy_from_attributes(op.get_bind())
    op.drop_table('report_attributes')
