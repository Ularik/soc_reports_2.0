"""«Краткое описание» и «Реагирование» — один атрибут «Комментарий», «Data» — атрибут.

- reports_report.short_description + response_actions -> атрибут comment (описание, пустая строка,
  «Реагирование на инцидент:» и меры); data_or_payload -> атрибут data. У старых отчётов WAF с хостом
  и без атрибута Payload в data_or_payload лежал payload — он становится атрибутом payload, как и
  показывался раньше в PDF;
- те же значения добавляются в атрибуты инцидента отчёта (incident_attributes), чтобы отчёт можно было
  собрать из инцидента; корреляция у них выключена (как у новых атрибутов этих типов);
- колонки short_description, data_or_payload, response_actions удаляются.

Откат возвращает колонки: комментарий — в short_description, Data/payload — в data_or_payload;
атрибуты comment и data удаляются.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-17
"""
import uuid
from collections import defaultdict
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

from app.services.incidents import InvalidAttribute, normalize_attribute

revision = '0013'
down_revision = '0012'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
BATCH = 1000
RESPONSE_HEADER = 'Реагирование на инцидент:'

reports = sa.table(
    'reports_report',
    sa.column('id', BigId), sa.column('incident_id', BigId), sa.column('detection_tool', sa.String),
    sa.column('short_description', sa.Text), sa.column('response_actions', sa.Text),
    sa.column('data_or_payload', sa.Text),
)
report_attributes = sa.table(
    'report_attributes',
    sa.column('id', BigId), sa.column('report_id', BigId), sa.column('type', sa.String),
    sa.column('value', sa.Text), sa.column('value_normalized', sa.String), sa.column('comment', sa.Text),
)
incident_attributes = sa.table(
    'incident_attributes',
    sa.column('id', BigId), sa.column('uuid', sa.Uuid), sa.column('incident_id', BigId),
    sa.column('report_id', BigId), sa.column('type', sa.String), sa.column('value', sa.Text),
    # value_inet (inet в PostgreSQL) не указывается: у этих типов он NULL по умолчанию
    sa.column('value_normalized', sa.String),
    sa.column('correlation_group', sa.String), sa.column('comment', sa.Text), sa.column('to_ids', sa.Boolean),
    sa.column('disable_correlation', sa.Boolean), sa.column('created_at', sa.DateTime(timezone=True)),
)


def comment_text(description, response):
    description, response = (description or '').strip(), (response or '').strip()
    if response:
        response = f'{RESPONSE_HEADER}\n{response}'
    return '\n\n'.join(part for part in (description, response) if part)


def _existing(conn, table, owner_column):
    """{owner_id: {(type, value_normalized)}} — чтобы не вставить повтор."""
    result = defaultdict(set)
    for owner, type_, normalized in conn.execute(
            sa.select(owner_column, table.c.type, table.c.value_normalized)):
        result[owner].add((type_, normalized))
    return result


def _flush(conn, table, rows):
    if rows:
        conn.execute(table.insert(), rows)
        rows.clear()


def _copy_to_attributes(conn):
    in_report = _existing(conn, report_attributes, report_attributes.c.report_id)
    in_incident = _existing(conn, incident_attributes, incident_attributes.c.incident_id)
    now = datetime.now(timezone.utc)
    report_rows, incident_rows = [], []
    query = sa.select(reports.c.id, reports.c.incident_id, reports.c.detection_tool, reports.c.short_description,
                      reports.c.response_actions, reports.c.data_or_payload).order_by(reports.c.id)
    for report_id, incident_id, tool, description, response, data in conn.execute(query):
        types = {type_ for type_, _ in in_report[report_id]}
        # старый отчёт WAF: хост есть (hostname, а хост-IP после 0010 — ip-dst), отдельного payload нет
        legacy_payload = tool == 'WAF' and 'payload' not in types and types & {'hostname', 'ip-dst'}
        values = [('comment', comment_text(description, response)),
                  ('payload' if legacy_payload else 'data', (data or '').strip())]
        for type_, value in values:
            if not value:
                continue
            try:
                type_, shown, normalized = normalize_attribute(type_, value)
            except InvalidAttribute:
                continue
            key = (type_, normalized)
            if key not in in_report[report_id]:
                in_report[report_id].add(key)
                report_rows.append({'report_id': report_id, 'type': type_, 'value': shown,
                                    'value_normalized': normalized, 'comment': ''})
            if incident_id is not None and key not in in_incident[incident_id]:
                in_incident[incident_id].add(key)
                incident_rows.append({
                    'uuid': uuid.uuid4(), 'incident_id': incident_id, 'report_id': report_id, 'type': type_,
                    'value': shown, 'value_normalized': normalized,
                    'correlation_group': type_, 'comment': '', 'to_ids': False,
                    # payload из старых отчётов коррелирует, как и остальные payload; comment и data — нет
                    'disable_correlation': type_ != 'payload', 'created_at': now,
                })
        if len(report_rows) >= BATCH:
            _flush(conn, report_attributes, report_rows)
        if len(incident_rows) >= BATCH:
            _flush(conn, incident_attributes, incident_rows)
    _flush(conn, report_attributes, report_rows)
    _flush(conn, incident_attributes, incident_rows)


def upgrade():
    _copy_to_attributes(op.get_bind())
    with op.batch_alter_table('reports_report') as batch:
        batch.drop_column('short_description')
        batch.drop_column('data_or_payload')
        batch.drop_column('response_actions')


def downgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('short_description', sa.Text(), nullable=False, server_default=''))
        batch.add_column(sa.Column('data_or_payload', sa.Text(), nullable=False, server_default=''))
        batch.add_column(sa.Column('response_actions', sa.Text(), nullable=False, server_default=''))

    conn = op.get_bind()
    values = defaultdict(lambda: defaultdict(list))
    query = (sa.select(report_attributes.c.report_id, report_attributes.c.type, report_attributes.c.value)
             .where(report_attributes.c.type.in_(('comment', 'data'))).order_by(report_attributes.c.id))
    for report_id, type_, value in conn.execute(query):
        values[report_id][type_].append(value)
    rows = [{'rid': report_id, 'description': '\n\n'.join(by_type['comment']),
             'data': '\n'.join(by_type['data'])} for report_id, by_type in values.items()]
    update = reports.update().where(reports.c.id == sa.bindparam('rid')).values(
        short_description=sa.bindparam('description'), data_or_payload=sa.bindparam('data'))
    for start in range(0, len(rows), BATCH):
        conn.execute(update, rows[start:start + BATCH])

    conn.execute(report_attributes.delete().where(report_attributes.c.type.in_(('comment', 'data'))))
    conn.execute(incident_attributes.delete().where(incident_attributes.c.type.in_(('comment', 'data'))))
