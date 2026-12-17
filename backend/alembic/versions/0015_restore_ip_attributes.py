"""Возврат атрибутов IP источника и назначения (ip-src, ip-dst).

Первая редакция 0014 удаляла и IP-атрибуты (и превращала ip-dst-хосты в hostname); на базах, где она успела
примениться, корреляция по IP пропала. Миграция восстанавливает их из ключевых колонок:
- инцидент: ip-src = incidents.source_ip, ip-dst = incidents.destination_ip (без привязки к отчёту);
- отчёт инцидента: IP отчёта с report_id (у отчётов, добавленных к инциденту, IP могут отличаться);
- hostname со значением-IP снова становится ip-dst (в атрибутах инцидента и отчёта), как при вводе.
Уже существующие атрибуты не дублируются — на базе, где 0014 IP не трогала, миграция ничего не меняет.
Корреляция и IDS — значения по умолчанию типов (IP коррелируют, ip-src — IDS).

Откат ничего не делает: удалять IP-атрибуты не нужно ни одной редакции 0014.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-17
"""
import ipaddress
import uuid
from collections import defaultdict
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
IPAddress = sa.String(39).with_variant(postgresql.INET(), 'postgresql')
BATCH = 1000

incidents = sa.table('incidents', sa.column('id', BigId), sa.column('source_ip', IPAddress),
                     sa.column('destination_ip', IPAddress))
reports = sa.table('reports_report', sa.column('id', BigId), sa.column('incident_id', BigId),
                   sa.column('source_ip', IPAddress), sa.column('destination_ip', IPAddress))
incident_attributes = sa.table(
    'incident_attributes',
    sa.column('id', BigId), sa.column('uuid', sa.Uuid), sa.column('incident_id', BigId),
    sa.column('report_id', BigId), sa.column('type', sa.String), sa.column('value', sa.Text),
    sa.column('value_normalized', sa.String), sa.column('value_inet', IPAddress),
    sa.column('correlation_group', sa.String), sa.column('comment', sa.Text), sa.column('to_ids', sa.Boolean),
    sa.column('disable_correlation', sa.Boolean), sa.column('created_at', sa.DateTime(timezone=True)),
)
report_attributes = sa.table(
    'report_attributes',
    sa.column('id', BigId), sa.column('report_id', BigId), sa.column('type', sa.String),
    sa.column('value', sa.Text), sa.column('value_normalized', sa.String),
)


def _ip(value) -> str | None:
    """Каноническая запись IP (как normalize.ip) или None, если это не IP."""
    if value is None:
        return None
    try:
        address = ipaddress.ip_address(str(value).strip().split('/')[0])
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def _hosts_to_ip_dst(conn):
    """hostname со значением-IP -> ip-dst (если такого ip-dst ещё нет; иначе строка-дубль удаляется)."""
    existing = {(r, v) for r, v in conn.execute(
        sa.select(report_attributes.c.report_id, report_attributes.c.value_normalized)
        .where(report_attributes.c.type == 'ip-dst'))}
    for attr_id, report_id, value in conn.execute(
            sa.select(report_attributes.c.id, report_attributes.c.report_id, report_attributes.c.value)
            .where(report_attributes.c.type == 'hostname')).all():
        ip = _ip(value)
        if ip is None:
            continue
        if (report_id, ip) in existing:
            conn.execute(report_attributes.delete().where(report_attributes.c.id == attr_id))
        else:
            existing.add((report_id, ip))
            conn.execute(report_attributes.update().where(report_attributes.c.id == attr_id)
                         .values(type='ip-dst', value=ip, value_normalized=ip))

    existing = {(i, v) for i, v in conn.execute(
        sa.select(incident_attributes.c.incident_id, incident_attributes.c.value_normalized)
        .where(incident_attributes.c.type == 'ip-dst'))}
    for attr_id, incident_id, value in conn.execute(
            sa.select(incident_attributes.c.id, incident_attributes.c.incident_id, incident_attributes.c.value)
            .where(incident_attributes.c.type == 'hostname')).all():
        ip = _ip(value)
        if ip is None:
            continue
        if (incident_id, ip) in existing:
            conn.execute(incident_attributes.delete().where(incident_attributes.c.id == attr_id))
        else:
            existing.add((incident_id, ip))
            conn.execute(incident_attributes.update().where(incident_attributes.c.id == attr_id).values(
                type='ip-dst', value=ip, value_normalized=ip, value_inet=ip, correlation_group='ip',
                disable_correlation=False))


def _restore_key_ips(conn):
    existing = defaultdict(set)
    for incident_id, type_, value in conn.execute(
            sa.select(incident_attributes.c.incident_id, incident_attributes.c.type,
                      incident_attributes.c.value_normalized)
            .where(incident_attributes.c.type.in_(('ip-src', 'ip-dst')))):
        existing[incident_id].add((type_, value))

    now = datetime.now(timezone.utc)
    rows = []

    def add(incident_id, report_id, type_, raw):
        ip = _ip(raw)
        if ip is None or (type_, ip) in existing[incident_id]:
            return
        existing[incident_id].add((type_, ip))
        rows.append({
            'uuid': uuid.uuid4(), 'incident_id': incident_id, 'report_id': report_id, 'type': type_, 'value': ip,
            'value_normalized': ip, 'value_inet': ip, 'correlation_group': 'ip', 'comment': '',
            'to_ids': type_ == 'ip-src', 'disable_correlation': False, 'created_at': now,
        })

    # сначала IP самого инцидента (report_id = NULL, как у созданных при группировке), затем отличающиеся IP отчётов
    for incident_id, source, destination in conn.execute(
            sa.select(incidents.c.id, incidents.c.source_ip, incidents.c.destination_ip)):
        add(incident_id, None, 'ip-src', source)
        add(incident_id, None, 'ip-dst', destination)
    for report_id, incident_id, source, destination in conn.execute(
            sa.select(reports.c.id, reports.c.incident_id, reports.c.source_ip, reports.c.destination_ip)
            .where(reports.c.incident_id.is_not(None)).order_by(reports.c.id)):
        add(incident_id, report_id, 'ip-src', source)
        add(incident_id, report_id, 'ip-dst', destination)

    for start in range(0, len(rows), BATCH):
        conn.execute(incident_attributes.insert(), rows[start:start + BATCH])


def upgrade():
    conn = op.get_bind()
    _hosts_to_ip_dst(conn)
    _restore_key_ips(conn)


def downgrade():
    pass
