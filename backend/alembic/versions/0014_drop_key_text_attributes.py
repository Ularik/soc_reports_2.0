"""Удаление типов атрибутов: IP (ip-src, ip-dst), порт, тип атаки, средство обнаружения, User-Agent,
хэши (md5, sha1, sha256), email отправителя.

- IP, порт, тип атаки и средство дублировали ключевые колонки инцидента и отчёта — значения остаются там.
  Тип атаки уходит в MISP тегом события 'attack-type:<тип>' (services/misp.event_tags).
- ip-dst, не совпадающий с IP назначения инцидента, — это хост, введённый как IP (до 0014 хост-IP
  превращался в ip-dst): такие атрибуты становятся hostname, значение не теряется.
- Остальные строки этих типов удаляются из incident_attributes и report_attributes, их галочки —
  из attribute_types и incidents.correlation_types.

Откат создаёт заново атрибуты ключевых полей инцидентов из колонок (без привязки к отчёту); hostname
обратно в ip-dst не превращается, удалённые User-Agent, хэши и email не восстанавливаются.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-17
"""
import ipaddress
import uuid
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from app import normalize

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
IPAddress = sa.String(39).with_variant(postgresql.INET(), 'postgresql')
TYPES = ('ip-src', 'ip-dst', 'port', 'attack-type', 'detection-tool', 'user-agent', 'md5', 'sha1', 'sha256',
         'email-src')
BATCH = 1000

incidents = sa.table(
    'incidents',
    sa.column('id', BigId), sa.column('source_ip', IPAddress), sa.column('destination_ip', IPAddress),
    sa.column('destination_port', sa.Integer), sa.column('attack_type', sa.String),
    sa.column('detection_tool', sa.String), sa.column('correlation_types', sa.JSON),
)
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
    sa.column('value_normalized', sa.String),
)
attribute_types = sa.table('attribute_types', sa.column('name', sa.String))


def _same_ip(a, b) -> bool:
    try:
        return ipaddress.ip_address(str(a).split('/')[0]) == ipaddress.ip_address(str(b).split('/')[0])
    except ValueError:
        return False


def _hosts_from_ip_dst(conn):
    """ip-dst, которые были хостом (не IP назначения инцидента), -> hostname; повтор hostname — удаляется."""
    # отчёт: IP назначения отчёта атрибутом не хранился (0010 отбрасывал повторы ключевых полей), т.е. любой
    # ip-dst отчёта — бывший хост
    hosts = {(r, v) for r, v in conn.execute(
        sa.select(report_attributes.c.report_id, report_attributes.c.value_normalized)
        .where(report_attributes.c.type == 'hostname'))}
    for attr_id, report_id, normalized in conn.execute(
            sa.select(report_attributes.c.id, report_attributes.c.report_id, report_attributes.c.value_normalized)
            .where(report_attributes.c.type == 'ip-dst')).all():
        if (report_id, normalized) not in hosts:
            hosts.add((report_id, normalized))
            conn.execute(report_attributes.update().where(report_attributes.c.id == attr_id).values(type='hostname'))

    destinations = dict(conn.execute(sa.select(incidents.c.id, incidents.c.destination_ip)).all())
    hosts = {(i, v) for i, v in conn.execute(
        sa.select(incident_attributes.c.incident_id, incident_attributes.c.value_normalized)
        .where(incident_attributes.c.type == 'hostname'))}
    for attr_id, incident_id, normalized in conn.execute(
            sa.select(incident_attributes.c.id, incident_attributes.c.incident_id,
                      incident_attributes.c.value_normalized)
            .where(incident_attributes.c.type == 'ip-dst')).all():
        if _same_ip(normalized, destinations.get(incident_id)) or (incident_id, normalized) in hosts:
            continue
        hosts.add((incident_id, normalized))
        conn.execute(incident_attributes.update().where(incident_attributes.c.id == attr_id).values(
            type='hostname', correlation_group='host', value_inet=None, to_ids=False))


def _strip_correlation_types(conn):
    query = sa.select(incidents.c.id, incidents.c.correlation_types).where(incidents.c.correlation_types.is_not(None))
    for incident_id, fields in conn.execute(query).all():
        if fields and any(name in fields for name in TYPES):
            cleaned = {name: value for name, value in fields.items() if name not in TYPES} or None
            conn.execute(incidents.update().where(incidents.c.id == incident_id).values(correlation_types=cleaned))


def upgrade():
    conn = op.get_bind()
    _hosts_from_ip_dst(conn)
    conn.execute(incident_attributes.delete().where(incident_attributes.c.type.in_(TYPES)))
    conn.execute(report_attributes.delete().where(report_attributes.c.type.in_(TYPES)))
    conn.execute(attribute_types.delete().where(attribute_types.c.name.in_(TYPES)))
    _strip_correlation_types(conn)


def downgrade():
    conn = op.get_bind()
    now = datetime.now(timezone.utc)
    rows = []

    def add(incident_id, type_, value, normalized, *, ip=False, group=None, to_ids=False, correlate=False):
        rows.append({
            'uuid': uuid.uuid4(), 'incident_id': incident_id, 'report_id': None, 'type': type_, 'value': value,
            'value_normalized': normalized[:255], 'value_inet': value if ip else None,
            'correlation_group': group or type_, 'comment': '', 'to_ids': to_ids,
            'disable_correlation': not correlate, 'created_at': now,
        })

    query = sa.select(incidents.c.id, incidents.c.source_ip, incidents.c.destination_ip, incidents.c.destination_port,
                      incidents.c.attack_type, incidents.c.detection_tool)
    for incident_id, source, destination, port, attack_type, tool in conn.execute(query):
        # значения по умолчанию типов до 0014: IP коррелируют (ip-src с IDS), остальное — нет
        for type_, ip, to_ids in (('ip-src', source, True), ('ip-dst', destination, False)):
            value = str(ip).split('/')[0]
            add(incident_id, type_, value, value, ip=True, group='ip', to_ids=to_ids, correlate=True)
        if port is not None:
            add(incident_id, 'port', str(port), str(port))
        for type_, value in (('attack-type', attack_type), ('detection-tool', tool)):
            shown = normalize.collapse_spaces(value or '')
            if shown:
                add(incident_id, type_, shown, shown.casefold())
    for start in range(0, len(rows), BATCH):
        conn.execute(incident_attributes.insert(), rows[start:start + BATCH])
