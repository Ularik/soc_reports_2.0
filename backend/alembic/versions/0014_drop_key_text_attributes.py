"""Удаление типов атрибутов: порт, тип атаки, средство обнаружения, User-Agent, хэши (md5, sha1, sha256),
email отправителя.

- Порт, тип атаки и средство дублировали ключевые колонки инцидента и отчёта — значения остаются там.
  Тип атаки уходит в MISP тегом события 'attack-type:<тип>' (services/misp.event_tags).
- IP источника и назначения (ip-src, ip-dst) остаются атрибутами: по ним работает корреляция.
- Строки удаляемых типов удаляются из incident_attributes и report_attributes, их галочки —
  из attribute_types и incidents.correlation_types.

Откат создаёт заново атрибуты порта, типа атаки и средства из колонок инцидентов (без привязки к отчёту);
удалённые User-Agent, хэши и email не восстанавливаются.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-17
"""
import uuid
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

from app import normalize

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
TYPES = ('port', 'attack-type', 'detection-tool', 'user-agent', 'md5', 'sha1', 'sha256', 'email-src')
BATCH = 1000

incidents = sa.table(
    'incidents',
    sa.column('id', BigId), sa.column('destination_port', sa.Integer), sa.column('attack_type', sa.String),
    sa.column('detection_tool', sa.String), sa.column('correlation_types', sa.JSON),
)
incident_attributes = sa.table(
    'incident_attributes',
    sa.column('uuid', sa.Uuid), sa.column('incident_id', BigId), sa.column('report_id', BigId),
    sa.column('type', sa.String), sa.column('value', sa.Text), sa.column('value_normalized', sa.String),
    # value_inet (inet в PostgreSQL) не указывается: у этих типов он NULL по умолчанию
    sa.column('correlation_group', sa.String), sa.column('comment', sa.Text), sa.column('to_ids', sa.Boolean),
    sa.column('disable_correlation', sa.Boolean), sa.column('created_at', sa.DateTime(timezone=True)),
)
report_attributes = sa.table('report_attributes', sa.column('type', sa.String))
attribute_types = sa.table('attribute_types', sa.column('name', sa.String))


def _strip_correlation_types(conn):
    query = sa.select(incidents.c.id, incidents.c.correlation_types).where(incidents.c.correlation_types.is_not(None))
    for incident_id, fields in conn.execute(query).all():
        if fields and any(name in fields for name in TYPES):
            cleaned = {name: value for name, value in fields.items() if name not in TYPES} or None
            conn.execute(incidents.update().where(incidents.c.id == incident_id).values(correlation_types=cleaned))


def upgrade():
    conn = op.get_bind()
    conn.execute(incident_attributes.delete().where(incident_attributes.c.type.in_(TYPES)))
    conn.execute(report_attributes.delete().where(report_attributes.c.type.in_(TYPES)))
    conn.execute(attribute_types.delete().where(attribute_types.c.name.in_(TYPES)))
    _strip_correlation_types(conn)


def downgrade():
    conn = op.get_bind()
    now = datetime.now(timezone.utc)
    rows = []
    query = sa.select(incidents.c.id, incidents.c.destination_port, incidents.c.attack_type,
                      incidents.c.detection_tool)
    for incident_id, port, attack_type, tool in conn.execute(query):
        values = [('port', str(port), str(port))] if port is not None else []
        for type_, value in (('attack-type', attack_type), ('detection-tool', tool)):
            shown = normalize.collapse_spaces(value or '')
            if shown:
                values.append((type_, shown, shown.casefold()[:255]))
        # до 0014 эти типы по умолчанию не коррелировали
        rows += [{'uuid': uuid.uuid4(), 'incident_id': incident_id, 'report_id': None, 'type': type_, 'value': shown,
                  'value_normalized': normalized, 'correlation_group': type_, 'comment': '', 'to_ids': False,
                  'disable_correlation': True, 'created_at': now} for type_, shown, normalized in values]
    for start in range(0, len(rows), BATCH):
        conn.execute(incident_attributes.insert(), rows[start:start + BATCH])
