"""Атрибуты инцидента (гибридная схема) вместо статичных полей и observables.

- incident_attributes: значения инцидента (IP, порт, CVE, хост, тип атаки, средство, страна, payload
  и добавленные вручную), у каждого свои to_ids и disable_correlation — как Attribute в MISP;
- attribute_types: «коррелировать по умолчанию» для типа (бывшая таблица correlation_fields);
- удаляются incident_observables, correlation_fields, incidents.cve/host/country/correlation_fields.
  Ключевые колонки инцидента (source_ip, destination_ip, destination_port, attack_type,
  detection_tool) остаются: по ним группируются отчёты и строится список.

Данные (только PostgreSQL): атрибуты строятся из отчётов, привязанных к инцидентам; корреляция
атрибута — как была у поля: свои галочки инцидента, иначе общая галочка, иначе значение по умолчанию.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-16
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
IPAddress = sa.String(39).with_variant(postgresql.INET(), 'postgresql')

# старое поле корреляции -> тип атрибута, значение по умолчанию (как было в CORRELATION_FIELDS)
FIELD_TYPES = {
    'source_ip': ('ip-src', True),
    'destination_ip': ('ip-dst', True),
    'destination_port': ('port', False),
    'cve': ('vulnerability', True),
    'host': ('hostname', False),
    'attack_type': ('attack-type', False),
    'detection_tool': ('detection-tool', False),
    'country': ('country', False),
}

# хост, который normalize.host записал как IP (IPv4 или IPv6 в канонической записи)
IP_RE = r"'^([0-9]{1,3}\.){3}[0-9]{1,3}$|^[0-9a-f.]*:[0-9a-f:.]*$'"
TRIM = r"E' \t\r\n'"  # как str.strip() у payload

# (тип, поле корреляции | None, SELECT значения из reports_report r, условие, to_ids, группа, value_inet)
SOURCES = [
    ('ip-src', 'source_ip', 'host(r.source_ip)', 'true', True, 'ip', 'r.source_ip'),
    ('ip-dst', 'destination_ip', 'host(r.destination_ip)', 'true', False, 'ip', 'r.destination_ip'),
    ('port', 'destination_port', 'r.destination_port::text', 'r.destination_port IS NOT NULL', False, 'port', None),
    ('vulnerability', 'cve', 'c.cve', None, False, 'vulnerability', None),
    ('hostname', 'host', 'r.host', f"coalesce(r.host, '') <> '' AND r.host !~ {IP_RE}", False, 'host', None),
    ('ip-dst', 'host', 'host(r.host::inet)', f"coalesce(r.host, '') <> '' AND r.host ~ {IP_RE}", False, 'ip',
     'r.host::inet'),
    ('attack-type', 'attack_type', 'r.attack_type', "coalesce(r.attack_type, '') <> ''", False, 'attack-type', None),
    ('detection-tool', 'detection_tool', 'r.detection_tool', "r.detection_tool <> ''", False, 'detection-tool',
     None),
    ('country', 'country', 'r.country', "coalesce(r.country, '') <> ''", False, 'country', None),
    ('payload', None, f'btrim(r.payload, {TRIM})', f"btrim(r.payload, {TRIM}) <> ''", False, 'payload', None),
]
# как normalize.attribute_value: у ip/port/cve/host/raw — значение как есть, у текстов — casefold
LOWERED = {'attack-type', 'detection-tool', 'country'}


def _correlate_sql(field: str | None) -> str:
    """Была ли включена корреляция поля для инцидента i (true для payload: в MISP он коррелирует)."""
    if field is None:
        return 'true'
    default = 'true' if FIELD_TYPES[field][1] else 'false'
    return (f"CASE WHEN i.correlation_fields IS NOT NULL THEN i.correlation_fields::jsonb ? '{field}' "
            f"ELSE coalesce((SELECT enabled FROM correlation_fields WHERE field = '{field}'), {default}) END")


def _copy_attributes():
    for type_, field, value, condition, to_ids, group, inet in SOURCES:
        normalized = f'lower({value})' if type_ in LOWERED else value
        # длиннее 255 — хэш, как normalize.attribute_value
        normalized = (f"CASE WHEN length({normalized}) > 255 "
                      f"THEN 'sha256:' || encode(sha256(convert_to({normalized}, 'UTF8')), 'hex') "
                      f"ELSE {normalized} END")
        cves = ("CROSS JOIN LATERAL regexp_split_to_table(coalesce(r.cve, ''), '\\s*,\\s*') AS c(cve)"
                if type_ == 'vulnerability' else '')
        where = "c.cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'" if type_ == 'vulnerability' else condition
        op.execute(f"""
            INSERT INTO incident_attributes (uuid, incident_id, report_id, type, value, value_normalized, value_inet,
                                             correlation_group, comment, to_ids, disable_correlation, created_at)
            SELECT gen_random_uuid(), r.incident_id, r.id, '{type_}', {value}, {normalized}, {inet or 'NULL'},
                   '{group}', '', {'true' if to_ids else 'false'}, NOT ({_correlate_sql(field)}), now()
            FROM reports_report r
            JOIN incidents i ON i.id = r.incident_id
            {cves}
            WHERE {where}
            ORDER BY r.id
            ON CONFLICT (incident_id, type, value_normalized) DO NOTHING
        """)


def upgrade():
    op.create_table(
        'attribute_types',
        sa.Column('name', sa.String(50), nullable=False),
        sa.Column('correlate_default', sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('name', name='attribute_types_pkey'),
    )
    op.create_table(
        'incident_attributes',
        sa.Column('id', BigId, sa.Identity(), primary_key=True),
        sa.Column('uuid', sa.Uuid(), nullable=False),
        sa.Column('incident_id', BigId, nullable=False),
        sa.Column('report_id', BigId, nullable=True),
        sa.Column('type', sa.String(50), nullable=False),
        sa.Column('value', sa.Text(), nullable=False),
        sa.Column('value_normalized', sa.String(255), nullable=False),
        sa.Column('value_inet', IPAddress, nullable=True),
        sa.Column('correlation_group', sa.String(50), nullable=False),
        sa.Column('comment', sa.Text(), nullable=False),
        sa.Column('to_ids', sa.Boolean(), nullable=False),
        sa.Column('disable_correlation', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id', name='incident_attributes_pkey'),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], name='incident_attributes_incident_id_fkey',
                                ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['report_id'], ['reports_report.id'], name='incident_attributes_report_id_fkey',
                                ondelete='SET NULL'),
        sa.UniqueConstraint('uuid', name='incident_attributes_uuid_key'),
        sa.UniqueConstraint('incident_id', 'type', 'value_normalized',
                            name='incident_attributes_incident_id_type_value_normalized_key'),
    )
    op.create_index('incident_attributes_correlation_idx', 'incident_attributes',
                    ['correlation_group', 'value_normalized'],
                    postgresql_where=sa.text('NOT disable_correlation'),
                    sqlite_where=sa.text('NOT disable_correlation'))
    op.create_index('incident_attributes_report_id_idx', 'incident_attributes', ['report_id'])

    if op.get_bind().dialect.name == 'postgresql':
        # общие галочки полей -> «коррелировать по умолчанию» типов
        for field, (type_, _default) in FIELD_TYPES.items():
            op.execute(f"""
                INSERT INTO attribute_types (name, correlate_default)
                SELECT '{type_}', enabled FROM correlation_fields WHERE field = '{field}'
            """)
        _copy_attributes()

    op.drop_table('incident_observables')
    op.drop_table('correlation_fields')
    with op.batch_alter_table('incidents') as batch:
        batch.drop_column('correlation_fields')
        batch.drop_column('country')
        batch.drop_column('host')
        batch.drop_column('cve')


def downgrade():
    with op.batch_alter_table('incidents') as batch:
        batch.add_column(sa.Column('cve', sa.String(50), nullable=True))
        batch.add_column(sa.Column('host', sa.String(50), nullable=True))
        batch.add_column(sa.Column('country', sa.String(100), nullable=True))
        batch.add_column(sa.Column('correlation_fields', sa.JSON(), nullable=True))
    op.create_table(
        'correlation_fields',
        sa.Column('field', sa.String(50), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('field', name='correlation_fields_pkey'),
    )
    op.create_table(
        'incident_observables',
        sa.Column('id', BigId, sa.Identity(), primary_key=True),
        sa.Column('incident_id', BigId, nullable=False),
        sa.Column('field', sa.String(50), nullable=False),
        sa.Column('value', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id', name='incident_observables_pkey'),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'], name='incident_observables_incident_id_fkey',
                                ondelete='CASCADE'),
        sa.UniqueConstraint('incident_id', 'field', 'value', name='incident_observables_incident_id_field_value_key'),
    )
    op.create_index('incident_observables_field_value_idx', 'incident_observables', ['field', 'value'])

    if op.get_bind().dialect.name == 'postgresql':
        for field, (type_, _default) in FIELD_TYPES.items():
            op.execute(f"""
                INSERT INTO correlation_fields (field, enabled)
                SELECT '{field}', correlate_default FROM attribute_types WHERE name = '{type_}'
            """)
            # хост-IP после upgrade стал ip-dst — в observables вернётся как destination_ip
            op.execute(f"""
                INSERT INTO incident_observables (incident_id, field, value, created_at)
                SELECT incident_id, '{field}', value_normalized, created_at FROM incident_attributes
                WHERE type = '{type_}'
                ON CONFLICT DO NOTHING
            """)
        op.execute("""
            UPDATE incidents i SET
                cve = (SELECT left(string_agg(value, ', ' ORDER BY id), 50) FROM incident_attributes
                       WHERE incident_id = i.id AND type = 'vulnerability'),
                host = (SELECT left(min(value), 50) FROM incident_attributes
                        WHERE incident_id = i.id AND type = 'hostname'),
                country = (SELECT min(value) FROM incident_attributes WHERE incident_id = i.id AND type = 'country')
        """)

    op.drop_index('incident_attributes_report_id_idx', table_name='incident_attributes')
    op.drop_index('incident_attributes_correlation_idx', table_name='incident_attributes')
    op.drop_table('incident_attributes')
    op.drop_table('attribute_types')
