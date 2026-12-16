"""Инциденты, теги, observables для корреляции; destination_port и incident_id у отчётов.

Существующие отчёты не переносятся: у них incident_id и destination_port остаются пустыми,
инциденты появляются только у отчётов, созданных после миграции.
Галочки корреляции не заполняются: пока строки нет, действует значение по умолчанию
из app.constants.CORRELATION_FIELDS.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-15
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
IPAddress = sa.String(39).with_variant(postgresql.INET(), 'postgresql')


def _id():
    return sa.Column('id', BigId, sa.Identity(), primary_key=True)


def upgrade():
    op.create_table(
        'tags',
        _id(),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('color', sa.String(7), nullable=True),
        sa.PrimaryKeyConstraint('id', name='tags_pkey'),
        sa.UniqueConstraint('name', name='tags_name_key'),
    )

    op.create_table(
        'incidents',
        _id(),
        sa.Column('uuid', sa.Uuid(), nullable=False),
        sa.Column('organization_id', BigId, nullable=True),
        sa.Column('title', sa.String(255), nullable=False),
        sa.Column('status', sa.String(20), nullable=False),
        sa.Column('severity', sa.String(12), nullable=False),
        sa.Column('source_ip', IPAddress, nullable=False),
        sa.Column('destination_ip', IPAddress, nullable=False),
        sa.Column('destination_port', sa.Integer(), nullable=True),
        sa.Column('attack_type', sa.String(100), nullable=True),
        sa.Column('detection_tool', sa.String(10), nullable=False),
        sa.Column('cve', sa.String(50), nullable=True),
        sa.Column('host', sa.String(50), nullable=True),
        sa.Column('country', sa.String(100), nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('reports_count', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id', name='incidents_pkey'),
        sa.UniqueConstraint('uuid', name='incidents_uuid_key'),
        sa.ForeignKeyConstraint(['organization_id'], ['reports_organization.id'],
                                name='incidents_organization_id_fkey', ondelete='SET NULL'),
    )
    op.create_index('incidents_organization_id_idx', 'incidents', ['organization_id'])
    op.create_index('incidents_last_seen_idx', 'incidents', ['last_seen'])
    op.create_index('incidents_grouping_idx', 'incidents', ['source_ip', 'destination_ip', 'status'])

    op.create_table(
        'incident_tags',
        sa.Column('incident_id', BigId, nullable=False),
        sa.Column('tag_id', BigId, nullable=False),
        sa.PrimaryKeyConstraint('incident_id', 'tag_id', name='incident_tags_pkey'),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'],
                                name='incident_tags_incident_id_fkey', ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tag_id'], ['tags.id'], name='incident_tags_tag_id_fkey', ondelete='CASCADE'),
    )
    op.create_index('incident_tags_tag_id_idx', 'incident_tags', ['tag_id'])

    op.create_table(
        'incident_observables',
        _id(),
        sa.Column('incident_id', BigId, nullable=False),
        sa.Column('field', sa.String(50), nullable=False),
        sa.Column('value', sa.String(255), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id', name='incident_observables_pkey'),
        sa.UniqueConstraint('incident_id', 'field', 'value', name='incident_observables_incident_id_field_value_key'),
        sa.ForeignKeyConstraint(['incident_id'], ['incidents.id'],
                                name='incident_observables_incident_id_fkey', ondelete='CASCADE'),
    )
    op.create_index('incident_observables_field_value_idx', 'incident_observables', ['field', 'value'])

    op.create_table(
        'correlation_fields',
        sa.Column('field', sa.String(50), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('field', name='correlation_fields_pkey'),
    )

    with op.batch_alter_table('reports_report') as batch:
        batch.add_column(sa.Column('destination_port', sa.Integer(), nullable=True))
        batch.add_column(sa.Column('incident_id', BigId, nullable=True))
        batch.create_foreign_key('reports_report_incident_id_fkey', 'incidents', ['incident_id'], ['id'],
                                 ondelete='SET NULL')
        batch.create_index('reports_report_incident_id_idx', ['incident_id'])


def downgrade():
    with op.batch_alter_table('reports_report') as batch:
        batch.drop_index('reports_report_incident_id_idx')
        batch.drop_constraint('reports_report_incident_id_fkey', type_='foreignkey')
        batch.drop_column('incident_id')
        batch.drop_column('destination_port')

    op.drop_table('correlation_fields')
    op.drop_table('incident_observables')
    op.drop_table('incident_tags')
    op.drop_table('incidents')
    op.drop_table('tags')
