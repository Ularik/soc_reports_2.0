"""Начальная схема — точная копия схемы Django-проекта soc_reports (включая имена индексов и ключей).

Работает и на пустой базе, и на базе от Django:
- пустая база — создаются таблицы;
- база от Django — таблицы уже есть, миграция только проверяет, что применены все миграции
  Django-проекта (иначе схема отличается), и ничего не меняет.

Поэтому на любой базе достаточно `alembic upgrade head` (ручной `alembic stamp` не нужен).

Revision ID: 0001
Revises:
Create Date: 2026-12-11
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0001'
down_revision = None
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')
IPAddress = sa.String(39).with_variant(postgresql.INET(), 'postgresql')

TABLES = ('user_customuser', 'reports_organization', 'reports_pattern', 'reports_report', 'db_logger_statuslog')

# последние миграции Django-проекта, после которых схема совпадает с этой
REQUIRED_DJANGO_MIGRATIONS = {
    ('user', '0002_alter_customuser_username_ru'),
    ('reports', '0009_report_pdf_file'),
    ('db_logger', '0001_initial'),
}


def _id():
    return sa.Column('id', BigId, sa.Identity(), primary_key=True)


def _fk(column, target, name):
    return sa.ForeignKeyConstraint([column], [target], name=name, deferrable=True, initially='DEFERRED')


def _like_index(name, table, column):
    op.create_index(name, table, [column], postgresql_ops={column: 'varchar_pattern_ops'})


def _check_django_migrations(bind):
    if not sa.inspect(bind).has_table('django_migrations'):
        return
    applied = {tuple(row) for row in bind.execute(sa.text('SELECT app, name FROM django_migrations'))}
    missing = sorted(REQUIRED_DJANGO_MIGRATIONS - applied)
    if missing:
        raise RuntimeError(
            'База от Django-проекта soc_reports, но в ней применены не все его миграции: '
            + ', '.join(f'{app}.{name}' for app, name in missing)
            + '. Выполните в старом проекте `python manage.py migrate`, затем повторите `alembic upgrade head`.'
        )


def upgrade():
    bind = op.get_bind()
    existing = set(sa.inspect(bind).get_table_names())

    if 'reports_report' in existing:
        _check_django_migrations(bind)
    # таблицы создаются только если их нет (на базе от Django — ни одна)
    create = [table for table in TABLES if table not in existing]

    if 'user_customuser' in create:
        op.create_table(
            'user_customuser',
            _id(),
            sa.Column('password', sa.String(128), nullable=False),
            sa.Column('last_login', sa.DateTime(timezone=True), nullable=True),
            sa.Column('is_superuser', sa.Boolean(), nullable=False),
            sa.Column('username', sa.String(100), nullable=False),
            sa.Column('username_ru', sa.String(100), nullable=True),
            sa.Column('is_staff', sa.Boolean(), nullable=False),
            sa.PrimaryKeyConstraint('id', name='user_customuser_pkey'),
            sa.UniqueConstraint('username', name='user_customuser_username_key'),
            sa.UniqueConstraint('username_ru', name='user_customuser_username_ru_key'),
        )
        _like_index('user_customuser_username_24be6f7e_like', 'user_customuser', 'username')
        _like_index('user_customuser_username_ru_cfeaa103_like', 'user_customuser', 'username_ru')

    if 'reports_organization' in create:
        op.create_table(
            'reports_organization',
            _id(),
            sa.Column('name_en', sa.String(100), nullable=False),
            sa.Column('name_ru', sa.String(100), nullable=False),
            sa.PrimaryKeyConstraint('id', name='reports_organization_pkey'),
            sa.UniqueConstraint('name_en', name='reports_organization_name_en_key'),
            sa.UniqueConstraint('name_ru', name='reports_organization_name_ru_key'),
        )
        _like_index('reports_organization_name_en_a1dbc028_like', 'reports_organization', 'name_en')
        _like_index('reports_organization_name_ru_b9e043f8_like', 'reports_organization', 'name_ru')

    if 'reports_pattern' in create:
        op.create_table(
            'reports_pattern',
            _id(),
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

    if 'reports_report' in create:
        op.create_table(
            'reports_report',
            _id(),
            sa.Column('detection_date', sa.DateTime(timezone=True), nullable=False),
            sa.Column('attack_type', sa.String(100), nullable=True),
            sa.Column('source_ip', IPAddress, nullable=False),
            sa.Column('destination_ip', IPAddress, nullable=False),
            sa.Column('detection_tool', sa.String(10), nullable=False),
            sa.Column('cve', sa.String(50), nullable=True),
            sa.Column('host', sa.String(50), nullable=True),
            sa.Column('short_description', sa.Text(), nullable=False),
            sa.Column('methods', sa.String(200), nullable=False),
            sa.Column('protocols_ports', sa.String(200), nullable=False),
            sa.Column('potential_impact', sa.Text(), nullable=False),
            sa.Column('risk_assessment', sa.String(12), nullable=False),
            sa.Column('data_or_payload', sa.Text(), nullable=False),
            sa.Column('response_actions', sa.Text(), nullable=False),
            sa.Column('organization_id', BigId, nullable=True),
            sa.Column('pattern_id', BigId, nullable=True),
            sa.Column('user_id', BigId, nullable=True),
            sa.Column('created_date', sa.DateTime(timezone=True), nullable=False),
            sa.Column('country', sa.String(100), nullable=True),
            sa.Column('pdf_file', sa.String(100), nullable=False),
            sa.PrimaryKeyConstraint('id', name='reports_report_pkey'),
            _fk('organization_id', 'reports_organization.id', 'reports_report_organization_id_7b98c560_fk_reports_o'),
            _fk('pattern_id', 'reports_pattern.id', 'reports_report_pattern_id_643388cc_fk_reports_pattern_id'),
            _fk('user_id', 'user_customuser.id', 'reports_report_user_id_0a19e61e_fk_user_customuser_id'),
        )
        op.create_index('reports_report_organization_id_7b98c560', 'reports_report', ['organization_id'])
        op.create_index('reports_report_pattern_id_643388cc', 'reports_report', ['pattern_id'])
        op.create_index('reports_report_user_id_0a19e61e', 'reports_report', ['user_id'])

    if 'db_logger_statuslog' in create:
        op.create_table(
            'db_logger_statuslog',
            _id(),
            sa.Column('logger_name', sa.String(100), nullable=False),
            sa.Column('level', sa.SmallInteger(), nullable=False),
            sa.Column('msg', sa.Text(), nullable=False),
            sa.Column('trace', sa.Text(), nullable=True),
            sa.Column('create_datetime', sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint('id', name='db_logger_statuslog_pkey'),
            sa.CheckConstraint('level >= 0', name='db_logger_statuslog_level_check'),
        )
        op.create_index('db_logger_statuslog_level_576a2beb', 'db_logger_statuslog', ['level'])


def downgrade():
    bind = op.get_bind()
    if sa.inspect(bind).has_table('django_migrations'):
        # таблицы созданы Django-проектом и содержат его данные — не удаляем
        raise RuntimeError('База от Django-проекта: откат 0001 удалил бы его таблицы с данными. '
                           'Если нужно только убрать версию Alembic: `alembic stamp base`.')
    op.drop_table('db_logger_statuslog')
    op.drop_table('reports_report')
    op.drop_table('reports_pattern')
    op.drop_table('reports_organization')
    op.drop_table('user_customuser')
