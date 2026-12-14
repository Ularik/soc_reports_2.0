"""Удаление служебных таблиц Django: окончательный уход с Django-проекта.

Бэкенд эти таблицы не использует: пользователи в user_customuser, сессии — JWT,
права — флаги is_staff/is_superuser. Таблицы приложения (отчёты, пользователи,
справочники, логи) и их данные не затрагиваются. На чистой базе таблиц нет — миграция ничего не делает.

После неё старый Django-проект с этой базой работать не сможет.
Откат невозможен: вернуть таблицы можно только из резервной копии.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-11
"""
from alembic import op

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None

# порядок важен: сначала таблицы, которые ссылаются на остальные
DJANGO_TABLES = (
    'django_admin_log',                  # -> user_customuser, django_content_type
    'user_customuser_groups',            # -> user_customuser, auth_group
    'user_customuser_user_permissions',  # -> user_customuser, auth_permission
    'auth_group_permissions',            # -> auth_group, auth_permission
    'auth_permission',                   # -> django_content_type
    'auth_group',
    'django_content_type',
    'django_session',
    'django_migrations',
)


def upgrade():
    for table in DJANGO_TABLES:
        op.drop_table(table, if_exists=True)


def downgrade():
    raise RuntimeError('Служебные таблицы Django удалены безвозвратно; восстановить их можно только из бэкапа.')
