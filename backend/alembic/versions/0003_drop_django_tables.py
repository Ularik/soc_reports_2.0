"""Служебные таблицы Django (бывшая миграция удаления) — теперь ничего не делает.

Раньше миграция удаляла auth_*, django_* и user_customuser_groups/_user_permissions.
Удаление необратимо и при автоматическом запуске миграций (сервис migrate в Docker)
слишком опасно, поэтому таблицы остаются: бэкенд их не использует и не мешает им,
а старый Django-проект может продолжать работать с той же базой.

Удалить их, когда Django-проект точно больше не нужен (после бэкапа):
    python -m app.migrate --drop-django-tables
    (в Docker: docker compose run --rm migrate python -m app.migrate --drop-django-tables)

На базах, где эта миграция уже была применена в старом виде, таблиц и так нет — ничего не меняется.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-11
"""

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade():
    pass


def downgrade():
    pass
