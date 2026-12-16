"""Миграции схемы.

    python -m app.migrate                       # alembic upgrade head (в Docker — при старте backend)
    python -m app.migrate --drop-django-tables  # удалить служебные таблицы старого Django-проекта

Миграции не удаляют таблицы Django: бэкенд их не использует, и они не мешают ему.
Удалять их — отдельное осознанное действие, когда Django-проект точно не нужен
(сначала бэкап: pg_dump). Отчёты, пользователи, справочники и логи при этом не затрагиваются.
"""
import argparse
import asyncio
import os
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings

BACKEND_DIR = Path(__file__).resolve().parents[1]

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


def _engine():
    return create_async_engine(settings.sqlalchemy_url, poolclass=NullPool)


async def existing_django_tables() -> list[str]:
    engine = _engine()
    try:
        async with engine.connect() as conn:
            names = set(await conn.run_sync(lambda c: inspect(c).get_table_names()))
    finally:
        await engine.dispose()
    return [table for table in DJANGO_TABLES if table in names]


async def drop_django_tables(tables: list[str]) -> None:
    engine = _engine()
    try:
        async with engine.begin() as conn:  # одна транзакция: удаляются все или ни одной
            for table in tables:
                await conn.execute(text(f'DROP TABLE IF EXISTS "{table}"'))
    finally:
        await engine.dispose()


def upgrade() -> None:
    # alembic.ini задаёт пути относительно текущей папки
    os.chdir(BACKEND_DIR)
    command.upgrade(Config(str(BACKEND_DIR / 'alembic.ini')), 'head')
    print('Схема БД актуальна (alembic head).')

    found = asyncio.run(existing_django_tables())
    if found:
        print(f'Таблицы старого Django-проекта сохранены ({len(found)}); бэкенд их не использует. '
              'Удалить: python -m app.migrate --drop-django-tables')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='python -m app.migrate', description='Миграции схемы БД')
    parser.add_argument('--drop-django-tables', action='store_true',
                        help='безвозвратно удалить служебные таблицы Django (auth_*, django_* …); сначала бэкап')
    args = parser.parse_args(argv)

    if not args.drop_django_tables:
        upgrade()
        return 0

    found = asyncio.run(existing_django_tables())
    if not found:
        print('Таблиц Django в базе нет — удалять нечего.')
        return 0
    asyncio.run(drop_django_tables(found))
    print(f'Удалены таблицы Django: {", ".join(found)}.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
