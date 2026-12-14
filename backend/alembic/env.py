import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

import app.models  # noqa: F401 — регистрирует таблицы в Base.metadata
from app.config import settings
from app.db import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def include_name(name, type_, parent_names):
    """Autogenerate видит только таблицы моделей.

    Посторонние таблицы в схеме (например, служебные таблицы Django до миграции 0003)
    не попадут в автосгенерированную миграцию как DROP TABLE.
    """
    if type_ == 'table':
        return name in target_metadata.tables
    return True


CONFIGURE_KWARGS = {
    'target_metadata': target_metadata,
    'include_name': include_name,
    'compare_type': True,
}


def run_migrations_offline():
    context.configure(url=str(settings.sqlalchemy_url), literal_binds=True, **CONFIGURE_KWARGS)
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection):
    context.configure(connection=connection, **CONFIGURE_KWARGS)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online():
    # отдельный движок без пула: миграции — разовая операция
    engine = create_async_engine(settings.sqlalchemy_url, poolclass=NullPool)
    async with engine.connect() as connection:
        # сами миграции синхронные (op.*), asyncpg-соединение для них оборачивается run_sync
        await connection.run_sync(do_run_migrations)
    await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
