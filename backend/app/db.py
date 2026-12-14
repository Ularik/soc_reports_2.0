from collections.abc import AsyncIterator

from sqlalchemy import MetaData
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.pool import StaticPool

from app.config import settings

# Имена как у PostgreSQL по умолчанию. Действуют только для ограничений и индексов без явного имени:
# у таблиц, перенесённых из Django-проекта, имена заданы в моделях явно (см. app/models).
NAMING_CONVENTION = {
    'ix': '%(table_name)s_%(column_0_N_name)s_idx',
    'uq': '%(table_name)s_%(column_0_N_name)s_key',
    'fk': '%(table_name)s_%(column_0_N_name)s_fkey',
    'pk': '%(table_name)s_pkey',
}


def engine_kwargs(url) -> dict:
    url = make_url(url)
    if url.get_backend_name() == 'sqlite':
        kwargs = {}
        if url.database in (None, '', ':memory:'):
            # одна общая БД в памяти на все соединения
            kwargs['poolclass'] = StaticPool
        return kwargs
    return {'pool_pre_ping': True}


engine = create_async_engine(settings.sqlalchemy_url, **engine_kwargs(settings.sqlalchemy_url))
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


async def get_db() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as db:
        yield db


def new_session() -> AsyncSession:
    """Сессия вне запроса (CLI, скрипты): `async with new_session() as db: ...`."""
    return SessionLocal()
