from collections.abc import Sequence
from typing import Any, Generic, TypeVar

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import Base

ModelT = TypeVar('ModelT', bound=Base)


class ConflictError(Exception):
    """Нарушено ограничение БД (уникальность и т.п.); транзакция уже откатана."""


class SQLAlchemyRepository(Generic[ModelT]):
    """Базовый асинхронный репозиторий: CRUD для одной модели.

    Все репозитории одного запроса работают в одной сессии (FastAPI кэширует зависимость get_db),
    поэтому изменения из разных репозиториев можно сохранить одним commit — для этого у методов
    записи есть флаг commit=False.
    """
    model: type[ModelT]

    def __init__(self, session: AsyncSession):
        self.session = session

    async def get(self, obj_id: int, *, reload: bool = False) -> ModelT | None:
        """reload=True — перечитать из БД, даже если объект уже есть в сессии
        (например, чтобы загрузить связи нового объекта после commit)."""
        return await self.session.get(self.model, obj_id, populate_existing=reload)

    async def exists(self, obj_id: int) -> bool:
        return await self.get(obj_id) is not None

    async def find(self, *filters, order_by: Sequence = ()) -> Sequence[ModelT]:
        result = await self.session.scalars(select(self.model).where(*filters).order_by(*order_by))
        return result.all()

    async def count(self, *filters) -> int:
        return await self.session.scalar(select(func.count()).select_from(self.model).where(*filters)) or 0

    async def add(self, obj: ModelT, *, commit: bool = True) -> ModelT:
        self.session.add(obj)
        if commit:
            await self.commit()
        return obj

    async def update(self, obj: ModelT, values: dict[str, Any], *, commit: bool = True) -> ModelT:
        for key, value in values.items():
            setattr(obj, key, value)
        if commit:
            await self.commit()
        return obj

    async def delete(self, obj: ModelT, *, commit: bool = True) -> None:
        await self.session.delete(obj)
        if commit:
            await self.commit()

    async def commit(self) -> None:
        try:
            await self.session.commit()
        except IntegrityError as err:
            await self.session.rollback()
            raise ConflictError(str(err.orig)) from err
