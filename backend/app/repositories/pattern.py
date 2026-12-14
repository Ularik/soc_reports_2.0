from collections.abc import Sequence

from sqlalchemy import select, update

from app.models import Pattern, Report
from app.repositories.base import SQLAlchemyRepository


class PatternRepository(SQLAlchemyRepository[Pattern]):
    model = Pattern

    async def list_ordered(self) -> Sequence[Pattern]:
        return await self.find(order_by=[Pattern.name, Pattern.id])

    async def get_by_name(self, name: str) -> Pattern | None:
        return (await self.session.scalars(select(Pattern).where(Pattern.name == name).limit(1))).first()

    async def delete(self, obj: Pattern, *, commit: bool = True) -> None:
        # внешние ключи без ON DELETE SET NULL (схема из Django-проекта) — обнуляем ссылки сами
        await self.session.execute(update(Report).where(Report.pattern_id == obj.id).values(pattern_id=None))
        await super().delete(obj, commit=commit)
