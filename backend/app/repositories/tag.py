from collections.abc import Iterable, Sequence

from sqlalchemy import select

from app.models import Tag
from app.repositories.base import SQLAlchemyRepository


class TagRepository(SQLAlchemyRepository[Tag]):
    model = Tag

    async def list_ordered(self) -> Sequence[Tag]:
        return await self.find(order_by=[Tag.name])

    async def get_or_create(self, names: Iterable[str]) -> list[Tag]:
        """Теги по именам (уже нормализованным) в порядке names; недостающие создаются без commit."""
        names = list(dict.fromkeys(names))
        if not names:
            return []
        existing = {tag.name: tag for tag in await self.session.scalars(select(Tag).where(Tag.name.in_(names)))}
        tags = []
        for name in names:
            tag = existing.get(name)
            if tag is None:
                tag = Tag(name=name)
                self.session.add(tag)
            tags.append(tag)
        return tags
