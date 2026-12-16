from sqlalchemy import select

from app.constants import ATTRIBUTE_TYPES
from app.models import AttributeTypeSetting
from app.repositories.base import SQLAlchemyRepository


class AttributeTypeRepository(SQLAlchemyRepository[AttributeTypeSetting]):
    model = AttributeTypeSetting

    async def correlate_defaults(self) -> dict[str, bool]:
        """Тип -> коррелировать ли новые атрибуты. Без строки в таблице — значение из ATTRIBUTE_TYPES."""
        stored = dict((await self.session.execute(
            select(AttributeTypeSetting.name, AttributeTypeSetting.correlate_default))).all())
        return {name: stored.get(name, spec.correlate) for name, spec in ATTRIBUTE_TYPES.items()}

    async def save(self, values: dict[str, bool]) -> None:
        for name, correlate in values.items():
            await self.session.merge(AttributeTypeSetting(name=name, correlate_default=correlate))
        await self.commit()
