from collections.abc import Sequence

from sqlalchemy import update

from app.models import Incident, Organization, Report
from app.repositories.base import SQLAlchemyRepository


class OrganizationRepository(SQLAlchemyRepository[Organization]):
    model = Organization

    async def list_ordered(self) -> Sequence[Organization]:
        return await self.find(order_by=[Organization.name_en])

    async def delete(self, obj: Organization, *, commit: bool = True) -> None:
        # внешние ключи без ON DELETE SET NULL (схема из Django-проекта) — обнуляем ссылки сами
        await self.session.execute(
            update(Report).where(Report.organization_id == obj.id).values(organization_id=None))
        # у incidents есть ON DELETE SET NULL, но SQLite (тесты) внешние ключи не проверяет
        await self.session.execute(
            update(Incident).where(Incident.organization_id == obj.id).values(organization_id=None))
        await super().delete(obj, commit=commit)
