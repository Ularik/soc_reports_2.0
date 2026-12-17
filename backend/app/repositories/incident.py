from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, select, update
from sqlalchemy.orm import aliased

from app.constants import INCIDENT_CLOSED_STATUSES
from app.models import Incident, IncidentAttribute, Report, Tag, incident_tags
from app.repositories.base import SQLAlchemyRepository


@dataclass(frozen=True)
class IncidentFilter:
    status: str | None = None
    organization_id: int | None = None
    tag: str | None = None
    source_ip: str | None = None

    def clauses(self) -> list:
        clauses = []
        if self.status:
            clauses.append(Incident.status == self.status)
        if self.organization_id:
            clauses.append(Incident.organization_id == self.organization_id)
        if self.source_ip:
            clauses.append(Incident.source_ip == self.source_ip)
        if self.tag:
            clauses.append(Incident.id.in_(
                select(incident_tags.c.incident_id)
                .join(Tag, Tag.id == incident_tags.c.tag_id)
                .where(Tag.name == self.tag)
            ))
        return clauses


def _equals(column, value):
    """column = value, а для None — column IS NULL."""
    return column.is_(None) if value is None else column == value


class IncidentRepository(SQLAlchemyRepository[Incident]):
    model = Incident

    async def count_filtered(self, flt: IncidentFilter) -> int:
        return await self.count(*flt.clauses())

    async def list_page(self, flt: IncidentFilter, offset: int, limit: int) -> Sequence[Incident]:
        """Недавно обновлённые сверху."""
        result = await self.session.scalars(
            select(Incident).where(*flt.clauses())
            .order_by(Incident.last_seen.desc(), Incident.id.desc())
            .offset(offset).limit(limit)
        )
        return result.all()

    async def find_open_for_grouping(
        self,
        *,
        organization_id: int,
        source_ip: str,
        destination_ip: str,
        destination_port: int | None,
        attack_type: str | None,
        detected_at: datetime,
        window: timedelta,
    ) -> Incident | None:
        """Открытый инцидент той же организации с теми же ключевыми полями,
        период активности которого [first_seen, last_seen] не дальше window от detected_at."""
        result = await self.session.scalars(
            select(Incident)
            .where(
                Incident.organization_id == organization_id,
                Incident.source_ip == source_ip,
                Incident.destination_ip == destination_ip,
                _equals(Incident.destination_port, destination_port),
                _equals(Incident.attack_type, attack_type),
                Incident.status.not_in(INCIDENT_CLOSED_STATUSES),
                Incident.last_seen >= detected_at - window,
                Incident.first_seen <= detected_at + window,
            )
            .order_by(Incident.last_seen.desc(), Incident.id.desc())
            .limit(1)
        )
        return result.first()

    async def get_many(self, ids: Iterable[int]) -> dict[int, Incident]:
        ids = list(ids)
        if not ids:
            return {}
        result = await self.session.scalars(select(Incident).where(Incident.id.in_(ids)))
        return {incident.id: incident for incident in result}

    async def reports_of(self, incident_id: int) -> Sequence[Report]:
        result = await self.session.scalars(
            select(Report).where(Report.incident_id == incident_id)
            .order_by(Report.detection_date.desc(), Report.id.desc())
        )
        return result.all()

    async def remove(self, incident: Incident, *, with_reports: bool) -> list[int]:
        """Удаляет инцидент с атрибутами и тегами (без commit). Отчёты удаляются (with_reports)
        или остаются без инцидента. Возвращает id удалённых отчётов.

        Каскады делаются явно, а не через ON DELETE: в SQLite (тесты) внешние ключи не проверяются."""
        await self.session.execute(delete(IncidentAttribute).where(IncidentAttribute.incident_id == incident.id))
        reports = await self.reports_of(incident.id)
        if with_reports:
            for report in reports:
                await self.session.delete(report)
        else:
            for report in reports:
                report.incident_id = None
        await self.session.delete(incident)
        return [report.id for report in reports] if with_reports else []

    async def last_direct_with_attack_type(self, attack_type: str) -> Incident | None:
        """Последний инцидент с этим типом угрозы, созданный напрямую (без отчётов)."""
        result = await self.session.scalars(
            select(Incident)
            .where(func.lower(Incident.attack_type) == attack_type.lower(), Incident.reports_count == 0)
            .order_by(Incident.created_at.desc(), Incident.id.desc()).limit(1)
        )
        return result.first()

    async def attack_types(self) -> list[tuple[str, datetime]]:
        """[(тип угрозы, когда последний раз создан инцидент с ним)]."""
        result = await self.session.execute(
            select(Incident.attack_type, func.max(Incident.created_at))
            .where(Incident.attack_type.is_not(None), Incident.attack_type != '')
            .group_by(Incident.attack_type)
        )
        return [tuple(row) for row in result]

    # --- атрибуты и корреляция ---

    async def attributes_of(self, incident_id: int) -> Sequence[IncidentAttribute]:
        result = await self.session.scalars(
            select(IncidentAttribute).where(IncidentAttribute.incident_id == incident_id)
            .order_by(IncidentAttribute.id)
        )
        return result.all()

    async def get_attribute(self, incident_id: int, attribute_id: int) -> IncidentAttribute | None:
        attribute = await self.session.get(IncidentAttribute, attribute_id)
        return attribute if attribute is not None and attribute.incident_id == incident_id else None

    async def attribute_keys(self, incident_id: int) -> set[tuple[str, str]]:
        """{(тип, нормализованное значение)} — чтобы не добавлять повторы."""
        result = await self.session.execute(
            select(IncidentAttribute.type, IncidentAttribute.value_normalized)
            .where(IncidentAttribute.incident_id == incident_id)
        )
        return {(type_, value) for type_, value in result}

    async def set_correlation(self, incident_id: int, types: Iterable[str], correlate: bool) -> None:
        """Корреляция всех атрибутов этих типов в инциденте (без commit)."""
        await self.session.execute(
            update(IncidentAttribute)
            .where(IncidentAttribute.incident_id == incident_id, IncidentAttribute.type.in_(list(types)))
            .values(disable_correlation=not correlate)
            .execution_options(synchronize_session='fetch')
        )

    async def with_ip(self, ip: str, exclude_id: int | None = None) -> list[tuple[int, str]]:
        """[(id инцидента, тип атрибута)] — инциденты, где этот IP встречается как источник или назначение
        (в любом их отчёте)."""
        query = select(IncidentAttribute.incident_id, IncidentAttribute.type).where(
            IncidentAttribute.correlation_group == 'ip', IncidentAttribute.value_normalized == ip)
        if exclude_id is not None:
            query = query.where(IncidentAttribute.incident_id != exclude_id)
        return [tuple(row) for row in await self.session.execute(query)]

    async def correlated(self, incident_id: int, limit: int = 1000) -> list[tuple[int, str, str, str]]:
        """[(id другого инцидента, тип моего атрибута, тип совпавшего, значение)].

        Совпадение — та же группа корреляции и то же нормализованное значение, корреляция включена
        у обоих атрибутов. Свежие инциденты первыми."""
        mine = aliased(IncidentAttribute)
        other = aliased(IncidentAttribute)
        result = await self.session.execute(
            select(other.incident_id, mine.type, other.type, mine.value)
            .join(other, and_(
                other.correlation_group == mine.correlation_group,
                other.value_normalized == mine.value_normalized,
                other.incident_id != mine.incident_id,
                other.disable_correlation.is_(False),
            ))
            .where(mine.incident_id == incident_id, mine.disable_correlation.is_(False))
            .order_by(other.incident_id.desc(), mine.type, other.type, mine.value)
            .limit(limit)
        )
        return [tuple(row) for row in result]
