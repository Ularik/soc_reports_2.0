from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from sqlalchemy import and_, distinct, func, select, update

from app.models import Organization, Report, ReportAttribute, User
from app.repositories.base import SQLAlchemyRepository

# поля, по которым строятся графики аналитики
ChartField = Literal['attack_type', 'risk_assessment', 'country']


# страна — атрибут отчёта: отчёт без страны даёт NULL, с несколькими странами — по строке на каждую
_COUNTRY_JOIN = and_(ReportAttribute.report_id == Report.id, ReportAttribute.type == 'country')


@dataclass(frozen=True)
class ReportFilter:
    """Условия отбора отчётов. Границы периода — по detection_date, включительно, в UTC."""
    detected_from: datetime | None = None
    detected_to: datetime | None = None
    organization_id: int | None = None

    def clauses(self) -> list:
        clauses = []
        if self.detected_from is not None:
            clauses.append(Report.detection_date >= self.detected_from)
        if self.detected_to is not None:
            clauses.append(Report.detection_date <= self.detected_to)
        if self.organization_id:
            clauses.append(Report.organization_id == self.organization_id)
        return clauses


class ReportRepository(SQLAlchemyRepository[Report]):
    model = Report

    # --- список и карточка ---

    async def count_filtered(self, flt: ReportFilter) -> int:
        return await self.count(*flt.clauses())

    async def list_page(self, flt: ReportFilter, offset: int, limit: int) -> Sequence[Report]:
        """Свежие сверху."""
        result = await self.session.scalars(
            select(Report).where(*flt.clauses())
            .order_by(Report.detection_date.desc(), Report.id.desc())
            .offset(offset).limit(limit)
        )
        return result.all()

    async def created_with_source_ip(self, ip: str, start: datetime, end: datetime) -> Sequence[Report]:
        """Отчёты с source_ip, созданные в [start, end]; свежие сверху."""
        result = await self.session.scalars(
            select(Report)
            .where(Report.source_ip == ip, Report.created_date.between(start, end))
            .order_by(Report.created_date.desc())
        )
        return result.all()

    # --- автозаполнение формы по типу угрозы ---

    async def last_with_attack_type(self, attack_type: str) -> Report | None:
        """Последний созданный отчёт с этим типом угрозы (без учёта регистра)."""
        result = await self.session.scalars(
            select(Report).where(func.lower(Report.attack_type) == attack_type.lower())
            .order_by(Report.created_date.desc(), Report.id.desc()).limit(1)
        )
        return result.first()

    async def attack_types(self) -> list[tuple[str, datetime]]:
        """[(тип угрозы, когда последний раз создан отчёт с ним)]."""
        result = await self.session.execute(
            select(Report.attack_type, func.max(Report.created_date))
            .where(Report.attack_type.is_not(None), Report.attack_type != '')
            .group_by(Report.attack_type)
        )
        return [tuple(row) for row in result]

    # --- аналитика ---

    async def count_by(self, flt: ReportFilter, field: ChartField) -> list[tuple[str | None, int]]:
        """[(значение поля, количество отчётов)], по убыванию количества."""
        column = ReportAttribute.value if field == 'country' else getattr(Report, field)
        count = func.count(Report.id)
        query = select(column, count).select_from(Report)
        if field == 'country':
            query = query.outerjoin(ReportAttribute, _COUNTRY_JOIN)
        result = await self.session.execute(
            query.where(*flt.clauses()).group_by(column).order_by(count.desc(), column)
        )
        return [tuple(row) for row in result]

    async def top_source_ip_countries(self, flt: ReportFilter, limit: int) -> list[tuple[str, str | None, int]]:
        """Топ пар (source_ip, страна) по числу отчётов."""
        count = func.count(Report.id)
        result = await self.session.execute(
            select(Report.source_ip, ReportAttribute.value, count)
            .select_from(Report)
            .outerjoin(ReportAttribute, _COUNTRY_JOIN)
            .where(*flt.clauses())
            .group_by(Report.source_ip, ReportAttribute.value)
            .order_by(count.desc(), Report.source_ip)
            .limit(limit)
        )
        return [tuple(row) for row in result]

    async def count_distinct_source_ips(self, flt: ReportFilter) -> int:
        return await self.session.scalar(
            select(func.count(distinct(Report.source_ip))).where(*flt.clauses())) or 0

    async def risk_counts_by_user(self, flt: ReportFilter) -> list[tuple[str | None, str | None, str, int]]:
        """[(username, organization.name_en, критичность, количество)]."""
        count = func.count(Report.id)
        result = await self.session.execute(
            select(User.username, Organization.name_en, Report.risk_assessment, count)
            .select_from(Report)
            .outerjoin(User, Report.user_id == User.id)
            .outerjoin(Organization, Report.organization_id == Organization.id)
            .where(*flt.clauses())
            .group_by(User.username, Organization.name_en, Report.risk_assessment)
        )
        return [tuple(row) for row in result]

    # --- ежемесячный отчёт ---

    async def list_chronological(self, flt: ReportFilter) -> Sequence[Report]:
        result = await self.session.scalars(
            select(Report).where(*flt.clauses()).order_by(Report.detection_date, Report.id))
        return result.all()

    async def set_risk_assessment(self, report_id: int, risk_assessment: str) -> int:
        """Меняет критичность без commit. Возвращает число изменённых строк."""
        result = await self.session.execute(
            update(Report).where(Report.id == report_id).values(risk_assessment=risk_assessment)
        )
        return result.rowcount
