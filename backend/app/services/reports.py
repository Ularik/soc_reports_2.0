import math

from app.models import Incident, Pattern, Report, User
from app.repositories import (
    IncidentRepository,
    OrganizationRepository,
    PatternRepository,
    ReportFilter,
    ReportRepository,
    TagRepository,
)
from app.schemas.report import ReportCreate
from app.services.incidents import attach_report

PAGE_SIZE = 20


class ReportValidationError(ValueError):
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field
        self.message = message


async def list_reports_page(reports: ReportRepository, flt: ReportFilter, page: int, page_size: int = PAGE_SIZE):
    """Страница списка; номер страницы ограничивается последней существующей."""
    total = await reports.count_filtered(flt)
    pages = max(1, math.ceil(total / page_size))
    page = min(page, pages)
    items = await reports.list_page(flt, offset=(page - 1) * page_size, limit=page_size)
    return {'items': items, 'total': total, 'page': page, 'pages': pages, 'page_size': page_size}


async def resolve_pattern(patterns: PatternRepository, data: ReportCreate) -> Pattern | None:
    """Шаблон отчёта: существующий по id, по точному имени, или новый из полей отчёта (без commit)."""
    if data.pattern_id is not None:
        pattern = await patterns.get(data.pattern_id)
        if pattern is None:
            raise ReportValidationError('pattern_id', 'Шаблон не найден')
        return pattern

    if not data.pattern_name:
        return None

    pattern = await patterns.get_by_name(data.pattern_name)
    if pattern is None:
        pattern = await patterns.add(Pattern(
            name=data.pattern_name,
            country=data.country or None,
            attack_type=data.attack_type,
            description=data.short_description,
            methods=data.methods,
            detection_tool=data.detection_tool,
            protocols_ports=data.protocols_ports[:100],
            risk_assessment=data.risk_assessment,
            potential_impact=data.potential_impact,
            data_or_payload=data.data_or_payload,
            response_actions=data.response_actions,
        ), commit=False)
    return pattern


async def resolve_incident(incidents: IncidentRepository, data: ReportCreate) -> Incident | None:
    """Явно указанный инцидент (или None — тогда он подбирается автоматически)."""
    if data.incident_id is None:
        return None
    incident = await incidents.get(data.incident_id)
    if incident is None:
        raise ReportValidationError('incident_id', 'Инцидент не найден')
    if incident.organization_id != data.organization_id:
        raise ReportValidationError('incident_id', 'Инцидент относится к другой организации')
    return incident


async def create_report(
    reports: ReportRepository,
    patterns: PatternRepository,
    organizations: OrganizationRepository,
    incidents: IncidentRepository,
    tags: TagRepository,
    data: ReportCreate,
    user: User,
) -> tuple[Report, Incident, bool]:
    """Создаёт отчёт и привязывает его к инциденту. Возвращает (отчёт, инцидент, создан ли новый инцидент)."""
    if not await organizations.exists(data.organization_id):
        raise ReportValidationError('organization_id', 'Организация не найдена')
    incident = await resolve_incident(incidents, data)

    pattern = await resolve_pattern(patterns, data)
    fields = data.model_dump(exclude={'pattern_id', 'pattern_name', 'incident_id', 'tags'})
    report = Report(**fields, user=user, pattern=pattern)
    for name in ('country', 'attack_type', 'cve', 'host'):
        # необязательные поля без значения храним как NULL, как раньше
        if not getattr(report, name):
            setattr(report, name, None)

    # отчёт, инцидент, атрибуты, теги и новый шаблон сохраняются одной транзакцией
    incident, created = await attach_report(incidents, tags, report, data.tags, incident)
    await reports.add(report)
    # перечитываем вместе с organization: в async её нельзя догрузить лениво
    return (
        await reports.get(report.id, reload=True),
        await incidents.get(incident.id, reload=True),
        created,
    )
