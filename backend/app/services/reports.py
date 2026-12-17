import math

from app import normalize
from app.constants import PREFILL_ATTRIBUTE_TYPES
from app.models import Incident, Report, ReportAttribute, User
from app.repositories import (
    IncidentRepository,
    OrganizationRepository,
    ReportFilter,
    ReportRepository,
    TagRepository,
)
from app.schemas.report import ReportCreate
from app.services.incidents import InvalidAttribute, attach_report, key_attributes, normalize_attribute

PAGE_SIZE = 20


class ReportValidationError(ValueError):
    """Ошибка в данных отчёта; field — поле ('incident_id') или путь к нему (('attributes', 0, 'value'))."""

    def __init__(self, field: str | tuple, message: str):
        super().__init__(message)
        self.field = field
        self.message = message

    @property
    def loc(self) -> tuple:
        return ('body', *self.field) if isinstance(self.field, tuple) else ('body', self.field)


async def list_reports_page(reports: ReportRepository, flt: ReportFilter, page: int, page_size: int = PAGE_SIZE):
    """Страница списка; номер страницы ограничивается последней существующей."""
    total = await reports.count_filtered(flt)
    pages = max(1, math.ceil(total / page_size))
    page = min(page, pages)
    items = await reports.list_page(flt, offset=(page - 1) * page_size, limit=page_size)
    return {'items': items, 'total': total, 'page': page, 'pages': pages, 'page_size': page_size}


def build_report_attributes(data: ReportCreate) -> list[ReportAttribute]:
    """Атрибуты нового отчёта: нормализованные, без повторов и без повторов IP из ключевых полей.

    Несколько CVE в одном значении ('CVE-2021-41773, CVE-2021-42013') — отдельные атрибуты.
    Бросает ReportValidationError с путём к строке, где ошибка."""
    seen = set()
    for type_, value in key_attributes(data):
        if value:
            try:
                type_, _shown, normalized = normalize_attribute(type_, value)
            except InvalidAttribute:
                continue
            seen.add((type_, normalized))

    result = []
    for i, item in enumerate(data.attributes):
        cves = normalize.cve_ids(item.value) if item.type == 'vulnerability' else []
        for value in cves if len(cves) > 1 else [item.value]:
            try:
                type_, shown, normalized = normalize_attribute(item.type, value)
            except InvalidAttribute as err:
                raise ReportValidationError(('attributes', i, 'value'), str(err)) from None
            if (type_, normalized) not in seen:
                seen.add((type_, normalized))
                result.append(ReportAttribute(type=type_, value=shown, value_normalized=normalized,
                                              comment=item.comment))
    return result


async def resolve_incident(incidents: IncidentRepository, data: ReportCreate) -> Incident | None:
    """Явно указанный инцидент (или None — тогда он подбирается автоматически)."""
    if data.incident_id is None:
        return None
    incident = await incidents.get(data.incident_id)
    if incident is None:
        raise ReportValidationError('incident_id', 'Инцидент не найден')
    # инцидент без организации (её удалили) принимает отчёт любой организации — отчёт из него можно сделать всегда
    if incident.organization_id is not None and incident.organization_id != data.organization_id:
        raise ReportValidationError('incident_id', 'Инцидент относится к другой организации')
    return incident


async def create_report(
    reports: ReportRepository,
    organizations: OrganizationRepository,
    incidents: IncidentRepository,
    tags: TagRepository,
    data: ReportCreate,
    user: User,
) -> tuple[Report, Incident, bool]:
    """Создаёт отчёт с атрибутами и привязывает его к инциденту.

    Возвращает (отчёт, инцидент, создан ли новый инцидент)."""
    if not await organizations.exists(data.organization_id):
        raise ReportValidationError('organization_id', 'Организация не найдена')
    incident = await resolve_incident(incidents, data)
    # атрибуты проверяются до записи в БД: ошибка — у конкретной строки
    attributes = build_report_attributes(data)

    fields = data.model_dump(exclude={'incident_id', 'tags', 'replace_tags', 'attributes'})
    report = Report(**fields, user=user, attributes=attributes)
    if not report.attack_type:
        report.attack_type = None  # необязательное поле без значения храним как NULL, как раньше

    # отчёт, его атрибуты, инцидент, атрибуты инцидента и теги сохраняются одной транзакцией
    # replace_tags — только для явно указанного инцидента: tags — полный список его тегов (форма из карточки)
    replace_tags = incident is not None and data.replace_tags
    incident, created = await attach_report(incidents, tags, report, data.tags, incident, replace_tags)
    await reports.add(report)
    # перечитываем вместе с organization и атрибутами: в async их нельзя догрузить лениво
    return (
        await reports.get(report.id, reload=True),
        await incidents.get(incident.id, reload=True),
        created,
    )


def _comparable(value):
    # SQLite отдаёт время без пояса (это UTC) — сравниваем без tzinfo
    return value.replace(tzinfo=None) if value.tzinfo else value


async def previous_by_attack_type(
    reports: ReportRepository, incidents: IncidentRepository, attack_type: str,
) -> dict | None:
    """Данные последнего отчёта или инцидента с этим типом угрозы — для автозаполнения формы отчёта.

    Берётся самое свежее из двух: последний отчёт или последний инцидент, созданный напрямую (без отчётов).
    Атрибуты — только описывающие атаку (PREFILL_ATTRIBUTE_TYPES: комментарий, CVE, payload, Data, URL, хэши…), а не адреса и страна конкретного источника. Теги — инцидента."""
    attack_type = normalize.collapse_spaces(attack_type)
    if not attack_type:
        return None
    report = await reports.last_with_attack_type(attack_type)
    incident = await incidents.last_direct_with_attack_type(attack_type)
    if incident is not None and (report is None
                                 or _comparable(incident.created_at) > _comparable(report.created_date)):
        attributes = await incidents.attributes_of(incident.id)
        return {
            'source': 'incident', 'id': incident.id, 'incident_id': incident.id,
            'detection_date': incident.last_seen, 'attack_type': incident.attack_type,
            'detection_tool': incident.detection_tool, 'risk_assessment': incident.severity,
            'attributes': [a for a in attributes if a.type in PREFILL_ATTRIBUTE_TYPES],
            'tags': [tag.name for tag in incident.tags],
        }
    if report is None:
        return None
    parent = await incidents.get(report.incident_id) if report.incident_id else None
    return {
        'source': 'report', 'id': report.id, 'incident_id': report.incident_id,
        'detection_date': report.detection_date, 'attack_type': report.attack_type,
        'detection_tool': report.detection_tool, 'risk_assessment': report.risk_assessment,
        'attributes': [a for a in report.attributes if a.type in PREFILL_ATTRIBUTE_TYPES],
        'tags': [tag.name for tag in parent.tags] if parent else [],
    }


async def known_attack_types(reports: ReportRepository, incidents: IncidentRepository) -> list[str]:
    """Типы угроз из отчётов и инцидентов, недавно использованные первыми (подсказки в форме отчёта)."""
    last_used: dict[str, object] = {}
    for name, used in [*await reports.attack_types(), *await incidents.attack_types()]:
        used = _comparable(used)
        if name not in last_used or used > last_used[name]:
            last_used[name] = used
    return sorted(last_used, key=lambda name: last_used[name], reverse=True)
