"""Инциденты: привязка отчёта к инциденту (N:1), атрибуты и корреляция.

Как это работает:
1. При создании отчёта ищется открытый инцидент той же организации с теми же source_ip,
   destination_ip, destination_port и attack_type, по времени не дальше INCIDENT_GROUPING_WINDOW_HOURS.
   Нашёлся — отчёт прикрепляется к нему, нет — создаётся новый инцидент. Инцидент можно указать явно.
2. Ключевые поля отчёта (IP, порт, тип атаки, средство) и его атрибуты (report_attributes: страна, CVE,
   хост, payload, URL…) становятся атрибутами инцидента (incident_attributes); повторы не добавляются.
   Атрибуты можно добавлять и вручную.
3. Корреляция — другие инциденты (любых организаций) с атрибутом той же группы и тем же значением;
   у обоих атрибутов корреляция должна быть включена (как disable_correlation в MISP). Значение
   галочки у нового атрибута — галочка поля в инциденте (Incident.correlation_types), а если её нет —
   «коррелировать по умолчанию» его типа (справочники). Галочка поля переключает сразу все атрибуты
   этого типа в инциденте.
"""
import math
from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import update

from app import normalize
from app.constants import (
    ATTRIBUTE_TYPES,
    INCIDENT_GROUPING_WINDOW_HOURS,
    INCIDENT_STATUS_NEW,
    RISK_LEVELS,
)
from app.models import Incident, IncidentAttribute, Report, Tag
from app.repositories import (
    AttributeTypeRepository,
    IncidentFilter,
    IncidentRepository,
    OrganizationRepository,
    TagRepository,
)
from app.schemas import IncidentCreate

PAGE_SIZE = 20
# сколько связанных инцидентов показывать
CORRELATIONS_LIMIT = 50


class InvalidAttribute(ValueError):
    """Значение атрибута не подходит; текст — для пользователя."""


class IncidentValidationError(ValueError):
    """Ошибка в данных нового инцидента; loc — путь к полю в теле запроса, как у ошибок схемы."""

    def __init__(self, loc: tuple, message: str):
        super().__init__(message)
        self.loc = loc
        self.message = message


def key_attributes(item) -> list[tuple[str, str]]:
    """Атрибуты из ключевых полей инцидента или отчёта: IP источника и назначения (по ним корреляция).
    Порт, тип атаки и средство обнаружения — только колонки (миграция 0014)."""
    return [('ip-src', item.source_ip), ('ip-dst', item.destination_ip)]


def report_attributes(report: Report) -> list[tuple[str, str, str]]:
    """[(тип, значение, комментарий)] атрибутов инцидента, которые даёт отчёт: IP и его атрибуты."""
    values = [(type_, value, '') for type_, value in key_attributes(report)]
    values += [(a.type, a.value, a.comment) for a in report.attributes]
    return [(type_, value, comment) for type_, value, comment in values if value and str(value).strip()]


def normalize_attribute(type_: str, value: str) -> tuple[str, str, str]:
    """(тип, значение для показа, нормализованное). Хост, оказавшийся IP-адресом, становится IP назначения
    (MISP не примет IP как hostname/domain, а так он коррелирует с другими IP). Бросает InvalidAttribute."""
    spec = ATTRIBUTE_TYPES.get(type_)
    if spec is None:
        raise InvalidAttribute(f'Неизвестный тип атрибута: {type_}')
    try:
        shown, normalized = normalize.attribute_value(spec.kind, value)
    except ValueError as err:
        raise InvalidAttribute(str(err)) from None
    if spec.kind == 'host':
        try:
            normalize.ip(shown)
            type_ = 'ip-dst'
        except ValueError:
            pass
    return type_, shown, normalized


def build_attribute(
    incident_id: int,
    type_: str,
    value: str,
    correlate_defaults: dict[str, bool],
    *,
    report_id: int | None = None,
    comment: str = '',
    to_ids: bool | None = None,
    disable_correlation: bool | None = None,
) -> IncidentAttribute:
    """Новый атрибут с нормализованным значением; флаги по умолчанию — из типа. Бросает InvalidAttribute."""
    type_, shown, normalized = normalize_attribute(type_, value)
    spec = ATTRIBUTE_TYPES[type_]
    return IncidentAttribute(
        incident_id=incident_id,
        report_id=report_id,
        type=type_,
        value=shown,
        value_normalized=normalized,
        value_inet=shown if spec.kind == 'ip' else None,
        correlation_group=spec.group or type_,
        comment=comment,
        to_ids=spec.to_ids if to_ids is None else to_ids,
        disable_correlation=(not correlate_defaults.get(type_, spec.correlate)
                             if disable_correlation is None else disable_correlation),
    )


def incident_title(report) -> str:
    """'Тип атаки: источник → назначение:порт' по ключевым полям отчёта или нового инцидента."""
    target = report.destination_ip
    if report.destination_port is not None:
        target = f'[{target}]:{report.destination_port}' if ':' in target else f'{target}:{report.destination_port}'
    return f'{report.attack_type or "Инцидент"}: {report.source_ip} → {target}'[:255]


def higher_risk(a: str, b: str) -> str:
    """Более высокая из двух критичностей (RISK_LEVELS — от высокой к низкой)."""
    rank = {level: i for i, level in enumerate(RISK_LEVELS)}
    return min(a, b, key=lambda level: rank.get(level, len(RISK_LEVELS)))


async def find_incident_for(incidents: IncidentRepository, report: Report) -> Incident | None:
    """Открытый инцидент, к которому стоит прикрепить отчёт (те же ключевые поля, близко по времени)."""
    if report.organization_id is None:
        return None
    window = timedelta(hours=INCIDENT_GROUPING_WINDOW_HOURS)
    return await incidents.find_open_for_grouping(
        organization_id=report.organization_id,
        source_ip=report.source_ip,
        destination_ip=report.destination_ip,
        destination_port=report.destination_port,
        attack_type=report.attack_type,
        detected_at=report.detection_date,
        window=window,
    )


def new_incident(report: Report) -> Incident:
    return Incident(
        organization_id=report.organization_id,
        title=incident_title(report),
        status=INCIDENT_STATUS_NEW,
        severity=report.risk_assessment,
        source_ip=report.source_ip,
        destination_ip=report.destination_ip,
        destination_port=report.destination_port,
        attack_type=report.attack_type,
        detection_tool=report.detection_tool,
        first_seen=report.detection_date,
        last_seen=report.detection_date,
        reports_count=0,
        tags=[],
    )


def add_report_to(incident: Incident, report: Report) -> None:
    """Обновляет сводные поля инцидента новым отчётом."""
    detected = report.detection_date
    incident.first_seen = min(incident.first_seen, detected, key=_comparable)
    incident.last_seen = max(incident.last_seen, detected, key=_comparable)
    incident.reports_count += 1
    incident.severity = higher_risk(incident.severity, report.risk_assessment)
    if incident.destination_port is None and report.destination_port is not None:
        incident.destination_port = report.destination_port


async def delete_report(incidents: IncidentRepository, report: Report) -> Incident | None:
    """Удаляет отчёт и пересчитывает сводные поля его инцидента (возвращает инцидент, если он был).

    Инцидент остаётся, даже если отчётов в нём не осталось; атрибуты, скопированные из отчёта,
    остаются у инцидента (как добавленные вручную) — то же значение могло прийти и в других отчётах."""
    incident = await incidents.get(report.incident_id) if report.incident_id else None
    await incidents.session.execute(
        update(IncidentAttribute).where(IncidentAttribute.report_id == report.id).values(report_id=None)
        .execution_options(synchronize_session='fetch'))
    await incidents.session.delete(report)
    await incidents.session.flush()
    if incident is not None:
        remaining = await incidents.reports_of(incident.id)
        incident.reports_count = len(remaining)
        if remaining:
            dates = [r.detection_date for r in remaining]
            incident.first_seen = min(dates, key=_comparable)
            incident.last_seen = max(dates, key=_comparable)
    await incidents.commit()
    return incident


def _comparable(value):
    # SQLite отдаёт время без пояса (это UTC) — сравниваем без tzinfo
    return value.replace(tzinfo=None) if value.tzinfo else value


def add_tags(incident: Incident, tags: list[Tag]) -> None:
    current = {tag.name for tag in incident.tags}
    incident.tags.extend(tag for tag in tags if tag.name not in current)


async def attach_report(
    incidents: IncidentRepository,
    tags: TagRepository,
    report: Report,
    tag_names: list[str],
    incident: Incident | None = None,
    replace_tags: bool = False,
) -> tuple[Incident, bool]:
    """Привязывает отчёт к инциденту (явно указанному, найденному или новому) без commit.

    Теги добавляются к тегам инцидента; replace_tags — заменяют их (отчёт к инциденту из его карточки:
    форма показывает все теги инцидента, и удалённый в ней тег должен уйти).
    Возвращает (инцидент, создан ли новый)."""
    if incident is None:
        incident = await find_incident_for(incidents, report)
    created = incident is None
    if created:
        incident = await incidents.add(new_incident(report), commit=False)

    add_report_to(incident, report)
    if replace_tags:
        incident.tags = await tags.get_or_create(tag_names)
    else:
        add_tags(incident, await tags.get_or_create(tag_names))
    await incidents.session.flush()  # нужен incident.id
    report.incident_id = incident.id
    incidents.session.add(report)
    await incidents.session.flush()  # нужен report.id — для report_id атрибутов

    defaults = incident_defaults(incident, await AttributeTypeRepository(incidents.session).correlate_defaults())
    known = set() if created else await incidents.attribute_keys(incident.id)
    for type_, value, comment in report_attributes(report):
        try:
            attribute = build_attribute(incident.id, type_, value, defaults, report_id=report.id, comment=comment)
        except InvalidAttribute:
            continue  # значения отчёта уже проверены при создании; на всякий случай не роняем сохранение
        key = (attribute.type, attribute.value_normalized)
        if key not in known:
            known.add(key)
            incidents.session.add(attribute)
    return incident, created


async def create_incident(
    incidents: IncidentRepository,
    organizations: OrganizationRepository,
    tags: TagRepository,
    data: IncidentCreate,
) -> Incident:
    """Новый инцидент напрямую: ключевые поля, теги и атрибуты (ключевые поля тоже становятся атрибутами).

    Отчёт не создаётся — его можно добавить к инциденту позже. Бросает IncidentValidationError."""
    if not await organizations.exists(data.organization_id):
        raise IncidentValidationError(('body', 'organization_id'), 'Организация не найдена')
    defaults = await AttributeTypeRepository(incidents.session).correlate_defaults()
    # проверяем атрибуты до записи в БД: ошибка — у конкретной строки
    attributes = []
    for i, item in enumerate(data.attributes):
        try:
            attributes.append(build_attribute(
                0, item.type, item.value, defaults, comment=item.comment,
                to_ids=item.to_ids, disable_correlation=item.disable_correlation))
        except InvalidAttribute as err:
            raise IncidentValidationError(('body', 'attributes', i, 'value'), str(err)) from None

    attributes = [build_attribute(0, type_, value, defaults) for type_, value in key_attributes(data) if value] \
        + attributes

    incident = Incident(
        organization_id=data.organization_id,
        title=data.title or incident_title(data),
        status=INCIDENT_STATUS_NEW,
        severity=data.severity,
        source_ip=data.source_ip,
        destination_ip=data.destination_ip,
        destination_port=data.destination_port,
        attack_type=data.attack_type or None,
        detection_tool=data.detection_tool,
        first_seen=data.detection_date,
        last_seen=data.detection_date,
        reports_count=0,
        tags=await tags.get_or_create(data.tags),
    )
    await incidents.add(incident, commit=False)
    await incidents.session.flush()
    known = set()
    for attribute in attributes:
        key = (attribute.type, attribute.value_normalized)
        if key not in known:  # повторы (в т.ч. с ключевыми полями) пропускаем
            known.add(key)
            attribute.incident_id = incident.id
            incidents.session.add(attribute)
    await incidents.commit()
    return await incidents.get(incident.id, reload=True)


def incident_defaults(incident: Incident, global_defaults: dict[str, bool]) -> dict[str, bool]:
    """«Коррелировать» для новых атрибутов инцидента: галочки полей инцидента поверх общих."""
    return {**global_defaults, **(incident.correlation_types or {})}


def correlation_fields(
    incident: Incident, attributes: Sequence[IncidentAttribute], global_defaults: dict[str, bool],
) -> list[dict]:
    """Галочки «корреляция по полю» для карточки: по типам, которые есть у инцидента, в порядке справочника.

    enabled — коррелируют все атрибуты типа, mixed — часть (галочки атрибутов меняли по одной),
    custom — галочка поля задана в инциденте, а не взята из справочников."""
    by_type: dict[str, list[bool]] = {}
    for attribute in attributes:
        by_type.setdefault(attribute.type, []).append(not attribute.disable_correlation)
    overrides = incident.correlation_types or {}
    order = {name: i for i, name in enumerate(ATTRIBUTE_TYPES)}
    return [
        {'type': type_, 'label': _label(type_), 'enabled': all(flags), 'mixed': any(flags) and not all(flags),
         'custom': type_ in overrides, 'default': global_defaults.get(type_, False)}
        for type_, flags in sorted(by_type.items(), key=lambda item: order.get(item[0], len(order)))
    ]


async def set_correlation_fields(
    incidents: IncidentRepository, incident: Incident, fields: dict[str, bool] | None,
    global_defaults: dict[str, bool],
) -> None:
    """Галочки полей инцидента: переключают все атрибуты типа и запоминаются для новых атрибутов.

    fields=None — сбросить к справочникам: атрибуты всех типов получают значение по умолчанию типа."""
    if fields is None:
        types = {type_ for type_, _value in await incidents.attribute_keys(incident.id)}
        for type_ in types:
            await incidents.set_correlation(incident.id, [type_], global_defaults.get(type_, False))
        incident.correlation_types = None
    else:
        for type_, correlate in fields.items():
            await incidents.set_correlation(incident.id, [type_], correlate)
        # новый dict, а не изменение старого: иначе SQLAlchemy не увидит изменения JSON
        incident.correlation_types = {**(incident.correlation_types or {}), **fields}
    await incidents.commit()


async def similar_by_ip(
    incidents: IncidentRepository, ip: str, exclude_id: int | None = None, limit: int = 20,
) -> list[dict]:
    """Инциденты (любых организаций), где IP встречается как источник или назначение; свежие первыми."""
    roles: dict[int, list[str]] = {}
    for incident_id, type_ in await incidents.with_ip(ip, exclude_id):
        if _label(type_) not in roles.setdefault(incident_id, []):
            roles[incident_id].append(_label(type_))
    found = await incidents.get_many(roles)
    ordered = sorted(found.values(), key=lambda i: (_comparable(i.last_seen), i.id), reverse=True)[:limit]
    return [{'incident': incident, 'roles': roles[incident.id]} for incident in ordered]


async def find_correlations(
    incidents: IncidentRepository,
    incident_id: int,
    limit: int = CORRELATIONS_LIMIT,
) -> list[dict]:
    """Связанные инциденты (любых организаций) с совпавшими атрибутами; свежие первыми."""
    rows = await incidents.correlated(incident_id)
    matches: dict[int, list[dict]] = {}
    for other_id, mine_type, other_type, value in rows:
        if other_id not in matches and len(matches) >= limit:
            continue
        matches.setdefault(other_id, []).append({
            'type': mine_type, 'label': _label(mine_type),
            'other_type': other_type, 'other_label': _label(other_type),
            'value': value,
        })
    others = await incidents.get_many(matches)
    return [{'incident': others[other_id], 'matches': found}
            for other_id, found in matches.items() if other_id in others]


def _label(type_: str) -> str:
    spec = ATTRIBUTE_TYPES.get(type_)
    return spec.label if spec else type_


def attribute_types(correlate_defaults: dict[str, bool]) -> list[dict]:
    """Справочник типов для API: подписи, MISP-тип и текущее «коррелировать по умолчанию»."""
    return [
        {'name': name, 'label': spec.label, 'misp_type': spec.misp_type, 'category': spec.category,
         'correlate_default': correlate_defaults[name], 'to_ids_default': spec.to_ids}
        for name, spec in ATTRIBUTE_TYPES.items()
    ]


async def list_incidents_page(
    incidents: IncidentRepository, flt: IncidentFilter, page: int, page_size: int = PAGE_SIZE,
) -> dict:
    total = await incidents.count_filtered(flt)
    pages = max(1, math.ceil(total / page_size))
    page = min(page, pages)
    items = await incidents.list_page(flt, offset=(page - 1) * page_size, limit=page_size)
    return {'items': items, 'total': total, 'page': page, 'pages': pages, 'page_size': page_size}
