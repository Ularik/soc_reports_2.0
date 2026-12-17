"""Инциденты, их атрибуты, теги и справочник типов атрибутов."""
from fastapi import APIRouter, HTTPException, Query, status
from fastapi.exceptions import RequestValidationError

from app import normalize
from app.deps import (
    AttributeTypeRepo,
    CurrentUser,
    IncidentRepo,
    OrganizationRepo,
    StaffUser,
    TagRepo,
)
from app.models import Incident, IncidentAttribute
from app.repositories import AttributeTypeRepository, IncidentFilter, IncidentRepository
from app.routers.reports import correlations_notice
from app.schemas import (
    AttributeTypeOut,
    AttributeTypesIn,
    CorrelatedIncident,
    IncidentAttributeIn,
    IncidentAttributes,
    IncidentAttributeUpdate,
    IncidentCorrelationFieldsIn,
    IncidentCreate,
    IncidentCreated,
    IncidentDetail,
    IncidentOut,
    IncidentPage,
    IncidentSendResult,
    IncidentStatus,
    IncidentTagsIn,
    IncidentUpdate,
    Notice,
    SimilarIncident,
    TagOut,
)
from app.routers.ip_check import check_ip_or_http_error
from app.services import abuseipdb, misp
from app.services.incidents import (
    IncidentValidationError,
    InvalidAttribute,
    attribute_types,
    build_attribute,
    correlation_fields,
    create_incident,
    find_correlations,
    incident_defaults,
    list_incidents_page,
    set_correlation_fields,
    similar_by_ip,
)
from app.timeutils import now_utc

router = APIRouter(tags=['incidents'])


async def _get_incident(incidents: IncidentRepository, incident_id: int) -> Incident:
    incident = await incidents.get(incident_id)
    if incident is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'Инцидент не найден')
    return incident


async def _get_attribute(incidents: IncidentRepository, incident_id: int, attribute_id: int) -> IncidentAttribute:
    attribute = await incidents.get_attribute(incident_id, attribute_id)
    if attribute is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'Атрибут не найден')
    return attribute


async def _attributes(incidents: IncidentRepository, incident_id: int) -> dict:
    """Атрибуты, галочки полей и связанные инциденты — ответ на любое изменение атрибутов."""
    incident = await incidents.get(incident_id)
    attributes = await incidents.attributes_of(incident_id)
    global_defaults = await AttributeTypeRepository(incidents.session).correlate_defaults()
    return {
        'attributes': attributes,
        'correlation_fields': correlation_fields(incident, attributes, global_defaults),
        'correlations': await find_correlations(incidents, incident_id),
    }


@router.get('/incidents', response_model=IncidentPage)
async def list_incidents(
    incidents: IncidentRepo,
    _: CurrentUser,
    status_: IncidentStatus | None = Query(None, alias='status'),
    organization_id: int | None = None,
    tag: str | None = None,
    source_ip: str | None = None,
    page: int = Query(1, ge=1),
):
    if source_ip:
        try:
            source_ip = normalize.ip(source_ip)
        except ValueError:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, 'Некорректный IP-адрес') from None
    flt = IncidentFilter(
        status=status_,
        organization_id=organization_id,
        tag=normalize.tag(tag) if tag else None,
        source_ip=source_ip or None,
    )
    return await list_incidents_page(incidents, flt, page)


@router.post('/incidents', response_model=IncidentCreated, status_code=status.HTTP_201_CREATED)
async def add_incident(body: IncidentCreate, organizations: OrganizationRepo, incidents: IncidentRepo,
                       tags: TagRepo, _: CurrentUser):
    """Новый инцидент напрямую: ключевые поля, теги и атрибуты. Отчёт не создаётся и ничего не отправляется:
    отчёт можно добавить к инциденту позже (POST /reports с incident_id), MISP — кнопкой."""
    try:
        incident = await create_incident(incidents, organizations, tags, body)
    except IncidentValidationError as err:
        raise RequestValidationError([{
            'type': 'value_error', 'loc': err.loc, 'msg': err.message, 'input': None,
        }]) from None

    result = await _attributes(incidents, incident.id)
    notices = [Notice(level='success', text=f'Инцидент #{incident.id} создан')]
    if result['correlations']:
        notices.append(correlations_notice(result['correlations']))
    return {'incident': incident, **result, 'notices': notices}


@router.get('/incidents/similar', response_model=list[SimilarIncident])
async def similar_incidents(
    incidents: IncidentRepo, _: CurrentUser, source_ip: str, exclude: int | None = None,
):
    """Инциденты, где этот IP уже встречался (источником или назначением) — проверка перед созданием."""
    try:
        ip = normalize.ip(source_ip)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'Некорректный IP-адрес') from None
    return await similar_by_ip(incidents, ip, exclude)


@router.get('/incidents/{incident_id}', response_model=IncidentDetail)
async def incident_detail(incident_id: int, incidents: IncidentRepo, _: CurrentUser):
    incident = await _get_incident(incidents, incident_id)
    return {
        **IncidentOut.model_validate(incident).model_dump(),
        **await _attributes(incidents, incident.id),
        'reports': await incidents.reports_of(incident.id),
    }


@router.get('/incidents/{incident_id}/correlations', response_model=list[CorrelatedIncident])
async def incident_correlations(incident_id: int, incidents: IncidentRepo, _: CurrentUser):
    incident = await _get_incident(incidents, incident_id)
    return await find_correlations(incidents, incident.id)


# --- атрибуты ---

@router.post('/incidents/{incident_id}/attributes', response_model=IncidentAttributes,
             status_code=status.HTTP_201_CREATED)
async def add_attribute(
    incident_id: int, body: IncidentAttributeIn, incidents: IncidentRepo, types: AttributeTypeRepo, _: CurrentUser,
):
    """Добавить атрибут вручную. Значение проверяется и нормализуется по типу; повтор — 409."""
    incident = await _get_incident(incidents, incident_id)
    try:
        attribute = build_attribute(
            incident.id, body.type, body.value, incident_defaults(incident, await types.correlate_defaults()),
            comment=body.comment, to_ids=body.to_ids, disable_correlation=body.disable_correlation)
    except InvalidAttribute as err:
        raise RequestValidationError([{
            'type': 'value_error', 'loc': ('body', 'value'), 'msg': str(err), 'input': body.value,
        }]) from None
    if (attribute.type, attribute.value_normalized) in await incidents.attribute_keys(incident.id):
        raise HTTPException(status.HTTP_409_CONFLICT, f'Атрибут «{attribute.label}: {attribute.value}» уже есть')
    await incidents.add(attribute)
    return await _attributes(incidents, incident.id)


@router.post('/incidents/{incident_id}/abuseipdb', response_model=IncidentAttributes,
             responses={400: {}, 502: {}, 503: {}})
async def add_abuseipdb_attributes(incident_id: int, incidents: IncidentRepo, types: AttributeTypeRepo,
                                   _: CurrentUser):
    """Проверить IP источника в AbuseIPDB и сохранить результат атрибутами инцидента.

    Прежние атрибуты из проверки (комментарий начинается с «AbuseIPDB») заменяются; страна добавляется,
    только если её у инцидента нет; совпадающие значения не дублируются."""
    incident = await _get_incident(incidents, incident_id)
    result = await check_ip_or_http_error(normalize.ip(str(incident.source_ip)))

    for old in await incidents.attributes_of(incident.id):
        if old.type in abuseipdb.ATTRIBUTE_TYPES and old.comment.startswith(abuseipdb.COMMENT_PREFIX):
            await incidents.delete(old, commit=False)
    await incidents.session.flush()

    keys = await incidents.attribute_keys(incident.id)
    has_country = any(type_ == 'country' for type_, _value in keys)
    defaults = incident_defaults(incident, await types.correlate_defaults())
    for item in result['attributes']:
        if item['type'] == 'country' and has_country:
            continue
        try:
            attribute = build_attribute(incident.id, item['type'], item['value'], defaults, comment=item['comment'])
        except InvalidAttribute:
            continue  # значение не прошло проверку типа (например странный hostname) — пропускаем
        if (attribute.type, attribute.value_normalized) in keys:
            continue
        keys.add((attribute.type, attribute.value_normalized))
        await incidents.add(attribute, commit=False)
    await incidents.commit()
    return await _attributes(incidents, incident.id)


@router.put('/incidents/{incident_id}/correlation-fields', response_model=IncidentAttributes)
async def set_incident_correlation_fields(
    incident_id: int, body: IncidentCorrelationFieldsIn, incidents: IncidentRepo, types: AttributeTypeRepo,
    _: CurrentUser,
):
    """Корреляция по полям: галочка переключает все атрибуты типа в инциденте и действует на новые.
    fields=null — вернуть значения по умолчанию из справочников."""
    incident = await _get_incident(incidents, incident_id)
    await set_correlation_fields(incidents, incident, body.fields, await types.correlate_defaults())
    return await _attributes(incidents, incident.id)


@router.patch('/incidents/{incident_id}/attributes/{attribute_id}', response_model=IncidentAttributes)
async def update_attribute(
    incident_id: int, attribute_id: int, body: IncidentAttributeUpdate, incidents: IncidentRepo, _: CurrentUser,
):
    """Комментарий, флаг IDS и корреляция атрибута."""
    attribute = await _get_attribute(incidents, incident_id, attribute_id)
    await incidents.update(attribute, body.model_dump(exclude_unset=True, exclude_none=True))
    return await _attributes(incidents, incident_id)


@router.delete('/incidents/{incident_id}/attributes/{attribute_id}', response_model=IncidentAttributes)
async def delete_attribute(incident_id: int, attribute_id: int, incidents: IncidentRepo, _: CurrentUser):
    attribute = await _get_attribute(incidents, incident_id, attribute_id)
    await incidents.delete(attribute)
    return await _attributes(incidents, incident_id)


@router.post('/incidents/{incident_id}/send/misp', response_model=IncidentSendResult)
async def send_to_misp(incident_id: int, incidents: IncidentRepo, _: CurrentUser):
    """Создать или обновить событие MISP по инциденту (повторная отправка обновляет событие)."""
    incident = await _get_incident(incidents, incident_id)
    notice = await misp.send_incident(incident, await incidents.attributes_of(incident.id))
    if notice.level == 'success':
        await incidents.update(incident, {'misp_sent_at': now_utc()})
    return {'incident': await incidents.get(incident.id, reload=True), 'notices': [notice]}


@router.patch('/incidents/{incident_id}', response_model=IncidentOut)
async def update_incident(incident_id: int, body: IncidentUpdate, incidents: IncidentRepo, _: CurrentUser):
    incident = await _get_incident(incidents, incident_id)
    await incidents.update(incident, body.model_dump(exclude_unset=True, exclude_none=True))
    return await incidents.get(incident.id, reload=True)


@router.delete('/incidents/{incident_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_incident(incident_id: int, incidents: IncidentRepo, _: StaffUser, with_reports: bool = False):
    """Удалить инцидент с атрибутами (только staff). Его отчёты удаляются (with_reports=true)
    или остаются без инцидента. Событие в MISP не удаляется."""
    incident = await _get_incident(incidents, incident_id)
    await incidents.remove(incident, with_reports=with_reports)
    await incidents.commit()


@router.put('/incidents/{incident_id}/tags', response_model=IncidentOut)
async def set_incident_tags(
    incident_id: int, body: IncidentTagsIn, incidents: IncidentRepo, tags: TagRepo, _: CurrentUser,
):
    """Заменяет теги инцидента; новые теги создаются."""
    incident = await _get_incident(incidents, incident_id)
    incident.tags = await tags.get_or_create(body.tags)
    await incidents.commit()
    return await incidents.get(incident.id, reload=True)


@router.get('/tags', response_model=list[TagOut])
async def list_tags(tags: TagRepo, _: CurrentUser):
    return await tags.list_ordered()


# --- справочник типов атрибутов ---

@router.get('/attribute-types', response_model=list[AttributeTypeOut])
async def get_attribute_types(types: AttributeTypeRepo, _: CurrentUser):
    return attribute_types(await types.correlate_defaults())


@router.put('/attribute-types', response_model=list[AttributeTypeOut])
async def save_attribute_types(body: AttributeTypesIn, types: AttributeTypeRepo, _: StaffUser):
    """«Коррелировать по умолчанию» для типов (только staff). Действует на новые атрибуты."""
    await types.save(body.correlate_default)
    return attribute_types(await types.correlate_defaults())
