"""Отправка инцидента в MISP как события (Event) через REST API.

Событие получает uuid инцидента, атрибуты — uuid атрибутов инцидента (incident_attributes),
тип и категорию — из справочника типов (constants.ATTRIBUTE_TYPES), флаги to_ids и
disable_correlation — как у атрибута. Поэтому повторная отправка не создаёт дублей: если событие
уже есть, оно обновляется через /events/edit/{uuid}, а атрибуты с теми же uuid — перезаписываются.
Атрибут, удалённый в приложении, в MISP не удаляется — это делается в самом MISP.
"""
import logging
from collections.abc import Sequence

import httpx

from app import normalize
from app.config import settings
from app.constants import ATTRIBUTE_TYPES, MISP_EXCLUDED_TYPES
from app.models import Incident, IncidentAttribute
from app.schemas import Notice
from app.timeutils import localtime

logger = logging.getLogger('reports')

TIMEOUT = 15

# Критичность -> threat_level_id (1 High, 2 Medium, 3 Low, 4 Undefined)
THREAT_LEVELS = {'Критическая': '1', 'Высокая': '1', 'Средняя': '2', 'Низкая': '3'}
# Статус инцидента -> analysis (0 Initial, 1 Ongoing, 2 Completed)
ANALYSIS = {'new': '0', 'in_progress': '1', 'resolved': '2', 'false_positive': '2'}
# distribution события: 0 — только своя организация. Шире — осознанно, в самом MISP
DISTRIBUTION = '0'


class MispError(Exception):
    """Ошибка обращения к MISP; текст пригоден для показа пользователю."""


def is_configured() -> bool:
    return bool(settings.misp_url and settings.misp_api_key)


def _base_url() -> str:
    return settings.misp_url.rstrip('/')


def _attribute(attribute: IncidentAttribute) -> dict:
    spec = ATTRIBUTE_TYPES.get(attribute.type)
    return {
        'uuid': str(attribute.uuid),
        'type': spec.misp_type if spec else 'text',
        'category': spec.category if spec else 'Other',
        'value': attribute.value,
        'to_ids': attribute.to_ids,
        'distribution': '5',  # как у события
        'comment': attribute.comment or attribute.label,
        'disable_correlation': attribute.disable_correlation,
    }


def event_tags(incident: Incident) -> list[str]:
    """Теги события: теги инцидента и тип атаки тегом 'attack-type:<тип>' (атрибутом он не хранится)."""
    names = [tag.name for tag in incident.tags]
    if incident.attack_type and incident.attack_type.strip():
        attack_tag = normalize.tag(f'attack-type:{incident.attack_type}')
        if attack_tag not in names:
            names.append(attack_tag)
    return names


def build_event(incident: Incident, attributes: Sequence[IncidentAttribute]) -> dict:
    """Тело события MISP по инциденту."""
    return {
        'uuid': str(incident.uuid),
        'info': incident.title,
        'date': localtime(incident.first_seen).date().isoformat(),
        'threat_level_id': THREAT_LEVELS.get(incident.severity, '4'),
        'analysis': ANALYSIS.get(incident.status, '0'),
        'distribution': DISTRIBUTION,
        'published': False,
        'Attribute': [_attribute(a) for a in attributes if a.type not in MISP_EXCLUDED_TYPES],
        'Tag': [{'name': name} for name in event_tags(incident)],
    }


def _error_text(err: Exception) -> str:
    response = err.response if isinstance(err, httpx.HTTPStatusError) else None
    if response is None:
        if isinstance(err, httpx.ConnectError):
            return 'MISP недоступен'
        if isinstance(err, httpx.TimeoutException):
            return 'MISP не ответил вовремя'
        return str(err) or err.__class__.__name__
    if response.is_redirect:
        return (f"HTTP {response.status_code}: MISP перенаправляет на {response.headers.get('location', '?')}; "
                'исправьте MISP_URL')
    try:
        body = response.json()
        detail = body.get('message') or body.get('name') or ''
        if body.get('errors'):
            detail = f'{detail} {body["errors"]}'.strip()
    except (ValueError, AttributeError):
        detail = response.text[:200]
    if response.status_code in (401, 403) and 'auth' in str(detail).lower():
        # например «It is not possible to use this Auth key from your IP address» — ограничение IP у ключа
        return f'HTTP {response.status_code}: {detail} (проверьте MISP_API_KEY и разрешённые IP ключа)'
    return f'HTTP {response.status_code}: {detail}'


async def push_event(event: dict) -> tuple[str, bool]:
    """Создаёт или обновляет событие. Возвращает (id события в MISP, создано ли новое). Бросает MispError."""
    headers = {
        'Authorization': settings.misp_api_key,
        'Accept': 'application/json',
        'Content-Type': 'application/json',
    }
    try:
        async with httpx.AsyncClient(base_url=_base_url(), headers=headers, timeout=TIMEOUT,
                                     verify=settings.misp_verify_ssl) as client:
            existing = await client.get(f"/events/view/{event['uuid']}")
            if existing.status_code == 404:
                response = await client.post('/events/add', json={'Event': event})
                created = True
            else:
                existing.raise_for_status()
                response = await client.post(f"/events/edit/{event['uuid']}", json={'Event': event})
                created = False
            response.raise_for_status()
            return str(response.json()['Event']['id']), created
    except (httpx.HTTPError, KeyError, ValueError, TypeError) as err:
        raise MispError(_error_text(err)) from err


async def send_incident(incident: Incident, attributes: Sequence[IncidentAttribute]) -> Notice:
    """Отправляет инцидент; ошибки не пробрасываются. level == 'success' — событие создано или обновлено."""
    if not is_configured():
        return Notice(level='error', text='MISP: интеграция не настроена (MISP_URL, MISP_API_KEY)')
    try:
        event_id, created = await push_event(build_event(incident, attributes))
    except MispError as err:
        logger.error('Не удалось отправить инцидент %s в MISP: %s', incident.id, err)
        return Notice(level='error', text=f'MISP: не удалось отправить инцидент: {err}')

    logger.info('Инцидент %s отправлен в MISP, событие %s (%s)', incident.id, event_id,
                'создано' if created else 'обновлено')
    action = 'создано' if created else 'обновлено'
    return Notice(level='success', text=f'MISP: событие #{event_id} {action}')
