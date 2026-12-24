"""Интеграция с «Единой базой киберугроз» (DATABASE_GOV_API_URL).

Все POST-ручки сервиса создают запись или обновляют существующую (IP — по адресу,
CVE — по паре CVE + продукт), поэтому повторная отправка безопасна.
"""
import asyncio
import logging
import re
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx

from app.config import settings
from app.schemas import Notice
from app.timeutils import localtime

logger = logging.getLogger('reports')

TIMEOUT = 10
# сервис принимает даты по Бишкеку без указания пояса
SERVICE_TZ = ZoneInfo('Asia/Bishkek')


class DatabaseGovError(Exception):
    """Ошибка обращения к сервису; текст пригоден для показа пользователю."""


def _base_url():
    return settings.database_gov_api_url.rstrip('/')


def is_configured() -> bool:
    return bool(_base_url())


def _format_detail(detail):
    if isinstance(detail, dict):
        # ошибки валидации модели: {"поле": ["сообщение", ...]}
        return '; '.join(
            f"{field}: {' '.join(map(str, errors)) if isinstance(errors, list) else errors}"
            for field, errors in detail.items()
        )
    if isinstance(detail, list):
        # ошибки схемы: [{"loc": [...], "msg": "..."}]
        return '; '.join(str(item.get('msg', item)) if isinstance(item, dict) else str(item) for item in detail)
    return str(detail)


def _error_text(err):
    response = err.response if isinstance(err, httpx.HTTPStatusError) else None
    if response is None:
        if isinstance(err, httpx.ConnectError):
            return 'сервис недоступен'
        if isinstance(err, httpx.TimeoutException):
            return 'сервис не ответил вовремя'
        return str(err) or err.__class__.__name__
    if response.status_code == 401:
        return 'ошибка авторизации (проверьте DATABASE_GOV_USERNAME/PASSWORD)'
    if response.is_redirect:
        # POST за редиректом не идём (302 превращает его в GET без тела) — нужен точный адрес в настройках
        location = response.headers.get('location', '?')
        return (f'HTTP {response.status_code}: сервис перенаправляет {response.request.url} -> {location}; '
                'исправьте DATABASE_GOV_API_URL (часто http:// вместо https://)')
    try:
        detail = _format_detail(response.json().get('detail', response.text))
    except (ValueError, AttributeError):
        detail = response.text[:200]
    return f'HTTP {response.status_code}: {detail}'


async def _get(path):
    """GET без авторизации (справочники сервиса). Бросает DatabaseGovError."""
    base_url = _base_url()
    if not base_url:
        raise DatabaseGovError('DATABASE_GOV_API_URL не задан')
    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=TIMEOUT) as client:
            response = await client.get(path)
            response.raise_for_status()
            return response.json()
    except (httpx.HTTPError, ValueError) as err:
        raise DatabaseGovError(_error_text(err)) from err


async def _authorized(method, path, body=None) -> httpx.Response:
    """Получает JWT и выполняет запрос с ним. Бросает DatabaseGovError."""
    base_url = _base_url()
    if not base_url:
        raise DatabaseGovError('DATABASE_GOV_API_URL не задан')
    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=TIMEOUT) as client:
            login_response = await client.post(
                '/api/token/pair',
                json={'email': settings.database_gov_username, 'password': settings.database_gov_password},
            )
            login_response.raise_for_status()
            access_token = login_response.json()['access']

            response = await client.request(method, path, json=body,
                                            headers={'Authorization': f'Bearer {access_token}'})
            response.raise_for_status()
            return response
    except (httpx.HTTPError, KeyError, ValueError) as err:
        raise DatabaseGovError(_error_text(err)) from err


async def _post(path, body):
    """Отправляет body на path с JWT.

    Возвращает True, если запись создана (201), и False, если обновлена существующая (200).
    Бросает DatabaseGovError.
    """
    return (await _authorized('POST', path, body)).status_code == 201


def format_attack_date(value):
    """datetime -> 'YYYY-MM-DDTHH:MM:SS' по Бишкеку (UTC+6), без пояса и долей секунды."""
    value = localtime(value).astimezone(SERVICE_TZ)
    return value.replace(microsecond=0, tzinfo=None).isoformat()


# справочник стран сервиса: название (casefold) -> код ISO; грузится один раз
_country_codes: dict[str, str] | None = None
COUNTRY_CODE_RE = re.compile(r'^[A-Za-z]{2}$')


async def country_code(value: str) -> str | None:
    """Код страны ISO 3166-1 alpha-2 для сервиса: код — как есть (заглавными),
    название — по справочнику сервиса (GET /api/cti/countries). None — страна не распознана."""
    global _country_codes
    value = ' '.join(value.split())
    if COUNTRY_CODE_RE.match(value):
        return value.upper()
    if _country_codes is None:
        countries = await _get('/api/cti/countries')
        try:
            _country_codes = {item['name'].casefold(): item['code'] for item in countries}
        except (KeyError, TypeError, AttributeError) as err:
            raise DatabaseGovError('неожиданный формат справочника стран') from err
    return _country_codes.get(value.casefold())


def _first_int(values) -> int | None:
    """Первое число из первого значения: '87' -> 87, '12 жалоб от 5 источников…' -> 12."""
    for value in values:
        if match := re.search(r'\d+', value):
            return int(match.group())
    return None


def abuse_fields(values) -> dict:
    """Поля AbuseIPDB для black-list-ip из атрибутов abuse-score и abuse-reports (если они есть).

    values(type) -> список значений атрибутов этого типа.
    """
    fields = {}
    score = _first_int(values('abuse-score'))
    if score is not None and score <= 100:
        fields['abuse_confidence'] = score
    reports = _first_int(values('abuse-reports'))
    if reports is not None:
        fields['abuse_reports'] = reports
    return fields


async def send_black_list_ip(report, incident_attributes=()) -> list[Notice]:
    """Отправляет IP источника угрозы в black-list-ip.

    Страна и данные AbuseIPDB берутся из атрибутов отчёта, а если в отчёте их нет — из атрибутов
    его инцидента (incident_attributes): проверку AbuseIPDB могли добавить в карточке инцидента позже.
    Ошибки не пробрасываются: создание отчёта не должно зависеть от доступности сервиса.
    Возвращает список уведомлений для пользователя (пустой, если интеграция отключена).
    """
    if not _base_url():
        logger.info('DATABASE_GOV_API_URL не задан, IP отчёта %s не отправлен', report.id)
        return []

    def values(type_):
        return report.values(type_) or [a.value for a in incident_attributes if a.type == type_]

    ip = report.source_ip
    # страна — атрибут отчёта; если их несколько, сервису уходит первая
    country = next(iter(values('country')), '')
    if not country:
        # country_source в сервисе обязателен
        logger.warning('У отчёта %s не указана страна, IP %s не отправлен в базу киберугроз', report.id, ip)
        return [Notice(level='warning', text=f'База IP: IP {ip} не отправлен — не указана страна')]

    try:
        code = await country_code(country)
        if code is None:
            logger.warning('Отчёт %s: страна «%s» не распознана, IP %s не отправлен', report.id, country, ip)
            return [Notice(level='warning', text=f'База IP: IP {ip} не отправлен — страна «{country}» '
                                                 'не распознана, укажите код ISO (KG, RU, US)')]
        created = await _post('/api/cti/black-list-ip', {
            'ip_source': ip,
            'country_source': code,
            'attack_date': format_attack_date(report.detection_date),
            **abuse_fields(values),
        })
    except DatabaseGovError as err:
        logger.error('Не удалось отправить IP отчёта %s в базу киберугроз: %s', report.id, err)
        return [Notice(level='error', text=f'База IP: не удалось отправить IP {ip}: {err}')]

    logger.info('IP %s отчёта %s отправлен в базу киберугроз (%s)', ip, report.id,
                'создан' if created else 'обновлён')
    if created:
        return [Notice(level='success', text=f'База IP: IP {ip} добавлен')]
    return [Notice(level='success', text=f'База IP: IP {ip} уже был в базе, запись обновлена')]


async def send_report_cti(report) -> list[Notice]:
    """Создаёт записи threat-list по отчёту: по одной на каждый атрибут CVE отчёта (без продукта).

    Описание и меры реагирования — комментарий отчёта. Если CVE в отчёте нет, ничего не отправляется.
    Запись с продуктом, CVSS и эксплуатацией создаётся вручную — send_threat_entry.
    """
    # атрибуты CVE уже нормализованы (CVE-ГГГГ-NNNN) и без повторов
    cves = report.values('vulnerability')
    if not cves:
        logger.info('В отчёте %s нет CVE — в базу CVE ничего не отправлено', report.id)
        return []
    if not _base_url():
        logger.info('DATABASE_GOV_API_URL не задан, CVE отчёта %s не отправлены', report.id)
        return []

    notices = []
    # описание и меры реагирования в сервисе обязательны — оба из комментария отчёта
    description = response_measures = report.comment.strip()
    if not description:
        logger.warning('В отчёте %s нет комментария, CVE не отправлены', report.id)
        notices.append(Notice(level='warning', text='База CVE: запись не создана — '
                                                    'в отчёте нет комментария (описание и реагирование)'))
        return notices

    async def send(cve):
        return await _post('/api/cti/threat-list', {
            'cve': cve,
            'description': description,
            'response_measures': response_measures,
        })

    # CVE отправляются параллельно; порядок результатов совпадает с порядком cves
    results = await asyncio.gather(*(send(cve) for cve in cves), return_exceptions=True)
    created, updated = [], []
    for cve, result in zip(cves, results):
        if isinstance(result, DatabaseGovError):
            logger.error('Не удалось отправить CVE %s отчёта %s в базу киберугроз: %s', cve, report.id, result)
            notices.append(Notice(level='error', text=f'База CVE: не удалось отправить {cve}: {result}'))
        elif isinstance(result, BaseException):
            raise result
        else:
            (created if result else updated).append(cve)

    logger.info('Отчёт %s: в базе киберугроз созданы записи CVE: %s; обновлены: %s',
                report.id, created or '-', updated or '-')
    if created:
        notices.append(Notice(level='success', text=f'База CVE: созданы записи: {", ".join(created)}'))
    if updated:
        notices.append(Notice(level='success',
                              text=f'База CVE: уже были в базе, записи обновлены: {", ".join(updated)}'))
    return notices


async def send_threat_entry(entry: dict) -> Notice:
    """Запись threat-list, заполненная вручную (CVE, продукт, CVSS, эксплуатация, описание, реагирование).

    Сервис создаёт запись (201) или обновляет запись своей организации с той же парой CVE + продукт (200).
    """
    name = ' / '.join(filter(None, (entry.get('cve'), entry.get('product')))) or 'без CVE и продукта'
    try:
        created = await _post('/api/cti/threat-list', entry)
    except DatabaseGovError as err:
        logger.error('Не удалось отправить запись threat-list (%s): %s', name, err)
        return Notice(level='error', text=f'База CVE: не удалось отправить запись {name}: {err}')
    logger.info('Запись threat-list (%s) %s', name, 'создана' if created else 'обновлена')
    if created:
        return Notice(level='success', text=f'База CVE: запись {name} создана')
    return Notice(level='success', text=f'База CVE: запись {name} уже была в базе, обновлена')


async def ioc_options() -> dict:
    """Справочники формы IOC: типы IOC, типы угроз, уровни критичности (GET /api/cti/ioc-options, с JWT).

    Типы пополняются в админке сервиса, поэтому берутся у него, а не задаются здесь. Бросает DatabaseGovError.
    """
    try:
        data = (await _authorized('GET', '/api/cti/ioc-options')).json()
        return {
            'ioc_types': [{'name': t['name'], 'value_format': t.get('value_format') or ''} for t in data['ioc_types']],
            'threat_types': [{'name': t['name'], 'description': t.get('description') or ''}
                             for t in data['threat_types']],
            'severities': [{'value': s['value'], 'label': s['label']} for s in data['severities']],
        }
    except (KeyError, TypeError, ValueError) as err:
        raise DatabaseGovError('неожиданный формат справочников IOC') from err


async def send_ioc(entry: dict) -> Notice:
    """IOC, заполненный вручную (тип, значение, тип угрозы, критичность, источник, комментарий, даты).

    Сервис создаёт IOC (201) или обновляет IOC своей организации с той же парой тип + значение (200).
    Даты (datetime) уходят по Бишкеку без пояса, как attack_date.
    """
    entry = {key: format_attack_date(value) if isinstance(value, datetime) else value
             for key, value in entry.items()}
    name = f"{entry['ioc_type']} {entry['value']}"
    try:
        created = await _post('/api/cti/ioc-list', entry)
    except DatabaseGovError as err:
        logger.error('Не удалось отправить IOC %s: %s', name, err)
        return Notice(level='error', text=f'База IOC: не удалось отправить {name}: {err}')
    logger.info('IOC %s %s', name, 'создан' if created else 'обновлён')
    if created:
        return Notice(level='success', text=f'База IOC: {name} добавлен')
    return Notice(level='success', text=f'База IOC: {name} уже был в базе, запись обновлена')
