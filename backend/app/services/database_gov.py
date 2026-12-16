"""Интеграция с «Единой базой киберугроз» (DATABASE_GOV_API_URL).

Все POST-ручки сервиса создают запись или обновляют существующую (IP — по адресу,
CVE — по паре CVE + сигнатура), поэтому повторная отправка безопасна.
"""
import asyncio
import logging
import re
from zoneinfo import ZoneInfo

import httpx

from app.config import settings
from app.schemas import Notice
from app.timeutils import localtime

logger = logging.getLogger('reports')

TIMEOUT = 10
# сервис принимает даты по Бишкеку без указания пояса
SERVICE_TZ = ZoneInfo('Asia/Bishkek')
CVE_RE = re.compile(r'^CVE-\d{4}-\d{4,}$')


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


async def _post(path, body):
    """Получает JWT и отправляет body на path.

    Возвращает True, если запись создана (201), и False, если обновлена существующая (200).
    Бросает DatabaseGovError.
    """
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

            response = await client.post(path, json=body, headers={'Authorization': f'Bearer {access_token}'})
            response.raise_for_status()
            return response.status_code == 201
    except (httpx.HTTPError, KeyError, ValueError) as err:
        raise DatabaseGovError(_error_text(err)) from err


def split_cves(value):
    """'cve-2021-41773, CVE-2021-42013' -> ['CVE-2021-41773', 'CVE-2021-42013'] (без повторов)."""
    result = []
    for item in re.split(r'[,;\s]+', value or ''):
        item = item.strip().upper()
        if item and item not in result:
            result.append(item)
    return result


def format_attack_date(value):
    """datetime -> 'YYYY-MM-DDTHH:MM:SS' по Бишкеку (UTC+6), без пояса и долей секунды."""
    value = localtime(value).astimezone(SERVICE_TZ)
    return value.replace(microsecond=0, tzinfo=None).isoformat()


async def send_black_list_ip(report) -> list[Notice]:
    """Отправляет IP источника угрозы в black-list-ip.

    Ошибки не пробрасываются: создание отчёта не должно зависеть от доступности сервиса.
    Возвращает список уведомлений для пользователя (пустой, если интеграция отключена).
    """
    if not _base_url():
        logger.info('DATABASE_GOV_API_URL не задан, IP отчёта %s не отправлен', report.id)
        return []

    ip = report.source_ip
    country = (report.country or '').strip()
    if not country:
        # country_source в сервисе обязателен
        logger.warning('У отчёта %s не указана страна, IP %s не отправлен в базу киберугроз', report.id, ip)
        return [Notice(level='warning', text=f'База IP: IP {ip} не отправлен — не указана страна')]

    try:
        created = await _post('/api/cti/black-list-ip', {
            'ip_source': ip,
            'country_source': country[:50],
            'attack_date': format_attack_date(report.detection_date),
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
    """Создаёт записи threat-list по отчёту: по одной на каждую CVE отчёта.

    Сигнатура — весь payload отчёта, описание и меры реагирования — краткое описание
    и реагирование из отчёта. Если CVE в отчёте нет, ничего не отправляется.
    """
    cves = split_cves(report.cve)
    if not cves:
        logger.info('В отчёте %s нет CVE — в базу сигнатур ничего не отправлено', report.id)
        return []
    if not _base_url():
        logger.info('DATABASE_GOV_API_URL не задан, CVE отчёта %s не отправлены', report.id)
        return []

    notices = []
    invalid = [cve for cve in cves if not CVE_RE.match(cve)]
    if invalid:
        logger.warning('Отчёт %s: CVE неверного формата пропущены: %s', report.id, ', '.join(invalid))
        notices.append(Notice(level='warning', text='База сигнатур: пропущены CVE неверного формата '
                                                    f'(ожидается CVE-ГГГГ-NNNN): {", ".join(invalid)}'))
        cves = [cve for cve in cves if cve not in invalid]
        if not cves:
            return notices

    # сигнатура — отдельный payload, а если его нет — поле Data/Payload
    signature = (getattr(report, 'payload', '') or report.data_or_payload or '').strip() or None
    description = (report.short_description or '').strip()
    response_measures = (report.response_actions or '').strip()

    if not description or not response_measures:
        # оба поля в сервисе обязательны
        logger.warning('В отчёте %s не заполнено краткое описание или реагирование, CVE не отправлены',
                       report.id)
        notices.append(Notice(level='warning', text='База сигнатур: запись не создана — '
                                                    'не заполнено краткое описание или реагирование'))
        return notices

    async def send(cve):
        return await _post('/api/cti/threat-list', {
            'cve': cve,
            'signature': signature,
            'description': description,
            'response_measures': response_measures,
        })

    # CVE отправляются параллельно; порядок результатов совпадает с порядком cves
    results = await asyncio.gather(*(send(cve) for cve in cves), return_exceptions=True)
    created, updated = [], []
    for cve, result in zip(cves, results):
        if isinstance(result, DatabaseGovError):
            logger.error('Не удалось отправить CVE %s отчёта %s в базу киберугроз: %s', cve, report.id, result)
            notices.append(Notice(level='error', text=f'База сигнатур: не удалось отправить {cve}: {result}'))
        elif isinstance(result, BaseException):
            raise result
        else:
            (created if result else updated).append(cve)

    logger.info('Отчёт %s: в базе киберугроз созданы записи CVE: %s; обновлены: %s',
                report.id, created or '-', updated or '-')
    if created:
        notices.append(Notice(level='success', text=f'База сигнатур: созданы записи: {", ".join(created)}'))
    if updated:
        notices.append(Notice(level='success',
                              text=f'База сигнатур: уже были в базе, записи обновлены: {", ".join(updated)}'))
    return notices
