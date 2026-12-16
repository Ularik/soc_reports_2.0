"""Проверка репутации IP в AbuseIPDB (GET /check), кнопка «Проверить» у source IP.

В сервис уходит только сам IP. Частные и служебные адреса (10.0.0.0/8, 192.168.0.0/16, ::1 …)
не проверяются: AbuseIPDB о них ничего не знает, а раскрывать внутреннюю адресацию незачем.
"""
import ipaddress
import logging

import httpx

from app.config import settings

logger = logging.getLogger('reports')

TIMEOUT = 10
CHECK_PAGE_URL = 'https://www.abuseipdb.com/check/'


class AbuseIpDbError(Exception):
    """Ошибка обращения к AbuseIPDB; текст пригоден для показа пользователю."""


class NotPublicIp(ValueError):
    """IP не публичный — проверять в AbuseIPDB нечего."""


def is_configured() -> bool:
    return bool(settings.abuseipdb_api_key)


def _error_text(err: Exception) -> str:
    response = err.response if isinstance(err, httpx.HTTPStatusError) else None
    if response is None:
        if isinstance(err, httpx.ConnectError):
            return 'AbuseIPDB недоступен'
        if isinstance(err, httpx.TimeoutException):
            return 'AbuseIPDB не ответил вовремя'
        return str(err) or err.__class__.__name__
    if response.status_code == 401:
        return 'HTTP 401: неверный ключ (проверьте ABUSEIPDB_API_KEY)'
    if response.status_code == 429:
        return 'HTTP 429: исчерпан дневной лимит запросов ключа AbuseIPDB'
    try:
        # {"errors": [{"detail": "...", "status": 422}]}
        detail = '; '.join(str(item.get('detail', item)) for item in response.json()['errors'])
    except (ValueError, KeyError, TypeError, AttributeError):
        detail = response.text[:200]
    return f'HTTP {response.status_code}: {detail}'


def _result(ip: str, data: dict) -> dict:
    return {
        'ip': ip,
        'abuse_confidence_score': int(data.get('abuseConfidenceScore') or 0),
        'total_reports': int(data.get('totalReports') or 0),
        'num_distinct_users': int(data.get('numDistinctUsers') or 0),
        'last_reported_at': data.get('lastReportedAt'),
        'country_code': data.get('countryCode'),
        'country_name': data.get('countryName'),
        'isp': data.get('isp'),
        'domain': data.get('domain'),
        'hostnames': data.get('hostnames') or [],
        'usage_type': data.get('usageType'),
        'is_tor': bool(data.get('isTor')),
        'is_whitelisted': bool(data.get('isWhitelisted')),
        'max_age_days': settings.abuseipdb_max_age_days,
        'url': CHECK_PAGE_URL + ip,
    }


async def check_ip(ip: str) -> dict:
    """Сведения AbuseIPDB об IP. Бросает NotPublicIp и AbuseIpDbError."""
    if not ipaddress.ip_address(ip).is_global:
        raise NotPublicIp('Частный или служебный адрес — в AbuseIPDB не проверяется')
    if not is_configured():
        raise AbuseIpDbError('AbuseIPDB: интеграция не настроена (ABUSEIPDB_API_KEY)')

    headers = {'Key': settings.abuseipdb_api_key, 'Accept': 'application/json'}
    # verbose — нужен countryName
    params = {'ipAddress': ip, 'maxAgeInDays': settings.abuseipdb_max_age_days, 'verbose': ''}
    try:
        async with httpx.AsyncClient(base_url=settings.abuseipdb_api_url.rstrip('/'), timeout=TIMEOUT) as client:
            response = await client.get('/check', params=params, headers=headers)
            response.raise_for_status()
            data = response.json()['data']
    except (httpx.HTTPError, KeyError, ValueError, TypeError) as err:
        message = _error_text(err)
        logger.error('Не удалось проверить IP %s в AbuseIPDB: %s', ip, message)
        raise AbuseIpDbError(f'AbuseIPDB: {message}') from err

    logger.info('IP %s проверен в AbuseIPDB: score %s', ip, data.get('abuseConfidenceScore'))
    return _result(ip, data)
