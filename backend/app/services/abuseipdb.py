"""Проверка репутации IP в AbuseIPDB (GET /check), кнопка «Проверить» у source IP.

В сервис уходит только сам IP. Частные и служебные адреса (10.0.0.0/8, 192.168.0.0/16, ::1 …)
не проверяются: AbuseIPDB о них ничего не знает, а раскрывать внутреннюю адресацию незачем.
"""
import ipaddress
import logging
from collections import Counter
from datetime import datetime

import httpx

from app.config import settings
from app.timeutils import localtime

logger = logging.getLogger('reports')

TIMEOUT = 10
CHECK_PAGE_URL = 'https://www.abuseipdb.com/check/'


class AbuseIpDbError(Exception):
    """Ошибка обращения к AbuseIPDB; текст пригоден для показа пользователю."""


class NotPublicIp(ValueError):
    """IP не публичный — проверять в AbuseIPDB нечего."""


# Комментарий атрибутов из проверки начинается с этой метки: по ней повторная проверка заменяет прежние атрибуты
COMMENT_PREFIX = 'AbuseIPDB'
# типы атрибутов, которые даёт проверка (страна и хосты — общие типы, заменяются только с меткой в комментарии)
ATTRIBUTE_TYPES = ('abuse-score', 'abuse-reports', 'country', 'isp', 'isp-domain', 'usage-type', 'hostname', 'link')

# категории жалоб AbuseIPDB (https://www.abuseipdb.com/categories) -> тег; теги заводит миграция 0016
TAG_NAMESPACE = 'abuseipdb'
CATEGORIES = {
    1: 'dns-compromise', 2: 'dns-poisoning', 3: 'fraud-orders', 4: 'ddos-attack', 5: 'ftp-brute-force',
    6: 'ping-of-death', 7: 'phishing', 8: 'fraud-voip', 9: 'open-proxy', 10: 'web-spam', 11: 'email-spam',
    12: 'blog-spam', 13: 'vpn-ip', 14: 'port-scan', 15: 'hacking', 16: 'sql-injection', 17: 'spoofing',
    18: 'brute-force', 19: 'bad-web-bot', 20: 'exploited-host', 21: 'web-app-attack', 22: 'ssh', 23: 'iot-targeted',
}


def category_tags(reports: list[dict] | None) -> list[dict]:
    """Теги категорий из жалоб (verbose-ответ /check): [{'tag', 'count'}], самые частые первыми.
    count — в скольких жалобах встретилась категория; неизвестные номера пропускаются."""
    counts = Counter()
    for report in reports or []:
        try:
            # одна жалоба считается в категории один раз, даже если номер в ней повторён
            counts.update({int(c) for c in report.get('categories') or [] if int(c) in CATEGORIES})
        except (AttributeError, TypeError, ValueError):
            continue
    return [{'tag': f'{TAG_NAMESPACE}:{CATEGORIES[c]}', 'count': n}
            for c, n in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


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


def _local(value: str | None) -> str:
    try:
        return localtime(datetime.fromisoformat(value)).strftime('%Y/%m/%d %H:%M') if value else ''
    except ValueError:
        return value or ''


def attributes(result: dict) -> list[dict]:
    """Результат проверки отдельными атрибутами (тип, значение, комментарий); пустые поля пропускаются.
    Tor и белый список — в комментарии оценки, последняя жалоба — в комментарии жалоб."""
    source = f"{COMMENT_PREFIX}, {result['ip']}"
    flags = ', '.join(name for name, on in (('Tor', result['is_tor']), ('в белом списке', result['is_whitelisted']))
                      if on)
    last = _local(result['last_reported_at'])
    items = [
        ('abuse-score', str(result['abuse_confidence_score']), f'{source}: {flags}' if flags else source),
        ('abuse-reports', f"{result['total_reports']} жалоб от {result['num_distinct_users']} источников "
                          f"за {result['max_age_days']} дн.", f'{source}, последняя: {last}' if last else source),
        ('country', result['country_code'], source),
        ('isp', result['isp'], source),
        ('isp-domain', result['domain'], source),
        ('usage-type', result['usage_type'], source),
        *(('hostname', host, source) for host in result['hostnames']),
        ('link', result['url'], source),
    ]
    return [{'type': t, 'value': v, 'comment': c} for t, v, c in items if v and str(v).strip()]


def _result(ip: str, data: dict) -> dict:
    result = {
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
        'category_tags': category_tags(data.get('reports')),
    }
    result['attributes'] = attributes(result)
    return result


async def check_ip(ip: str) -> dict:
    """Сведения AbuseIPDB об IP. Бросает NotPublicIp и AbuseIpDbError."""
    if not ipaddress.ip_address(ip).is_global:
        raise NotPublicIp('Частный или служебный адрес — в AbuseIPDB не проверяется')
    if not is_configured():
        raise AbuseIpDbError('AbuseIPDB: интеграция не настроена (ABUSEIPDB_API_KEY)')

    headers = {'Key': settings.abuseipdb_api_key, 'Accept': 'application/json'}
    # verbose — нужны countryName и жалобы с категориями (из них — подсказка тегов)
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
