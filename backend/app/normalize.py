"""Нормализация ключевых полей отчёта.

Одни и те же функции приводят к единому виду значения при сохранении отчёта (схема ReportCreate)
и значения атрибутов инцидента для корреляции — иначе 'cve-2021-1' и 'CVE-2021-1' не совпадут.
"""
import hashlib
import ipaddress
import re

CVE_RE = re.compile(r'CVE[\s_\-–—]*(\d{4})[\s_\-–—]*(\d{4,7})', re.IGNORECASE)
PORT_RE = re.compile(r'^\s*(?:[a-z]+\s*[/:]\s*)?(\d{1,5})(?:\s*/\s*[a-z]+)?\s*$', re.IGNORECASE)
SCHEME_RE = re.compile(r'^[a-z][a-z0-9+.\-]*://', re.IGNORECASE)
SPACES_RE = re.compile(r'\s+')


def ip(value: str) -> str:
    """Каноническая запись IP; IPv4, записанный как IPv6 (::ffff:1.2.3.4), — как IPv4."""
    addr = ipaddress.ip_address(str(value).strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def cve_ids(value: str | None) -> list[str]:
    """Все идентификаторы CVE из строки в виде CVE-ГГГГ-NNNN, без повторов, в порядке появления."""
    found = (f'CVE-{year}-{num}' for year, num in CVE_RE.findall(value or ''))
    return list(dict.fromkeys(found))


def cve(value: str | None) -> str:
    """'cve 2021 41773; CVE_2021_42013' -> 'CVE-2021-41773, CVE-2021-42013'.
    Если CVE не распознаны — исходный текст без лишних пробелов."""
    ids = cve_ids(value)
    return ', '.join(ids) if ids else collapse_spaces(value)


def host(value: str | None) -> str:
    """Имя хоста в нижнем регистре без схемы, пути, порта и завершающей точки; IP — в канонической записи."""
    value = (value or '').strip()
    if not value:
        return ''
    value = SCHEME_RE.sub('', value).split('/', 1)[0]
    try:
        return ip(value.strip('[]'))
    except ValueError:
        pass
    if value.count(':') == 1:  # host:port
        value = value.split(':', 1)[0]
    return value.rstrip('.').lower()


def port(value) -> int | None:
    """443, '443', '443/tcp', 'TCP/443', 'tcp:443' -> 443. Пустое значение -> None."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, bool):
        raise ValueError('Порт должен быть числом от 0 до 65535.')
    if isinstance(value, int):
        number = value
    else:
        match = PORT_RE.match(str(value))
        if not match:
            raise ValueError('Порт должен быть числом от 0 до 65535 (например 443 или 443/tcp).')
        number = int(match.group(1))
    if not 0 <= number <= 65535:
        raise ValueError('Порт должен быть числом от 0 до 65535.')
    return number


def collapse_spaces(value: str | None) -> str:
    return SPACES_RE.sub(' ', value or '').strip()


def country(value: str | None) -> str:
    """Двухбуквенный код страны — заглавными, остальное — как есть без лишних пробелов."""
    value = collapse_spaces(value)
    return value.upper() if len(value) == 2 and value.isalpha() else value


def tag(value: str) -> str:
    """'TLP : Amber' -> 'tlp:amber'."""
    value = collapse_spaces(value).lower()
    return re.sub(r'\s*:\s*', ':', value)


HASH_RE = re.compile(r'^[0-9a-f]+$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
# длина value_normalized в БД; длиннее — храним хэш (по нему корреляция работает так же)
NORMALIZED_MAX_LENGTH = 255


def attribute_value(kind: str, value: str) -> tuple[str, str]:
    """Значение атрибута по виду kind (constants.AttributeType.kind) -> (значение для показа, для корреляции).

    Бросает ValueError с понятным текстом, если значение не подходит."""
    raw = str(value or '').strip()
    if not raw:
        raise ValueError('Пустое значение.')
    if kind == 'ip':
        try:
            shown = ip(raw)
        except ValueError:
            raise ValueError('Некорректный IP-адрес.') from None
        normalized = shown
    elif kind == 'port':
        shown = normalized = str(port(raw))
    elif kind == 'cve':
        ids = cve_ids(raw)
        if len(ids) != 1:
            raise ValueError('Укажите один идентификатор CVE, например CVE-2021-41773.')
        shown = normalized = ids[0]
    elif kind == 'host':
        shown = normalized = host(raw)
    elif kind == 'hash':
        shown = normalized = raw.lower()
        if not HASH_RE.match(shown):
            raise ValueError('Хэш должен состоять из шестнадцатеричных символов.')
    elif kind == 'email':
        shown = normalized = raw.lower()
        if not EMAIL_RE.match(shown):
            raise ValueError('Некорректный email.')
    elif kind == 'country':
        shown = country(raw)
        normalized = shown.casefold()
    elif kind == 'text':
        shown = collapse_spaces(raw)
        normalized = shown.casefold()
    else:  # raw: как есть (payload, URL)
        shown = normalized = raw
    if len(normalized) > NORMALIZED_MAX_LENGTH:
        normalized = 'sha256:' + hashlib.sha256(normalized.encode()).hexdigest()
    return shown, normalized
