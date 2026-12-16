"""Справочные значения, общие для моделей, схем и сервисов."""
from typing import NamedTuple

# Порядок важен: в ежемесячном отчёте для IP выбирается запись с самой высокой критичностью
RISK_LEVELS = ['Критическая', 'Высокая', 'Средняя', 'Низкая']
DEFAULT_RISK = 'Низкая'

DETECTION_TOOLS = {
    'WAF': 'WAF',
    'IPS': 'IPS',
    'EDR': 'EDR',
    'SIEM': 'SIEM',
    'Other': 'Другое',
}

# --- инциденты ---

INCIDENT_STATUSES = {
    'new': 'Новый',
    'in_progress': 'В работе',
    'resolved': 'Закрыт',
    'false_positive': 'Ложное срабатывание',
}
INCIDENT_STATUS_NEW = 'new'
# к инцидентам в этих статусах новые отчёты автоматически не прикрепляются
INCIDENT_CLOSED_STATUSES = ('resolved', 'false_positive')
# повторный отчёт прикрепляется к открытому инциденту, если тот обновлялся не раньше, чем столько часов назад
INCIDENT_GROUPING_WINDOW_HOURS = 24

# --- атрибуты инцидента (аналог Attribute в MISP) ---


class AttributeType(NamedTuple):
    label: str
    misp_type: str           # тип атрибута в MISP
    category: str            # категория MISP
    kind: str                # как проверять и нормализовать значение (app/normalize.attribute_value)
    group: str | None        # группа корреляции: значения одной группы сравниваются между собой (ip-src с ip-dst)
    correlate: bool          # коррелировать новые атрибуты по умолчанию (меняется галочкой в справочниках)
    to_ids: bool             # флаг IDS по умолчанию


# Порядок — порядок показа. Типы задаются здесь: для каждого нужен код проверки значения (kind).
# В таблице attribute_types хранится только изменённое в справочниках «коррелировать по умолчанию».
ATTRIBUTE_TYPES = {
    'ip-src': AttributeType('IP источника', 'ip-src', 'Network activity', 'ip', 'ip', True, True),
    'ip-dst': AttributeType('IP назначения', 'ip-dst', 'Network activity', 'ip', 'ip', True, False),
    'port': AttributeType('Порт назначения', 'port', 'Network activity', 'port', None, False, False),
    'vulnerability': AttributeType('CVE', 'vulnerability', 'External analysis', 'cve', None, True, False),
    'hostname': AttributeType('Хост', 'hostname', 'Network activity', 'host', 'host', False, False),
    'domain': AttributeType('Домен', 'domain', 'Network activity', 'host', 'host', True, False),
    'url': AttributeType('URL', 'url', 'Network activity', 'raw', None, True, False),
    'payload': AttributeType('Payload', 'pattern-in-traffic', 'Network activity', 'raw', None, True, False),
    'user-agent': AttributeType('User-Agent', 'user-agent', 'Network activity', 'raw', None, False, False),
    'md5': AttributeType('MD5', 'md5', 'Payload delivery', 'hash', 'hash', True, True),
    'sha1': AttributeType('SHA1', 'sha1', 'Payload delivery', 'hash', 'hash', True, True),
    'sha256': AttributeType('SHA256', 'sha256', 'Payload delivery', 'hash', 'hash', True, True),
    'filename': AttributeType('Имя файла', 'filename', 'Payload delivery', 'raw', None, False, False),
    'email-src': AttributeType('Email отправителя', 'email-src', 'Payload delivery', 'email', None, True, False),
    'attack-type': AttributeType('Тип атаки', 'text', 'Other', 'text', None, False, False),
    'detection-tool': AttributeType('Средство обнаружения', 'text', 'Other', 'text', None, False, False),
    'country': AttributeType('Страна', 'text', 'Other', 'country', None, False, False),
    'text': AttributeType('Текст', 'text', 'Other', 'text', None, False, False),
}
# атрибуты этих типов создаются из полей отчёта (services/incidents.report_attributes)
REPORT_ATTRIBUTE_TYPES = (
    'ip-src', 'ip-dst', 'port', 'vulnerability', 'hostname', 'attack-type', 'detection-tool', 'country', 'payload',
)
