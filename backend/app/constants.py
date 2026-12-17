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
    # IP источника/назначения создаются и из ключевых колонок (services/incidents.key_attributes): по ним корреляция
    'ip-src': AttributeType('IP источника', 'ip-src', 'Network activity', 'ip', 'ip', True, True),
    'ip-dst': AttributeType('IP назначения', 'ip-dst', 'Network activity', 'ip', 'ip', True, False),
    # 'port': AttributeType('Порт назначения', 'port', 'Network activity', 'port', None, False, False),
    'vulnerability': AttributeType('CVE', 'vulnerability', 'External analysis', 'cve', None, True, False),
    'hostname': AttributeType('Хост', 'hostname', 'Network activity', 'host', 'host', False, False),
    'domain': AttributeType('Домен', 'domain', 'Network activity', 'host', 'host', True, False),
    'url': AttributeType('URL', 'url', 'Network activity', 'raw', None, True, False),
    'payload': AttributeType('Payload', 'pattern-in-traffic', 'Network activity', 'raw', None, True, False),
    # Data — сырые данные события (строка лога, запрос); миграция 0013, раньше поле отчёта data_or_payload
    'data': AttributeType('Data', 'text', 'Other', 'raw', None, False, False),
    # 'user-agent': AttributeType('User-Agent', 'user-agent', 'Network activity', 'raw', None, False, False),
    # 'md5': AttributeType('MD5', 'md5', 'Payload delivery', 'hash', 'hash', True, True),
    # 'sha1': AttributeType('SHA1', 'sha1', 'Payload delivery', 'hash', 'hash', True, True),
    # 'sha256': AttributeType('SHA256', 'sha256', 'Payload delivery', 'hash', 'hash', True, True),
    'filename': AttributeType('Имя файла', 'filename', 'Payload delivery', 'raw', None, False, False),
    # 'email-src': AttributeType('Email отправителя', 'email-src', 'Payload delivery', 'email', None, True, False),
    'country': AttributeType('Страна', 'text', 'Other', 'country', None, False, False),
    # описание атаки и реагирование (миграция 0013, раньше поля отчёта short_description и response_actions)
    'comment': AttributeType('Комментарий', 'comment', 'Other', 'raw', None, False, False),
    'text': AttributeType('Текст', 'text', 'Other', 'text', None, False, False),
    # результаты проверки source IP в AbuseIPDB (кнопка «Добавить атрибутами» в панели AbuseIPDB);
    # страна и хосты (rDNS) из проверки — атрибутами «Страна» и «Хост»
    'abuse-score': AttributeType('AbuseIPDB: уверенность, %', 'text', 'External analysis', 'score', None, False, False),
    'abuse-reports': AttributeType('AbuseIPDB: жалобы', 'text', 'External analysis', 'text', None, False, False),
    'isp': AttributeType('Провайдер (ISP)', 'text', 'External analysis', 'text', 'isp', False, False),
    # домен провайдера, не самого источника: свой тип, чтобы не коррелировал с «Доменом» и «Хостом»
    'isp-domain': AttributeType('Домен провайдера', 'domain', 'External analysis', 'host', None, False, False),
    'usage-type': AttributeType('Тип использования IP', 'text', 'External analysis', 'text', None, False, False),
    'link': AttributeType('Ссылка', 'link', 'External analysis', 'raw', None, False, False),
}
# внутренние атрибуты отчёта, в MISP не отправляются (как раньше поля отчёта Data, описание и реагирование)
MISP_EXCLUDED_TYPES = ('data', 'comment')
# атрибуты, которые форма отчёта берёт из последнего отчёта/инцидента с тем же типом угрозы: описывают атаку,
# а не конкретный источник (страна, хост, домен не переносятся)
PREFILL_ATTRIBUTE_TYPES = ('vulnerability', 'url', 'payload', 'data', 'filename', 'comment', 'text')
