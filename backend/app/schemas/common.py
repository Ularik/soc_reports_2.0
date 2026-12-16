"""Общие типы и валидаторы схем."""
from datetime import datetime, timezone
from typing import Annotated, Literal, get_args

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field

from app import normalize
from app.constants import DETECTION_TOOLS, RISK_LEVELS
from app.timeutils import to_utc

RiskLevel = Literal['Критическая', 'Высокая', 'Средняя', 'Низкая']
DetectionTool = Literal['WAF', 'IPS', 'EDR', 'SIEM', 'Other']
assert list(get_args(RiskLevel)) == RISK_LEVELS
assert set(get_args(DetectionTool)) == set(DETECTION_TOOLS)

DETECTION_DATE_FORMATS = (
    '%Y/%m/%d %H:%M:%S',
    '%Y/%m/%d %H:%M',
    '%Y-%m-%d %H:%M:%S',
    '%Y-%m-%d %H:%M',
)
DETECTION_DATE_ERROR = 'Введите дату и время в формате ГГГГ/ММ/ДД чч:мм:сс, например 2026/12/11 08:44:25.'


def parse_detection_date(value):
    """'2026/12/11 08:44:25' или ISO-строка. Время без пояса — в settings.TIME_ZONE. Результат в UTC."""
    if isinstance(value, datetime):
        return to_utc(value)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(DETECTION_DATE_ERROR)
    value = value.strip()
    for fmt in DETECTION_DATE_FORMATS:
        try:
            return to_utc(datetime.strptime(value, fmt))
        except ValueError:
            continue
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError:
        raise ValueError(DETECTION_DATE_ERROR) from None


def parse_ip(value):
    try:
        return normalize.ip(value)
    except ValueError:
        raise ValueError('Введите корректный IPv4 или IPv6 адрес.') from None


def strip_or_empty(value):
    return (value or '').strip() if isinstance(value, str) or value is None else value


def _text_normalizer(func):
    """Нормализатор для строкового поля: None -> '', не-строки отдаются pydantic как есть (он и откажет)."""
    def validator(value):
        if value is None:
            return ''
        return func(value) if isinstance(value, str) else value
    return validator


def _assume_utc(value: datetime) -> datetime:
    # SQLite отдаёт время без пояса; в БД всегда UTC
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


UtcDateTime = Annotated[datetime, AfterValidator(_assume_utc)]
DetectionDate = Annotated[datetime, BeforeValidator(parse_detection_date)]
IP = Annotated[str, BeforeValidator(parse_ip)]
Text = Annotated[str, BeforeValidator(strip_or_empty)]

# ключевые поля отчёта: значения автоматически приводятся к единому виду (см. app/normalize.py)
Cve = Annotated[str, BeforeValidator(_text_normalizer(normalize.cve))]
Host = Annotated[str, BeforeValidator(_text_normalizer(normalize.host))]
Country = Annotated[str, BeforeValidator(_text_normalizer(normalize.country))]
OneLine = Annotated[str, BeforeValidator(_text_normalizer(normalize.collapse_spaces))]
Port = Annotated[int | None, BeforeValidator(normalize.port)]
TagName = Annotated[str, BeforeValidator(_text_normalizer(normalize.tag)), Field(min_length=1, max_length=100)]


def text(max_length=None):
    return Field(default='', max_length=max_length)


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Notice(BaseModel):
    """Сообщение для пользователя (результат отправки во внешние сервисы и т.п.)."""
    level: Literal['success', 'warning', 'error', 'info']
    text: str
