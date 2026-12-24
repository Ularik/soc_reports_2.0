"""Записи «Единой базы киберугроз», заполненные вручную: threat-list и IOC."""
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from app import normalize
from app.schemas.common import DetectionDate, Notice


def _strip(value):
    return value.strip() if isinstance(value, str) else value


class ThreatListEntryIn(BaseModel):
    """Поля как у POST /api/cti/threat-list сервиса. Запись уникальна по паре CVE + продукт."""
    cve: str | None = Field(None, title='CVE', description='Один идентификатор, например CVE-2021-41773')
    product: str | None = Field(None, max_length=255, title='Продукт')
    cvss: Decimal | None = Field(None, ge=0, le=10, max_digits=3, decimal_places=1, title='CVSS')
    exploitation: str | None = Field(None, title='Эксплуатация')
    description: str = Field(..., min_length=1, title='Описание атаки')
    response_measures: str = Field(..., min_length=1, title='Что сделать')

    @field_validator('cve', 'product', 'exploitation', 'description', 'response_measures', mode='before')
    @classmethod
    def strip_text(cls, value):
        """Пробелы по краям убираются; пустые необязательные поля — то же, что отсутствие значения."""
        return _strip(value)

    @field_validator('product', 'exploitation')
    @classmethod
    def empty_to_none(cls, value):
        return value or None

    @field_validator('cve')
    @classmethod
    def normalize_cve(cls, value):
        if not value:
            return None
        ids = normalize.cve_ids(value)
        if len(ids) != 1:
            raise ValueError('Укажите один идентификатор CVE, например CVE-2021-41773.')
        return ids[0]

    def payload(self) -> dict:
        """Тело запроса к сервису: CVSS — числом, пустые необязательные поля не передаются."""
        data = self.model_dump(exclude_none=True)
        if self.cvss is not None:
            data['cvss'] = float(self.cvss)
        return data


class IocEntryIn(BaseModel):
    """Поля как у POST /api/cti/ioc-list сервиса. IOC уникален по паре тип + значение.

    Тип IOC и тип угрозы — названия из справочников сервиса (GET /api/database-gov/ioc-options);
    значение проверяет и нормализует сервис по формату типа.
    """
    ioc_type: str = Field(..., min_length=1, max_length=100, title='Тип IOC')
    value: str = Field(..., min_length=1, max_length=65536, title='Значение')
    threat_type: str | None = Field(None, max_length=100, title='Тип угрозы')
    severity: Literal['low', 'medium', 'high', 'critical'] = Field(..., title='Критичность')
    source: str | None = Field(None, max_length=255, title='Источник', description='SOC, MISP, CERT…')
    comment: str = Field('', title='Комментарий')
    first_seen: DetectionDate | None = Field(None, title='Первое обнаружение')
    last_seen: DetectionDate | None = Field(None, title='Последнее обнаружение')

    @field_validator('ioc_type', 'value', 'threat_type', 'source', 'comment', mode='before')
    @classmethod
    def strip_text(cls, value):
        return _strip(value)

    @field_validator('threat_type', 'source')
    @classmethod
    def empty_to_none(cls, value):
        return value or None

    @field_validator('first_seen', 'last_seen', mode='before')
    @classmethod
    def empty_date(cls, value):
        return None if isinstance(value, str) and not value.strip() else value

    @model_validator(mode='after')
    def seen_order(self):
        if self.first_seen and self.last_seen and self.last_seen < self.first_seen:
            raise ValueError('Последнее обнаружение не может быть раньше первого.')
        return self

    def payload(self) -> dict:
        """Поля для сервиса: пустые необязательные не передаются (даты форматирует database_gov.send_ioc)."""
        return self.model_dump(exclude_none=True)


class IocTypeOption(BaseModel):
    name: str
    value_format: str


class ThreatTypeOption(BaseModel):
    name: str
    description: str


class SeverityOption(BaseModel):
    value: str
    label: str


class IocOptions(BaseModel):
    ioc_types: list[IocTypeOption]
    threat_types: list[ThreatTypeOption]
    severities: list[SeverityOption]


class DatabaseGovSendResult(BaseModel):
    """Результат ручной отправки: уведомления для пользователя."""
    notices: list[Notice]

