from typing import Annotated, Literal, get_args
from uuid import UUID

from pydantic import BaseModel, Field

from app.constants import ATTRIBUTE_TYPES, INCIDENT_STATUSES
from app.schemas.common import (
    IP,
    DetectionDate,
    DetectionTool,
    Notice,
    OneLine,
    ORMModel,
    Port,
    RiskLevel,
    TagName,
    Text,
    UtcDateTime,
    text,
)
from app.schemas.organization import OrganizationOut

IncidentStatus = Literal['new', 'in_progress', 'resolved', 'false_positive']
assert set(get_args(IncidentStatus)) == set(INCIDENT_STATUSES)


class TagOut(ORMModel):
    id: int
    name: str
    namespace: str | None
    color: str | None


class IncidentShort(ORMModel):
    id: int
    uuid: UUID
    title: str
    status: str
    severity: str
    source_ip: str
    destination_ip: str
    destination_port: int | None
    attack_type: str | None
    organization: OrganizationOut | None
    first_seen: UtcDateTime
    last_seen: UtcDateTime
    reports_count: int


class IncidentListItem(IncidentShort):
    tags: list[TagOut]


class IncidentPage(BaseModel):
    items: list[IncidentListItem]
    total: int
    page: int
    pages: int
    page_size: int


class IncidentReport(ORMModel):
    """Отчёт в карточке инцидента."""
    id: int
    detection_date: UtcDateTime
    created_date: UtcDateTime
    source_ip: str
    destination_ip: str
    destination_port: int | None
    detection_tool: str
    risk_assessment: str
    # комментарии отчёта одним текстом (Report.comment)
    comment: str
    auto_send: bool
    database_gov_sent_at: UtcDateTime | None
    cert_gov_sent_at: UtcDateTime | None


class CorrelationMatch(BaseModel):
    """Совпавшее значение: тип атрибута у этого инцидента и у другого (ip-src может совпасть с ip-dst)."""
    type: str
    label: str
    other_type: str
    other_label: str
    value: str


class CorrelatedIncident(BaseModel):
    incident: IncidentShort
    matches: list[CorrelationMatch]


class IncidentOut(IncidentListItem):
    detection_tool: str
    created_at: UtcDateTime
    updated_at: UtcDateTime
    misp_sent_at: UtcDateTime | None


class IncidentAttributeOut(ORMModel):
    id: int
    uuid: UUID
    type: str
    label: str
    value: str
    comment: str
    to_ids: bool
    disable_correlation: bool
    # отчёт, из которого взят атрибут; None — добавлен вручную
    report_id: int | None
    created_at: UtcDateTime


class IncidentCorrelationField(BaseModel):
    """Галочка «корреляция по полю» в карточке инцидента (по типам атрибутов, которые у него есть)."""
    type: str
    label: str
    # коррелируют все атрибуты типа; mixed — только часть (галочки атрибутов меняли по одной)
    enabled: bool
    mixed: bool
    # галочка задана в инциденте (иначе — значение по умолчанию из справочников)
    custom: bool
    default: bool


class IncidentAttributes(BaseModel):
    """Атрибуты инцидента, галочки полей и найденные связанные инциденты (ответ на изменение атрибутов)."""
    attributes: list[IncidentAttributeOut]
    correlation_fields: list[IncidentCorrelationField]
    correlations: list[CorrelatedIncident]


class SimilarIncident(BaseModel):
    """Инцидент с тем же IP; roles — в какой роли IP у него встречается (IP источника / IP назначения)."""
    incident: IncidentListItem
    roles: list[str]


class IncidentDetail(IncidentOut, IncidentAttributes):
    reports: list[IncidentReport]


class IncidentSendResult(BaseModel):
    incident: IncidentOut
    notices: list[Notice]


Title = Annotated[OneLine, Field(min_length=1, max_length=255)]


class IncidentUpdate(BaseModel):
    """Изменяются только переданные поля."""
    title: Title | None = None
    status: IncidentStatus | None = None
    severity: RiskLevel | None = None


class IncidentTagsIn(BaseModel):
    tags: list[TagName] = Field(max_length=50)


AttributeTypeName = Literal[tuple(ATTRIBUTE_TYPES)]  # type: ignore[valid-type]


class IncidentAttributeIn(BaseModel):
    """Новый атрибут. to_ids и disable_correlation не переданы — значения по умолчанию типа."""
    type: AttributeTypeName
    value: str = Field(min_length=1, max_length=65535)
    comment: Text = text(1000)
    to_ids: bool | None = None
    disable_correlation: bool | None = None


class IncidentCreate(BaseModel):
    """Инцидент напрямую: только ключевые поля, остальное — атрибутами. Отчёт не создаётся."""
    organization_id: int
    # first_seen / last_seen инцидента
    detection_date: DetectionDate
    source_ip: IP
    destination_ip: IP
    destination_port: Port = None
    attack_type: OneLine = text(100)
    detection_tool: DetectionTool
    severity: RiskLevel = 'Низкая'
    # пусто — «Тип атаки: источник → назначение», как у инцидента из отчёта
    title: OneLine = text(255)
    tags: list[TagName] = Field(default_factory=list, max_length=50)
    attributes: list[IncidentAttributeIn] = Field(default_factory=list, max_length=200)


class IncidentCreated(IncidentAttributes):
    incident: IncidentOut
    notices: list[Notice]


class IncidentAttributeUpdate(BaseModel):
    """Изменяются только переданные поля; значение и тип не меняются (удалите и добавьте заново)."""
    comment: Text | None = Field(None, max_length=1000)
    to_ids: bool | None = None
    disable_correlation: bool | None = None


class IncidentCorrelationFieldsIn(BaseModel):
    """{'ip-src': false, ...} — галочки полей инцидента (меняются только переданные); null — сбросить к справочникам."""
    fields: dict[AttributeTypeName, bool] | None


class AttributeTypeOut(BaseModel):
    name: str
    label: str
    misp_type: str
    category: str
    correlate_default: bool
    to_ids_default: bool


class AttributeTypesIn(BaseModel):
    """{'ip-src': true, 'port': false, ...} — «коррелировать по умолчанию»; можно передать только изменяемые."""
    correlate_default: dict[AttributeTypeName, bool]
