from typing import Literal

from pydantic import BaseModel, Field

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
from app.schemas.incident import AttributeTypeName, CorrelatedIncident, IncidentShort
from app.schemas.organization import OrganizationOut
from app.schemas.user import UserShort


class ReportAttributeIn(BaseModel):
    """Атрибут отчёта: страна, CVE, хост, payload, URL, хэш… Несколько CVE в одном значении — несколько атрибутов."""
    type: AttributeTypeName
    value: str = Field(min_length=1, max_length=65535)
    comment: Text = text(1000)


class ReportCreate(BaseModel):
    """Отчёт: ключевые поля (по ним отчёт группируется в инцидент) и атрибуты — как у инцидента."""
    detection_date: DetectionDate
    organization_id: int
    attack_type: OneLine = text(100)
    source_ip: IP
    destination_ip: IP
    destination_port: Port = None
    detection_tool: DetectionTool
    attributes: list[ReportAttributeIn] = Field(default_factory=list, max_length=200)
    tags: list[TagName] = Field(default_factory=list, max_length=50)
    risk_assessment: RiskLevel = 'Низкая'
    # инцидент: явно указанный, иначе подходящий открытый или новый (см. services/incidents.py)
    incident_id: int | None = None
    # False — не отправлять автоматически (отчёт, добавленный к инциденту из его карточки): только кнопками
    auto_send: bool = True
    # с incident_id: True — tags заменяют теги инцидента (форма отчёта из карточки показывает их все),
    # False — добавляются к ним
    replace_tags: bool = False


class ReportAttributeOut(ORMModel):
    id: int
    type: str
    label: str
    value: str
    comment: str


class ReportOut(ORMModel):
    id: int
    detection_date: UtcDateTime
    created_date: UtcDateTime
    organization: OrganizationOut | None
    user: UserShort | None
    attack_type: str | None
    source_ip: str
    destination_ip: str
    destination_port: int | None
    incident_id: int | None
    detection_tool: str
    attributes: list[ReportAttributeOut]
    risk_assessment: str
    auto_send: bool
    database_gov_sent_at: UtcDateTime | None
    cert_gov_sent_at: UtcDateTime | None


class ReportSendResult(BaseModel):
    """Результат отправки отчёта кнопкой: отчёт с обновлённым *_sent_at и уведомления."""
    report: ReportOut
    notices: list[Notice]


class ReportListItem(ORMModel):
    id: int
    detection_date: UtcDateTime
    attack_type: str | None
    source_ip: str
    destination_ip: str
    destination_port: int | None = None
    incident_id: int | None = None
    detection_tool: str
    risk_assessment: str
    organization: OrganizationOut | None


class ReportPage(BaseModel):
    items: list[ReportListItem]
    total: int
    page: int
    pages: int
    page_size: int


class ReportCreated(BaseModel):
    report: ReportOut
    incident: IncidentShort
    # создан новый инцидент (False — отчёт прикреплён к существующему)
    incident_created: bool
    correlations: list[CorrelatedIncident]
    notices: list[Notice]


class SameIpReport(BaseModel):
    id: int
    created_time: str
    detection_date: str
    user: str
    organization: str
    attack_type: str
    destination_ip: str
    detection_tool: str
    risk_assessment: str


class SameIpToday(BaseModel):
    ip: str
    reports: list[SameIpReport]


class PrefillAttribute(ORMModel):
    type: str
    value: str
    comment: str


class ReportPrefill(BaseModel):
    """Данные последнего отчёта или инцидента с тем же типом угрозы — для автозаполнения формы отчёта.
    Комментарий, Data, CVE, payload… — атрибутами (attributes)."""
    source: Literal['report', 'incident']
    id: int
    incident_id: int | None
    detection_date: UtcDateTime
    attack_type: str
    detection_tool: str
    risk_assessment: str
    attributes: list[PrefillAttribute]
    tags: list[str]
