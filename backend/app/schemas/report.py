from pydantic import BaseModel, Field

from app.schemas.common import (
    IP,
    Country,
    Cve,
    DetectionDate,
    DetectionTool,
    Host,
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
from app.schemas.incident import CorrelatedIncident, IncidentShort
from app.schemas.organization import OrganizationOut
from app.schemas.user import UserShort


class ReportCreate(BaseModel):
    detection_date: DetectionDate
    country: Country = text(100)
    organization_id: int
    # существующий шаблон — pattern_id; новое имя — pattern_name (шаблон будет создан из полей отчёта)
    pattern_id: int | None = None
    pattern_name: Text = text(100)
    attack_type: OneLine = text(100)
    source_ip: IP
    destination_ip: IP
    destination_port: Port = None
    detection_tool: DetectionTool
    cve: Cve = text(50)
    host: Host = text(50)
    tags: list[TagName] = Field(default_factory=list, max_length=50)
    short_description: Text = Field(min_length=1)
    methods: Text = text(200)
    protocols_ports: Text = text(200)
    potential_impact: Text = ''
    risk_assessment: RiskLevel = 'Низкая'
    data_or_payload: Text = ''
    # отдельный payload (форма отчёта к инциденту); в обычной форме payload вводится в data_or_payload
    payload: Text = ''
    response_actions: Text = ''
    # инцидент: явно указанный, иначе подходящий открытый или новый (см. services/incidents.py)
    incident_id: int | None = None
    # False — не отправлять автоматически (отчёт, добавленный к инциденту из его карточки): только кнопками
    auto_send: bool = True


class ReportOut(ORMModel):
    id: int
    detection_date: UtcDateTime
    created_date: UtcDateTime
    country: str | None
    organization: OrganizationOut | None
    pattern_id: int | None
    user: UserShort | None
    attack_type: str | None
    source_ip: str
    destination_ip: str
    destination_port: int | None
    incident_id: int | None
    detection_tool: str
    cve: str | None
    host: str | None
    short_description: str
    methods: str
    protocols_ports: str
    potential_impact: str
    risk_assessment: str
    data_or_payload: str
    payload: str
    response_actions: str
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
