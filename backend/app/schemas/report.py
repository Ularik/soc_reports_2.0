from pydantic import BaseModel, Field

from app.schemas.common import (
    IP,
    DetectionDate,
    DetectionTool,
    Notice,
    ORMModel,
    RiskLevel,
    Text,
    UtcDateTime,
    text,
)
from app.schemas.organization import OrganizationOut
from app.schemas.user import UserShort


class ReportCreate(BaseModel):
    detection_date: DetectionDate
    country: Text = text(100)
    organization_id: int | None = None
    # существующий шаблон — pattern_id; новое имя — pattern_name (шаблон будет создан из полей отчёта)
    pattern_id: int | None = None
    pattern_name: Text = text(100)
    attack_type: Text = text(100)
    source_ip: IP
    destination_ip: IP
    detection_tool: DetectionTool
    cve: Text = text(50)
    host: Text = text(50)
    short_description: Text = Field(min_length=1)
    methods: Text = text(200)
    protocols_ports: Text = text(200)
    potential_impact: Text = ''
    risk_assessment: RiskLevel = 'Низкая'
    data_or_payload: Text = ''
    response_actions: Text = ''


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
    detection_tool: str
    cve: str | None
    host: str | None
    short_description: str
    methods: str
    protocols_ports: str
    potential_impact: str
    risk_assessment: str
    data_or_payload: str
    response_actions: str


class ReportListItem(ORMModel):
    id: int
    detection_date: UtcDateTime
    attack_type: str | None
    source_ip: str
    destination_ip: str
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
