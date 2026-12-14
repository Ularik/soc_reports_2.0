from pydantic import BaseModel

from app.schemas.common import RiskLevel


class MonthlyRow(BaseModel):
    report_id: int
    source_ip: str
    destination_ips: list[str]
    warning: str | None
    priority: str
    requests: int


class PriorityUpdate(BaseModel):
    report_id: int
    risk_assessment: RiskLevel


class PriorityUpdateIn(BaseModel):
    updates: list[PriorityUpdate]


class PriorityUpdateResult(BaseModel):
    updated: int
