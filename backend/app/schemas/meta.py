from pydantic import BaseModel


class DetectionToolOption(BaseModel):
    value: str
    label: str


class MetaOut(BaseModel):
    time_zone: str
    risk_levels: list[str]
    detection_tools: list[DetectionToolOption]
    incident_statuses: list[DetectionToolOption]


class HealthOut(BaseModel):
    status: str
