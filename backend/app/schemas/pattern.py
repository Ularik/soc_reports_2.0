from pydantic import BaseModel, Field, field_validator

from app.schemas.common import DetectionTool, ORMModel, RiskLevel, Text, text

# необязательные поля шаблона: пустая строка хранится как NULL (как в Django-проекте)
NULLABLE_PATTERN_FIELDS = ('country', 'attack_type', 'description', 'methods',
                           'potential_impact', 'data_or_payload', 'response_actions')


class PatternIn(BaseModel):
    name: Text = Field(min_length=1, max_length=100)
    country: Text = text(100)
    attack_type: Text = text(100)
    description: Text = ''
    methods: Text = text(200)
    detection_tool: DetectionTool | None = None
    protocols_ports: Text = text(100)
    risk_assessment: RiskLevel = 'Низкая'
    potential_impact: Text = ''
    data_or_payload: Text = ''
    response_actions: Text = ''

    @field_validator('detection_tool', mode='before')
    @classmethod
    def empty_tool(cls, value):
        return value or None

    def to_db_values(self) -> dict:
        values = self.model_dump()
        for key in NULLABLE_PATTERN_FIELDS:
            values[key] = values[key] or None
        return values


class PatternOut(ORMModel):
    id: int
    name: str
    country: str | None
    attack_type: str | None
    description: str | None
    methods: str | None
    detection_tool: str | None
    protocols_ports: str | None
    risk_assessment: str
    potential_impact: str | None
    data_or_payload: str | None
    response_actions: str | None
