from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.constants import DEFAULT_RISK
from app.db import Base
from app.models.types import pk_column


class Pattern(Base):
    """Шаблон атаки: по нему автозаполняется форма отчёта."""
    __tablename__ = 'reports_pattern'

    id: Mapped[int] = pk_column()
    name: Mapped[str] = mapped_column(String(100))
    country: Mapped[str | None] = mapped_column(String(100))
    attack_type: Mapped[str | None] = mapped_column(String(100))
    description: Mapped[str | None] = mapped_column(Text)
    methods: Mapped[str | None] = mapped_column(String(200))
    detection_tool: Mapped[str | None] = mapped_column(String(10))
    protocols_ports: Mapped[str] = mapped_column(String(100), default='')
    risk_assessment: Mapped[str] = mapped_column(String(12), default=DEFAULT_RISK)
    potential_impact: Mapped[str | None] = mapped_column(Text)
    data_or_payload: Mapped[str | None] = mapped_column(Text)
    response_actions: Mapped[str | None] = mapped_column(Text)
