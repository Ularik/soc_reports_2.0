from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.constants import DEFAULT_RISK
from app.db import Base
from app.models.organization import Organization
from app.models.pattern import Pattern
from app.models.types import IPAddress, django_fk, pk_column
from app.models.user import User
from app.timeutils import now_utc


class Report(Base):
    """Отчёт об атаке. Несколько отчётов могут относиться к одному инциденту (app/models/incident.py)."""
    __tablename__ = 'reports_report'
    __table_args__ = (
        Index('reports_report_user_id_0a19e61e', 'user_id'),
        Index('reports_report_organization_id_7b98c560', 'organization_id'),
        Index('reports_report_pattern_id_643388cc', 'pattern_id'),
        # нет в Django-схеме, добавляется миграцией 0002 (фильтры по периоду везде идут по этому полю)
        Index('reports_report_detection_date_idx', 'detection_date'),
        Index('reports_report_incident_id_idx', 'incident_id'),
    )

    id: Mapped[int] = pk_column()
    user_id: Mapped[int | None] = mapped_column(
        django_fk('user_customuser.id', 'reports_report_user_id_0a19e61e_fk_user_customuser_id'))
    detection_date: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    country: Mapped[str | None] = mapped_column(String(100))
    organization_id: Mapped[int | None] = mapped_column(
        django_fk('reports_organization.id', 'reports_report_organization_id_7b98c560_fk_reports_o'))
    pattern_id: Mapped[int | None] = mapped_column(
        django_fk('reports_pattern.id', 'reports_report_pattern_id_643388cc_fk_reports_pattern_id'))
    attack_type: Mapped[str | None] = mapped_column(String(100))
    source_ip: Mapped[str] = mapped_column(IPAddress)
    destination_ip: Mapped[str] = mapped_column(IPAddress)
    detection_tool: Mapped[str] = mapped_column(String(10))
    cve: Mapped[str | None] = mapped_column(String(50))
    host: Mapped[str | None] = mapped_column(String(50))
    short_description: Mapped[str] = mapped_column(Text)
    methods: Mapped[str] = mapped_column(String(200), default='')
    protocols_ports: Mapped[str] = mapped_column(String(200), default='')
    potential_impact: Mapped[str] = mapped_column(Text, default='')
    risk_assessment: Mapped[str] = mapped_column(String(12), default=DEFAULT_RISK)
    data_or_payload: Mapped[str] = mapped_column(Text, default='')
    # миграция 0007: payload отдельно от Data (форма создания инцидента); у старых отчётов пустой
    payload: Mapped[str] = mapped_column(Text, default='', server_default='')
    response_actions: Mapped[str] = mapped_column(Text, default='')
    created_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    pdf_file: Mapped[str] = mapped_column(String(100), default='')
    # новые поля (миграция 0004); у отчётов, созданных до неё, пустые
    destination_port: Mapped[int | None] = mapped_column(Integer)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey('incidents.id', ondelete='SET NULL'))
    # миграция 0005: False — отчёт не отправляется автоматически (создан вместе с инцидентом напрямую),
    # во внешние сервисы его отправляют кнопкой; *_sent_at — время последней успешной отправки
    auto_send: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    database_gov_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cert_gov_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # В async ленивая загрузка невозможна: user и organization нужны почти везде — грузятся JOIN-ом,
    # pattern не читается (только присваивается при создании) — обращение к незагруженному = ошибка.
    user: Mapped[User | None] = relationship(lazy='joined')
    organization: Mapped[Organization | None] = relationship(lazy='joined')
    pattern: Mapped[Pattern | None] = relationship(lazy='raise')
