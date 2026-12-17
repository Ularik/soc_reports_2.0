"""Отчёт об атаке и его атрибуты.

Схема гибридная, как у инцидента: ключевые поля (source_ip, destination_ip, destination_port,
attack_type, detection_tool) — колонки отчёта, по ним отчёт группируется в инцидент. Остальные
значения (страна, CVE, хост, payload, Data, комментарий, URL, хэши…) — строки report_attributes тех же типов, что и
атрибуты инцидента (constants.ATTRIBUTE_TYPES); при привязке отчёта они копируются в incident_attributes.
"""
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, true
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.constants import ATTRIBUTE_TYPES, DEFAULT_RISK
from app.db import Base
from app.models.organization import Organization
from app.models.types import IPAddress, django_fk, pk_column
from app.models.user import User
from app.timeutils import now_utc


class ReportAttribute(Base):
    """Значение отчёта, не входящее в ключевые поля (миграция 0010).

    Хранит то, что пришло в отчёте; корреляция и флаги MISP — у атрибутов инцидента, а не здесь.
    """
    __tablename__ = 'report_attributes'
    __table_args__ = (UniqueConstraint('report_id', 'type', 'value_normalized'),)

    id: Mapped[int] = pk_column()
    report_id: Mapped[int] = mapped_column(ForeignKey('reports_report.id', ondelete='CASCADE'))
    type: Mapped[str] = mapped_column(String(50))
    value: Mapped[str] = mapped_column(Text)
    value_normalized: Mapped[str] = mapped_column(String(255))
    comment: Mapped[str] = mapped_column(Text, default='')

    @property
    def label(self) -> str:
        known = ATTRIBUTE_TYPES.get(self.type)
        return known.label if known else self.type


class Report(Base):
    """Отчёт об атаке. Несколько отчётов могут относиться к одному инциденту (app/models/incident.py)."""
    __tablename__ = 'reports_report'
    __table_args__ = (
        Index('reports_report_user_id_0a19e61e', 'user_id'),
        Index('reports_report_organization_id_7b98c560', 'organization_id'),
        # нет в Django-схеме, добавляется миграцией 0002 (фильтры по периоду везде идут по этому полю)
        Index('reports_report_detection_date_idx', 'detection_date'),
        Index('reports_report_incident_id_idx', 'incident_id'),
    )

    id: Mapped[int] = pk_column()
    user_id: Mapped[int | None] = mapped_column(
        django_fk('user_customuser.id', 'reports_report_user_id_0a19e61e_fk_user_customuser_id'))
    detection_date: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    organization_id: Mapped[int | None] = mapped_column(
        django_fk('reports_organization.id', 'reports_report_organization_id_7b98c560_fk_reports_o'))

    # ключевые поля: группировка в инцидент и список (остальное — в report_attributes)
    attack_type: Mapped[str | None] = mapped_column(String(100))
    source_ip: Mapped[str] = mapped_column(IPAddress)
    destination_ip: Mapped[str] = mapped_column(IPAddress)
    # миграция 0004; у отчётов, созданных до неё, пустое
    destination_port: Mapped[int | None] = mapped_column(Integer)
    detection_tool: Mapped[str] = mapped_column(String(10))

    risk_assessment: Mapped[str] = mapped_column(String(12), default=DEFAULT_RISK)
    created_date: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    pdf_file: Mapped[str] = mapped_column(String(100), default='')
    incident_id: Mapped[int | None] = mapped_column(ForeignKey('incidents.id', ondelete='SET NULL'))
    # миграция 0005: False — отчёт не отправляется автоматически (добавлен к инциденту из его карточки),
    # во внешние сервисы его отправляют кнопкой; *_sent_at — время последней успешной отправки
    auto_send: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    database_gov_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cert_gov_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # В async ленивая загрузка невозможна: user и organization нужны почти везде — грузятся JOIN-ом
    user: Mapped[User | None] = relationship(lazy='joined')
    organization: Mapped[Organization | None] = relationship(lazy='joined')
    # selectin — атрибуты догружаются вторым запросом (нужны карточке, PDF и отправке во внешние сервисы)
    attributes: Mapped[list[ReportAttribute]] = relationship(
        lazy='selectin', order_by=ReportAttribute.id, cascade='all, delete-orphan', passive_deletes=True)

    def values(self, type_: str) -> list[str]:
        """Значения атрибутов отчёта этого типа в порядке добавления."""
        return [attribute.value for attribute in self.attributes if attribute.type == type_]

    @property
    def comment(self) -> str:
        """Комментарии отчёта (описание атаки, реагирование) одним текстом."""
        return '\n\n'.join(self.values('comment'))
