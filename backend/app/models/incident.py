"""Инциденты (аналог Event в MISP), их атрибуты (аналог Attribute) и теги.

Инцидент объединяет один или несколько отчётов (N:1): повторные отчёты о той же атаке
прикрепляются к открытому инциденту, а не создают новый. Схема гибридная: ключевые поля
(source_ip, destination_ip, destination_port, attack_type, detection_tool) — колонки инцидента,
по ним группируются отчёты и строится список. Все значения (в т.ч. ключевые, CVE, хост, страна,
payload и добавленные вручную URL, хэши, домены…) — строки incident_attributes: по ним
работают корреляция и отправка в MISP.

Таблицы новые (не из Django-проекта): внешние ключи с ON DELETE на уровне БД,
имена ограничений — по NAMING_CONVENTION из app/db.py.
"""
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.constants import ATTRIBUTE_TYPES, DEFAULT_RISK, INCIDENT_STATUS_NEW
from app.db import Base
from app.models.organization import Organization
from app.models.types import BigId, IPAddress, pk_column
from app.timeutils import now_utc

incident_tags = Table(
    'incident_tags',
    Base.metadata,
    Column('incident_id', BigId, ForeignKey('incidents.id', ondelete='CASCADE'), primary_key=True),
    Column('tag_id', BigId, ForeignKey('tags.id', ondelete='CASCADE'), primary_key=True),
    Index('incident_tags_tag_id_idx', 'tag_id'),
)


class Tag(Base):
    """Тег вида 'namespace:value' ('tlp:amber', 'mitre:t1110') или просто 'scan'. Хранится в нижнем регистре."""
    __tablename__ = 'tags'
    __table_args__ = (UniqueConstraint('name'),)

    id: Mapped[int] = pk_column()
    name: Mapped[str] = mapped_column(String(100))
    color: Mapped[str | None] = mapped_column(String(7))

    @property
    def namespace(self) -> str | None:
        return self.name.split(':', 1)[0] if ':' in self.name else None


class Incident(Base):
    __tablename__ = 'incidents'
    __table_args__ = (
        UniqueConstraint('uuid'),
        Index('incidents_organization_id_idx', 'organization_id'),
        Index('incidents_last_seen_idx', 'last_seen'),
        # поиск открытого инцидента для группировки нового отчёта
        Index('incidents_grouping_idx', 'source_ip', 'destination_ip', 'status'),
    )

    id: Mapped[int] = pk_column()
    uuid: Mapped[UUID] = mapped_column(Uuid, default=uuid4)
    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey('reports_organization.id', ondelete='SET NULL'))
    title: Mapped[str] = mapped_column(String(255))
    status: Mapped[str] = mapped_column(String(20), default=INCIDENT_STATUS_NEW)
    severity: Mapped[str] = mapped_column(String(12), default=DEFAULT_RISK)

    # ключевые поля из первого отчёта: группировка отчётов и список (остальное — в incident_attributes)
    source_ip: Mapped[str] = mapped_column(IPAddress)
    destination_ip: Mapped[str] = mapped_column(IPAddress)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    attack_type: Mapped[str | None] = mapped_column(String(100))
    detection_tool: Mapped[str] = mapped_column(String(10))

    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    reports_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc, onupdate=now_utc)
    # миграция 0006: время последней успешной отправки события в MISP
    misp_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # миграция 0009: свои галочки «корреляция по полю» {тип атрибута: коррелировать}; нет ключа — по умолчанию типа
    correlation_types: Mapped[dict[str, bool] | None] = mapped_column(JSON)

    organization: Mapped[Organization | None] = relationship(lazy='joined')
    # selectin — теги догружаются вторым запросом, в async это безопасно
    tags: Mapped[list[Tag]] = relationship(secondary=incident_tags, lazy='selectin', order_by=Tag.name)


class IncidentAttribute(Base):
    """Значение, относящееся к инциденту (аналог Attribute в MISP).

    Корреляция: другой инцидент с атрибутом той же группы (constants.AttributeType.group, например
    ip-src и ip-dst — группа ip) и тем же value_normalized; у обоих атрибутов корреляция не выключена.
    """
    __tablename__ = 'incident_attributes'
    __table_args__ = (
        UniqueConstraint('uuid'),
        UniqueConstraint('incident_id', 'type', 'value_normalized'),
        # поиск совпадений: только по атрибутам с включённой корреляцией
        Index('incident_attributes_correlation_idx', 'correlation_group', 'value_normalized',
              postgresql_where=text('NOT disable_correlation'), sqlite_where=text('NOT disable_correlation')),
        Index('incident_attributes_report_id_idx', 'report_id'),
    )

    id: Mapped[int] = pk_column()
    uuid: Mapped[UUID] = mapped_column(Uuid, default=uuid4)
    incident_id: Mapped[int] = mapped_column(ForeignKey('incidents.id', ondelete='CASCADE'))
    # из какого отчёта; None — добавлен вручную
    report_id: Mapped[int | None] = mapped_column(ForeignKey('reports_report.id', ondelete='SET NULL'))
    type: Mapped[str] = mapped_column(String(50))
    value: Mapped[str] = mapped_column(Text)
    value_normalized: Mapped[str] = mapped_column(String(255))
    # только у IP: поиск по подсети (value_inet <<= '10.0.0.0/8')
    value_inet: Mapped[str | None] = mapped_column(IPAddress)
    correlation_group: Mapped[str] = mapped_column(String(50))
    comment: Mapped[str] = mapped_column(Text, default='')
    to_ids: Mapped[bool] = mapped_column(Boolean, default=False)
    disable_correlation: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)

    @property
    def label(self) -> str:
        known = ATTRIBUTE_TYPES.get(self.type)
        return known.label if known else self.type


class AttributeTypeSetting(Base):
    """Галочка «коррелировать по умолчанию» для типа атрибута (справочники).

    Строки нет — действует значение из constants.ATTRIBUTE_TYPES. Применяется к новым атрибутам;
    у уже сохранённых корреляция меняется галочкой самого атрибута.
    """
    __tablename__ = 'attribute_types'

    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    correlate_default: Mapped[bool] = mapped_column(Boolean, default=True)
