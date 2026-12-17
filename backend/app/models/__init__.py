"""Модели SQLAlchemy.

Таблицы, столбцы, индексы и ограничения (вместе с именами) унаследованы от старого
Django-проекта soc_reports: его база переводится миграциями без переноса данных (см. README).
Импорт пакета регистрирует все таблицы в Base.metadata (нужно Alembic).
"""
from app.models.incident import AttributeTypeSetting, Incident, IncidentAttribute, Tag, incident_tags
from app.models.organization import Organization
from app.models.report import Report, ReportAttribute
from app.models.status_log import StatusLog
from app.models.user import User

__all__ = [
    'AttributeTypeSetting', 'Incident', 'IncidentAttribute', 'Organization', 'Report', 'ReportAttribute',
    'StatusLog', 'Tag', 'User', 'incident_tags',
]
