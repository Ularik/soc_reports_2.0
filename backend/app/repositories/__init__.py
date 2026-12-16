"""Репозитории: вся работа с БД (запросы SQLAlchemy) собрана здесь.

Роутеры и сервисы не строят запросы сами, а вызывают методы репозиториев.
"""
from app.repositories.attribute_type import AttributeTypeRepository
from app.repositories.base import ConflictError, SQLAlchemyRepository
from app.repositories.incident import IncidentFilter, IncidentRepository
from app.repositories.organization import OrganizationRepository
from app.repositories.pattern import PatternRepository
from app.repositories.report import ChartField, ReportFilter, ReportRepository
from app.repositories.status_log import StatusLogRepository
from app.repositories.tag import TagRepository
from app.repositories.user import UserRepository

__all__ = [
    'AttributeTypeRepository', 'ChartField', 'ConflictError', 'IncidentFilter', 'IncidentRepository',
    'OrganizationRepository', 'PatternRepository', 'ReportFilter', 'ReportRepository', 'SQLAlchemyRepository',
    'StatusLogRepository', 'TagRepository', 'UserRepository',
]
