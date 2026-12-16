from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db
from app.models import User
from app.repositories import (
    AttributeTypeRepository,
    IncidentRepository,
    OrganizationRepository,
    PatternRepository,
    ReportRepository,
    TagRepository,
    UserRepository,
)
from app.security import decode_access_token

COOKIE_NAME = 'access_token'

# get_db кэшируется в пределах запроса — все репозитории ниже получают одну и ту же сессию
DbSession = Annotated[AsyncSession, Depends(get_db)]


async def get_user_repository(db: DbSession) -> UserRepository:
    return UserRepository(db)


async def get_organization_repository(db: DbSession) -> OrganizationRepository:
    return OrganizationRepository(db)


async def get_pattern_repository(db: DbSession) -> PatternRepository:
    return PatternRepository(db)


async def get_report_repository(db: DbSession) -> ReportRepository:
    return ReportRepository(db)


async def get_incident_repository(db: DbSession) -> IncidentRepository:
    return IncidentRepository(db)


async def get_tag_repository(db: DbSession) -> TagRepository:
    return TagRepository(db)


async def get_attribute_type_repository(db: DbSession) -> AttributeTypeRepository:
    return AttributeTypeRepository(db)


UserRepo = Annotated[UserRepository, Depends(get_user_repository)]
OrganizationRepo = Annotated[OrganizationRepository, Depends(get_organization_repository)]
PatternRepo = Annotated[PatternRepository, Depends(get_pattern_repository)]
ReportRepo = Annotated[ReportRepository, Depends(get_report_repository)]
IncidentRepo = Annotated[IncidentRepository, Depends(get_incident_repository)]
TagRepo = Annotated[TagRepository, Depends(get_tag_repository)]
AttributeTypeRepo = Annotated[AttributeTypeRepository, Depends(get_attribute_type_repository)]


async def get_current_user(request: Request, users: UserRepo) -> User:
    """Пользователь по JWT из cookie access_token или заголовка Authorization: Bearer."""
    token = request.cookies.get(COOKIE_NAME)
    auth = request.headers.get('Authorization', '')
    if auth.lower().startswith('bearer '):
        token = auth[7:].strip()

    user_id = decode_access_token(token) if token else None
    user = await users.get(user_id) if user_id else None
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, 'Требуется вход в систему')
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


async def get_staff_user(user: CurrentUser) -> User:
    if not (user.is_staff or user.is_superuser):
        raise HTTPException(status.HTTP_403_FORBIDDEN, 'Недостаточно прав')
    return user


StaffUser = Annotated[User, Depends(get_staff_user)]
