"""Справочники: организации и шаблоны атак (раньше редактировались в админке Django)."""
from fastapi import APIRouter, HTTPException, status

from app.config import settings
from app.constants import DETECTION_TOOLS, INCIDENT_STATUSES, RISK_LEVELS
from app.deps import CurrentUser, OrganizationRepo, PatternRepo, StaffUser
from app.models import Organization, Pattern
from app.repositories import ConflictError, OrganizationRepository, PatternRepository
from app.schemas import MetaOut, OrganizationIn, OrganizationOut, PatternIn, PatternOut

router = APIRouter(tags=['directories'])

ORGANIZATION_EXISTS = 'Организация с таким названием уже есть'


@router.get('/meta', response_model=MetaOut)
async def meta():
    """Справочные значения для фронтенда."""
    return {
        'time_zone': settings.time_zone,
        'risk_levels': RISK_LEVELS,
        'detection_tools': [{'value': k, 'label': v} for k, v in DETECTION_TOOLS.items()],
        'incident_statuses': [{'value': k, 'label': v} for k, v in INCIDENT_STATUSES.items()],
    }


# --- организации ---

async def _get_organization(organizations: OrganizationRepository, org_id: int) -> Organization:
    org = await organizations.get(org_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'Организация не найдена')
    return org


@router.get('/organizations', response_model=list[OrganizationOut])
async def list_organizations(organizations: OrganizationRepo, _: CurrentUser):
    return await organizations.list_ordered()


@router.post('/organizations', response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
async def create_organization(body: OrganizationIn, organizations: OrganizationRepo, _: StaffUser):
    try:
        return await organizations.add(Organization(**body.model_dump()))
    except ConflictError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, ORGANIZATION_EXISTS) from None


@router.put('/organizations/{org_id}', response_model=OrganizationOut)
async def update_organization(org_id: int, body: OrganizationIn, organizations: OrganizationRepo, _: StaffUser):
    org = await _get_organization(organizations, org_id)
    try:
        return await organizations.update(org, body.model_dump())
    except ConflictError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, ORGANIZATION_EXISTS) from None


@router.delete('/organizations/{org_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_organization(org_id: int, organizations: OrganizationRepo, _: StaffUser):
    await organizations.delete(await _get_organization(organizations, org_id))


# --- шаблоны ---

async def _get_pattern(patterns: PatternRepository, pattern_id: int) -> Pattern:
    pattern = await patterns.get(pattern_id)
    if pattern is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'Шаблон не найден')
    return pattern


@router.get('/patterns', response_model=list[PatternOut])
async def list_patterns(patterns: PatternRepo, _: CurrentUser):
    return await patterns.list_ordered()


@router.post('/patterns', response_model=PatternOut, status_code=status.HTTP_201_CREATED)
async def create_pattern(body: PatternIn, patterns: PatternRepo, _: StaffUser):
    return await patterns.add(Pattern(**body.to_db_values()))


@router.put('/patterns/{pattern_id}', response_model=PatternOut)
async def update_pattern(pattern_id: int, body: PatternIn, patterns: PatternRepo, _: StaffUser):
    return await patterns.update(await _get_pattern(patterns, pattern_id), body.to_db_values())


@router.delete('/patterns/{pattern_id}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_pattern(pattern_id: int, patterns: PatternRepo, _: StaffUser):
    await patterns.delete(await _get_pattern(patterns, pattern_id))
