"""Ручные записи в «Единую базу киберугроз» (DATABASE_GOV_API_URL), не привязанные к отправке отчёта:
threat-list (CVE с продуктом, CVSS, эксплуатацией) и IOC."""
from fastapi import APIRouter, HTTPException, status

from app.deps import CurrentUser
from app.schemas import DatabaseGovSendResult, IocEntryIn, IocOptions, Notice, ThreatListEntryIn
from app.services import database_gov

router = APIRouter(prefix='/database-gov', tags=['database-gov'])

NOT_CONFIGURED = 'База киберугроз: интеграция не настроена (DATABASE_GOV_API_URL)'


def _not_configured():
    return {'notices': [Notice(level='error', text=NOT_CONFIGURED)]}


@router.post('/threat-list', response_model=DatabaseGovSendResult)
async def send_threat_list_entry(entry: ThreatListEntryIn, _: CurrentUser):
    """Создать запись threat-list (CVE, продукт, CVSS, эксплуатация, описание, реагирование).
    Запись той же организации с той же парой CVE + продукт сервис обновляет."""
    if not database_gov.is_configured():
        return _not_configured()
    return {'notices': [await database_gov.send_threat_entry(entry.payload())]}


@router.get('/ioc-options', response_model=IocOptions, responses={502: {}, 503: {}})
async def get_ioc_options(_: CurrentUser):
    """Справочники сервиса для формы IOC. 503 — интеграция не настроена, 502 — ошибка сервиса."""
    if not database_gov.is_configured():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, NOT_CONFIGURED)
    try:
        return await database_gov.ioc_options()
    except database_gov.DatabaseGovError as err:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f'База киберугроз: {err}') from None


@router.post('/ioc', response_model=DatabaseGovSendResult)
async def send_ioc(entry: IocEntryIn, _: CurrentUser):
    """Создать IOC. IOC той же организации с той же парой тип + значение сервис обновляет."""
    if not database_gov.is_configured():
        return _not_configured()
    return {'notices': [await database_gov.send_ioc(entry.payload())]}
