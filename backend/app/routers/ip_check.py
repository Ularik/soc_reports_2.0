"""Проверка IP во внешних источниках репутации (AbuseIPDB)."""
from fastapi import APIRouter, HTTPException, status

from app import normalize
from app.deps import CurrentUser
from app.schemas import AbuseIpCheck
from app.services import abuseipdb

router = APIRouter(prefix='/ip-check', tags=['ip-check'])


@router.get('/abuseipdb', response_model=AbuseIpCheck, responses={400: {}, 502: {}, 503: {}})
async def check_abuseipdb(ip: str, _: CurrentUser):
    """Репутация IP в AbuseIPDB. 400 — некорректный или частный IP, 503 — не настроено, 502 — ошибка сервиса."""
    try:
        ip = normalize.ip(ip)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'Некорректный IP-адрес') from None
    if not abuseipdb.is_configured():
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            'AbuseIPDB: интеграция не настроена (ABUSEIPDB_API_KEY)')
    try:
        return await abuseipdb.check_ip(ip)
    except abuseipdb.NotPublicIp as err:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(err)) from None
    except abuseipdb.AbuseIpDbError as err:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(err)) from None
