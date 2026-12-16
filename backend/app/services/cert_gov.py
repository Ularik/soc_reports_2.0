import json
import logging

import httpx

from app.config import settings
from app.schemas import Notice

logger = logging.getLogger('reports')

TIMEOUT = httpx.Timeout(60, connect=30)


def is_configured() -> bool:
    return bool(settings.cert_gov_api_url)


async def send_report_pdf(report, filename: str, pdf: bytes) -> Notice:
    """Отправляет PDF-отчёт во внешний сервис cert.gov.kg.

    Ошибки не пробрасываются: пользователь должен получить файл, даже если сервис недоступен.
    Возвращает уведомление для пользователя; level == 'success' — отчёт отправлен.
    """
    if not is_configured():
        logger.info('CERT_GOV_API_URL не задан, отчёт %s не отправлен', report.id)
        return Notice(level='warning', text='CERT: отчёт не отправлен — CERT_GOV_API_URL не задан')

    if not report.organization:
        logger.warning('У отчёта %s не указана организация, в cert.gov.kg не отправлен', report.id)
        return Notice(level='warning', text='CERT: отчёт не отправлен — не указана организация')

    body = {
        'username': report.user.username if report.user else '',
        'organization': report.organization.name_en,
        'name': report.attack_type,
    }
    try:
        async with httpx.AsyncClient(base_url=settings.cert_gov_api_url.rstrip('/'), timeout=TIMEOUT) as client:
            login_response = await client.post(
                '/api/token/pair',
                json={'email': settings.cert_gov_username, 'password': settings.cert_gov_password},
            )
            login_response.raise_for_status()
            # ответ: {email, refresh, access}
            access_token = login_response.json()['access']

            response = await client.post(
                '/api/router/report-create',
                data={'body': json.dumps(body, ensure_ascii=False)},
                files={'file': (filename, pdf, 'application/pdf')},
                headers={
                    'Authorization': f'Bearer {access_token}',
                    'Idempotency-Key': filename,
                },
            )
            response.raise_for_status()
    except (httpx.HTTPError, KeyError, ValueError) as err:
        response = getattr(err, 'response', None)
        if response is not None and response.is_redirect:
            # POST за редиректом не идём — нужен точный адрес в CERT_GOV_API_URL (часто http:// вместо https://)
            detail = f"редирект {response.request.url} -> {response.headers.get('location', '?')}"
        else:
            detail = response.text if response is not None else '-'
        logger.error('Не удалось отправить отчёт %s в cert.gov.kg: %r (ответ: %s)', report.id, err, detail)
        reason = f'HTTP {response.status_code}' if response is not None else (str(err) or err.__class__.__name__)
        return Notice(level='error', text=f'CERT: не удалось отправить отчёт: {reason}')

    logger.info('Отчёт %s отправлен в cert.gov.kg', report.id)
    return Notice(level='success', text='CERT: отчёт отправлен')
