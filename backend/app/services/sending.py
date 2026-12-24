"""Отправка отчёта во внешние сервисы: «Единая база киберугроз» (DATABASE_GOV) и cert.gov.kg (CERT).

Обычный отчёт (auto_send=True) отправляется сам: в базу киберугроз — при создании, в CERT — при
скачивании PDF. Отчёт инцидента, созданного напрямую (auto_send=False), — только кнопкой.
Обе отправки можно повторить: база киберугроз обновляет существующие записи, CERT получает
Idempotency-Key = имя файла. Время последней успешной отправки пишется в *_sent_at.
"""
import asyncio
import logging

from app.db import new_session
from app.models import Report
from app.repositories import IncidentRepository, ReportRepository
from app.schemas import Notice
from app.services import cert_gov, database_gov
from app.services.pdf import build_report_pdf, report_pdf_filename
from app.timeutils import now_utc

logger = logging.getLogger('reports')


def succeeded(notices: list[Notice]) -> bool:
    """Хоть что-то отправлено и ошибок нет (предупреждения о пропущенных полях допустимы)."""
    levels = {notice.level for notice in notices}
    return 'success' in levels and 'error' not in levels


async def send_to_database_gov(reports: ReportRepository, report: Report, *, manual: bool) -> list[Notice]:
    """IP источника (black-list-ip) и CVE (threat-list) — параллельно.

    manual=True — отправка кнопкой: если интеграция не настроена, пользователь получает ошибку,
    а не тишину, как при автоматической отправке.
    """
    if manual and not database_gov.is_configured():
        return [Notice(level='error', text='База киберугроз: интеграция не настроена (DATABASE_GOV_API_URL)')]

    # страна и данные AbuseIPDB, которых нет в отчёте, берутся из его инцидента
    incident_attributes = (await IncidentRepository(reports.session).attributes_of(report.incident_id)
                           if report.incident_id else ())
    ip_notices, cti_notices = await asyncio.gather(
        database_gov.send_black_list_ip(report, incident_attributes), database_gov.send_report_cti(report))
    notices = [*ip_notices, *cti_notices]
    if succeeded(notices):
        await reports.update(report, {'database_gov_sent_at': now_utc()})
    return notices


async def report_pdf(incidents: IncidentRepository, report: Report) -> bytes:
    """PDF отчёта вместе с тегами его инцидента."""
    incident = await incidents.get(report.incident_id) if report.incident_id else None
    tags = [tag.name for tag in incident.tags] if incident else []
    return await asyncio.to_thread(build_report_pdf, report, tags)


async def send_to_cert_gov(reports: ReportRepository, report: Report) -> Notice:
    """PDF-отчёт в cert.gov.kg (кнопкой; ждёт ответа сервиса)."""
    if not cert_gov.is_configured():
        return Notice(level='error', text='CERT: интеграция не настроена (CERT_GOV_API_URL)')
    pdf = await report_pdf(IncidentRepository(reports.session), report)
    notice = await cert_gov.send_report_pdf(report, report_pdf_filename(report), pdf)
    if notice.level == 'success':
        await reports.update(report, {'cert_gov_sent_at': now_utc()})
    return notice


async def send_to_cert_gov_in_background(report: Report, filename: str, pdf: bytes) -> None:
    """Автоотправка после скачивания PDF. Сессия запроса к этому моменту закрыта — берём свою."""
    notice = await cert_gov.send_report_pdf(report, filename, pdf)
    if notice.level != 'success':
        return
    async with new_session() as db:
        reports = ReportRepository(db)
        stored = await reports.get(report.id)
        if stored is not None:
            await reports.update(stored, {'cert_gov_sent_at': now_utc()})
