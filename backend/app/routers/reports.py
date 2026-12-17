import ipaddress
from datetime import date
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Response, status
from fastapi.exceptions import RequestValidationError

from app.deps import (
    CurrentUser,
    IncidentRepo,
    OrganizationRepo,
    ReportRepo,
    StaffUser,
    TagRepo,
)
from app.models import Report
from app.repositories import ReportFilter, ReportRepository
from app.schemas import (
    Notice,
    ReportCreate,
    ReportCreated,
    ReportOut,
    ReportPage,
    ReportPrefill,
    ReportSendResult,
    SameIpToday,
)
from app.services.incidents import delete_report, find_correlations
from app.services.pdf import report_pdf_filename
from app.services.reports import (
    ReportValidationError,
    create_report,
    known_attack_types,
    list_reports_page,
    previous_by_attack_type,
)
from app.services.sending import (
    report_pdf,
    send_to_cert_gov,
    send_to_cert_gov_in_background,
    send_to_database_gov,
)
from app.timeutils import day_bounds, localdate, localtime

router = APIRouter(prefix='/reports', tags=['reports'])


def attachment(filename: str) -> str:
    return f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quote(filename)}"


def as_request_validation_error(err: ReportValidationError) -> RequestValidationError:
    """Ошибка сервиса -> 422 в формате FastAPI (с полем в loc), как ошибки валидации схемы."""
    return RequestValidationError([{'type': 'value_error', 'loc': err.loc, 'msg': err.message, 'input': None}])


def correlations_notice(correlations: list) -> Notice:
    return Notice(level='warning', text=f'Совпадения с другими инцидентами: {len(correlations)}')


@router.get('', response_model=ReportPage)
async def list_reports(
    reports: ReportRepo,
    _: CurrentUser,
    start: date | None = None,
    end: date | None = None,
    page: int = Query(1, ge=1),
):
    flt = ReportFilter()
    if start and end:
        detected_from, detected_to = day_bounds(start, end)
        flt = ReportFilter(detected_from=detected_from, detected_to=detected_to)
    return await list_reports_page(reports, flt, page)


@router.post('', response_model=ReportCreated, status_code=status.HTTP_201_CREATED)
async def create(body: ReportCreate, reports: ReportRepo, organizations: OrganizationRepo,
                 incidents: IncidentRepo, tags: TagRepo, user: CurrentUser):
    try:
        report, incident, incident_created = await create_report(
            reports, organizations, incidents, tags, body, user)
    except ReportValidationError as err:
        raise as_request_validation_error(err) from None

    correlations = await find_correlations(incidents, incident.id)
    # отчёт, добавленный к инциденту из его карточки (auto_send=False), отправляется только кнопками
    gov_notices = await send_to_database_gov(reports, report, manual=False) if report.auto_send else []

    notices = [Notice(level='success', text='Отчет отправлен' if report.auto_send else 'Отчёт сохранён')]
    if not incident_created:
        notices.append(Notice(level='info', text=f'Отчёт добавлен к инциденту #{incident.id}'))
    if correlations:
        notices.append(correlations_notice(correlations))
    notices += gov_notices
    return {
        'report': report,
        'incident': incident,
        'incident_created': incident_created,
        'correlations': correlations,
        'notices': notices,
    }


@router.get('/attack-types', response_model=list[str])
async def attack_types(reports: ReportRepo, incidents: IncidentRepo, _: CurrentUser):
    """Типы угроз из отчётов и инцидентов (недавние первыми) — подсказки в форме отчёта."""
    return await known_attack_types(reports, incidents)


@router.get('/prefill', response_model=ReportPrefill | None)
async def prefill(attack_type: str, reports: ReportRepo, incidents: IncidentRepo, _: CurrentUser):
    """Последний отчёт или инцидент с этим типом угрозы (null — таких нет): им заполняется форма отчёта."""
    return await previous_by_attack_type(reports, incidents, attack_type)


@router.get('/same-ip-today', response_model=SameIpToday)
async def same_ip_today(ip: str, reports: ReportRepo, _: CurrentUser):
    """Отчёты, созданные сегодня с тем же source_ip — для проверки дублей при создании отчёта."""
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'Некорректный IP-адрес') from None

    today = localdate()
    found = await reports.created_with_source_ip(ip, *day_bounds(today, today))
    return {
        'ip': ip,
        'reports': [{
            'id': r.id,
            'created_time': localtime(r.created_date).strftime('%H:%M'),
            'detection_date': localtime(r.detection_date).strftime('%Y/%m/%d %H:%M:%S'),
            'user': r.user.username if r.user else '',
            'organization': r.organization.name_ru if r.organization else '',
            'attack_type': r.attack_type or '',
            'destination_ip': str(r.destination_ip),
            'detection_tool': r.detection_tool,
            'risk_assessment': r.risk_assessment,
        } for r in found],
    }


async def _get_report(reports: ReportRepository, report_id: int) -> Report:
    report = await reports.get(report_id)
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'Отчёт не найден')
    return report


@router.get('/{report_id}', response_model=ReportOut)
async def detail(report_id: int, reports: ReportRepo, _: CurrentUser):
    return await _get_report(reports, report_id)


@router.delete('/{report_id}', status_code=status.HTTP_204_NO_CONTENT)
async def remove(report_id: int, reports: ReportRepo, incidents: IncidentRepo, _: StaffUser):
    """Удалить отчёт (только staff). Инцидент остаётся, его счётчик и период пересчитываются;
    отправленное во внешние сервисы там не удаляется."""
    report = await _get_report(reports, report_id)
    await delete_report(incidents, report)


@router.get('/{report_id}/pdf', response_class=Response,
            responses={200: {'content': {'application/pdf': {}}}})
async def download_pdf(report_id: int, reports: ReportRepo, incidents: IncidentRepo, _: CurrentUser,
                       background: BackgroundTasks):
    """PDF-отчёт. После выдачи файла отчёт отправляется в cert.gov.kg (в фоне),
    кроме отчётов без автоотправки (инцидент создан напрямую) — их отправляют кнопкой."""
    report = await _get_report(reports, report_id)
    pdf = await report_pdf(incidents, report)
    filename = report_pdf_filename(report)
    if report.auto_send:
        background.add_task(send_to_cert_gov_in_background, report, filename, pdf)
    return Response(pdf, media_type='application/pdf',
                    headers={'Content-Disposition': attachment(filename)})


@router.post('/{report_id}/send/database-gov', response_model=ReportSendResult)
async def send_database_gov(report_id: int, reports: ReportRepo, _: CurrentUser):
    """Отправить IP и CVE отчёта в «Единую базу киберугроз» (повторная отправка обновляет записи)."""
    report = await _get_report(reports, report_id)
    notices = await send_to_database_gov(reports, report, manual=True)
    if not notices:
        notices = [Notice(level='info', text='База киберугроз: отправлять нечего')]
    return {'report': await reports.get(report.id, reload=True), 'notices': notices}


@router.post('/{report_id}/send/cert-gov', response_model=ReportSendResult)
async def send_cert_gov(report_id: int, reports: ReportRepo, _: CurrentUser):
    """Отправить PDF-отчёт в cert.gov.kg."""
    report = await _get_report(reports, report_id)
    notice = await send_to_cert_gov(reports, report)
    return {'report': await reports.get(report.id, reload=True), 'notices': [notice]}
