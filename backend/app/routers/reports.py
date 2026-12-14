import asyncio
import ipaddress
from datetime import date
from urllib.parse import quote

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Response, status
from fastapi.exceptions import RequestValidationError

from app.deps import CurrentUser, OrganizationRepo, PatternRepo, ReportRepo
from app.models import Report
from app.repositories import ReportFilter, ReportRepository
from app.schemas import Notice, ReportCreate, ReportCreated, ReportOut, ReportPage, SameIpToday
from app.services.cert_gov import send_report_pdf
from app.services.database_gov import send_black_list_ip, send_report_cti
from app.services.pdf import build_report_pdf, report_pdf_filename
from app.services.reports import ReportValidationError, create_report, list_reports_page
from app.timeutils import day_bounds, localdate, localtime


router = APIRouter(prefix='/reports', tags=['reports'])


def attachment(filename: str) -> str:
    return f"attachment; filename=\"{filename}\"; filename*=UTF-8''{quote(filename)}"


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
async def create(body: ReportCreate, reports: ReportRepo, patterns: PatternRepo, organizations: OrganizationRepo,
           user: CurrentUser):
    try:
        report = await create_report(reports, patterns, organizations, body, user)
    except ReportValidationError as err:
        raise RequestValidationError([{
            'type': 'value_error', 'loc': ('body', err.field), 'msg': err.message, 'input': None,
        }]) from None

    # IP и CVE отправляются во внешнюю базу параллельно
    ip_notices, cti_notices = await asyncio.gather(send_black_list_ip(report), send_report_cti(report))
    notices = [Notice(level='success', text='Отчет отправлен'), *ip_notices, *cti_notices]
    return {'report': report, 'notices': notices}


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


@router.get('/{report_id}/pdf', response_class=Response,
            responses={200: {'content': {'application/pdf': {}}}})
async def download_pdf(report_id: int, reports: ReportRepo, _: CurrentUser, background: BackgroundTasks):
    """PDF-отчёт. После выдачи файла отчёт отправляется в cert.gov.kg (в фоне)."""
    report = await _get_report(reports, report_id)
    pdf = await asyncio.to_thread(build_report_pdf, report)
    filename = report_pdf_filename(report)
    background.add_task(send_report_pdf, report, filename, pdf)
    return Response(pdf, media_type='application/pdf',
                    headers={'Content-Disposition': attachment(filename)})
