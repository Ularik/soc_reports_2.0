import asyncio
from datetime import date

from fastapi import APIRouter, Response

from app.deps import CurrentUser, ReportRepo
from app.routers.reports import attachment
from app.schemas import MonthlyRow, PriorityUpdateIn, PriorityUpdateResult
from app.services.monthly import build_monthly_docx, build_monthly_rows

router = APIRouter(prefix='/monthly', tags=['monthly'])

DOCX_CONTENT_TYPE = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'


@router.get('', response_model=list[MonthlyRow])
async def monthly_rows(org_id: int, start: date, end: date, reports: ReportRepo, _: CurrentUser):
    """Сводка по source IP организации за период."""
    return await build_monthly_rows(reports, org_id, start, end)


@router.post('/priorities', response_model=PriorityUpdateResult)
async def update_priorities(body: PriorityUpdateIn, reports: ReportRepo, _: CurrentUser):
    """Ручная смена критичности отчётов (выбранных как «представители» IP)."""
    updated = 0
    for item in body.updates:
        updated += await reports.set_risk_assessment(item.report_id, item.risk_assessment)
    await reports.commit()
    return {'updated': updated}


@router.get('/export', response_class=Response,
            responses={200: {'content': {DOCX_CONTENT_TYPE: {}}}})
async def export_docx(org_id: int, start: date, end: date, reports: ReportRepo, _: CurrentUser):
    rows = await build_monthly_rows(reports, org_id, start, end)
    content = await asyncio.to_thread(build_monthly_docx, rows, start, end)
    filename = f'monthly_report_{org_id}_{start.isoformat()}_{end.isoformat()}.docx'
    return Response(content, media_type=DOCX_CONTENT_TYPE, headers={'Content-Disposition': attachment(filename)})
