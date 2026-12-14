import asyncio

from fastapi import APIRouter, HTTPException, Response, status

from app.deps import CurrentUser, ReportRepo, UserRepo
from app.routers.reports import attachment
from app.schemas import ChartData, IpCounts, StatReport
from app.services import analytics
from app.services.stat_report import create_stat_report

router = APIRouter(prefix='/analytics', tags=['analytics'])

XLSX_CONTENT_TYPE = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'


def _filter(start, end, department):
    try:
        return analytics.period_filter(start, end, department)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, analytics.BAD_PERIOD_MESSAGE) from None


def _period(start, end):
    try:
        return analytics.parse_period(start, end)
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, analytics.BAD_PERIOD_MESSAGE) from None


# Все графики: {labels, data, total}; data — количество отчётов, total — всего отчётов за период.

@router.get('/attack-types', response_model=ChartData)
async def attack_types(reports: ReportRepo, _: CurrentUser,
                 start: str | None = None, end: str | None = None, department: int | None = None):
    """Топ-10 типов атак, остальные — «Прочие»."""
    return await analytics.chart_data(reports, _filter(start, end, department), 'attack_type', with_top=True)


@router.get('/risk-assessments', response_model=ChartData)
async def risk_assessments(reports: ReportRepo, _: CurrentUser,
                     start: str | None = None, end: str | None = None, department: int | None = None):
    return await analytics.chart_data(reports, _filter(start, end, department), 'risk_assessment')


@router.get('/countries', response_model=ChartData)
async def countries(reports: ReportRepo, _: CurrentUser,
              start: str | None = None, end: str | None = None, department: int | None = None):
    """Топ-10 стран, остальные — «Прочие»."""
    return await analytics.chart_data(reports, _filter(start, end, department), 'country', with_top=True)


@router.get('/ip-counts', response_model=IpCounts)
async def ip_counts(reports: ReportRepo, _: CurrentUser,
              start: str | None = None, end: str | None = None, department: int | None = None):
    """Топ-10 source IP со странами и число уникальных source IP."""
    return await analytics.ip_counts(reports, _filter(start, end, department))


@router.get('/stat-report', response_model=StatReport)
async def stat_report(reports: ReportRepo, users: UserRepo, _: CurrentUser,
                start: str | None = None, end: str | None = None):
    """Статистика по сотрудникам: [{username, display_name, organizations: {name_en: {риск: n}}}]."""
    start_dt, end_dt = _period(start, end)
    stats = await analytics.stats_by_user(reports, start_dt, end_dt)
    return {'users': await analytics.stat_report_users(users, stats)}


@router.get('/stat-report/xlsx', response_class=Response,
            responses={200: {'content': {XLSX_CONTENT_TYPE: {}}}})
async def stat_report_xlsx(reports: ReportRepo, users: UserRepo, _: CurrentUser,
                     start: str | None = None, end: str | None = None):
    """Статистическая форма (pattern.xlsx) за период."""
    start_dt, end_dt = _period(start, end)
    stats = await analytics.stats_by_user(reports, start_dt, end_dt)
    content = await asyncio.to_thread(create_stat_report, await users.list_ordered(), stats, start_dt, end_dt)
    return Response(content, media_type=XLSX_CONTENT_TYPE,
                    headers={'Content-Disposition': attachment('report_kcokb.xlsx')})
