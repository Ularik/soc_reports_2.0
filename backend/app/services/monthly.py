from datetime import date
from io import BytesIO

from docx import Document

from app.constants import RISK_LEVELS
from app.models import Report
from app.repositories import ReportFilter, ReportRepository
from app.timeutils import day_bounds

RISK_ORDER = {level: index for index, level in enumerate(RISK_LEVELS)}


async def build_monthly_rows(reports: ReportRepository, org_id: int, start: date, end: date):
    """Сводка по source_ip за период для организации.

    Для каждого IP берётся запись с наивысшей критичностью (порядок RISK_LEVELS),
    при равенстве — самая ранняя. IP идут в порядке первого появления.
    """
    start_dt, end_dt = day_bounds(start, end)
    flt = ReportFilter(detected_from=start_dt, detected_to=end_dt, organization_id=org_id)

    groups: dict[str, list[Report]] = {}
    for report in await reports.list_chronological(flt):
        groups.setdefault(str(report.source_ip), []).append(report)

    rows = []
    for source_ip, group in groups.items():
        # sorted устойчив: при равной критичности остаётся самая ранняя запись
        rec = sorted(group, key=lambda r: RISK_ORDER.get(r.risk_assessment, len(RISK_LEVELS)))[0]
        rows.append({
            'report_id': rec.id,
            'source_ip': source_ip,
            'destination_ips': list(dict.fromkeys(str(r.destination_ip) for r in group)),
            'warning': rec.attack_type,
            'priority': rec.risk_assessment,
            'requests': len(group),
        })
    return rows


def build_monthly_docx(rows, start: date, end: date) -> bytes:
    doc = Document()
    doc.add_heading(f'Ежемесячный отчет {start.isoformat()}–{end.isoformat()}', level=1)
    table = doc.add_table(rows=1, cols=5)
    table.style = 'Table Grid'
    titles = ('№', 'Destination IP', 'Source IP', 'Предупреждение', 'Критичность')
    for cell, title in zip(table.rows[0].cells, titles):
        cell.text = title

    for number, row in enumerate(rows, start=1):
        cells = table.add_row().cells
        cells[0].text = str(number)
        cells[1].text = ', '.join(row['destination_ips'])
        cells[2].text = row['source_ip']
        cells[3].text = row['warning'] or ''
        cells[4].text = row['priority']

    output = BytesIO()
    doc.save(output)
    return output.getvalue()
