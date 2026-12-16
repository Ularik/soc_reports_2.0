import os
import re
from collections.abc import Sequence
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFError, TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.timeutils import localtime

FONT_NAME = 'TimesNewRoman'
FONT_PATHS = (
    r'/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf',
    r'/usr/share/fonts/truetype/liberation2/LiberationSerif-Regular.ttf',
    r'C:\Windows\Fonts\times.ttf',
    r'C:\Windows\Fonts\arial.ttf',
)


def _register_font():
    """Регистрирует шрифт с кириллицей; без него остаётся Times-Roman (кириллица не отобразится)."""
    try:
        pdfmetrics.getFont(FONT_NAME)
        return FONT_NAME
    except KeyError:
        pass

    for font_path in FONT_PATHS:
        if os.path.isfile(font_path):
            try:
                pdfmetrics.registerFont(TTFont(FONT_NAME, font_path))
                return FONT_NAME
            except (OSError, TTFError):
                continue

    return 'Times-Roman'


def _paragraph(value, style, multiline=False):
    text = escape(str(value or ''))
    if multiline:
        text = text.replace('\r\n', '\n').replace('\r', '\n').replace('\n', '<br/>')
    return Paragraph(text, style)


def report_pdf_filename(report) -> str:
    organization_name = report.organization.name_en if report.organization else 'report'
    name = f'{report.id}_{organization_name}_{report.source_ip}.pdf'
    # как django.utils.text.get_valid_filename
    return re.sub(r'(?u)[^-\w.]', '', name.strip().replace(' ', '_'))


def _address(ip, port) -> str:
    """'10.0.0.1:443', '[2001:db8::1]:443' или просто IP, если порт не указан."""
    if port is None:
        return str(ip)
    return f'[{ip}]:{port}' if ':' in str(ip) else f'{ip}:{port}'


def report_rows(report, tags: Sequence[str] = ()) -> list[tuple[str, str, bool]]:
    """Строки таблицы PDF: (поле, значение, многострочное)."""
    payload = (getattr(report, 'payload', '') or '').strip()
    # отдельный payload есть — поле data_or_payload это Data; иначе как раньше: у WAF (с host) это Payload
    data_label = 'Data' if payload or not report.host else 'Payload'

    rows = [('Дата и время', localtime(report.detection_date).strftime('%Y-%m-%d %H:%M:%S'), False)]
    if getattr(report, 'incident_id', None):
        rows.append(('Инцидент', f'#{report.incident_id}', False))
    rows += [
        ('Тип угрозы', report.attack_type, False),
        ('Источник угрозы', report.source_ip, False),
        ('Страна', report.country, False),
        ('Адрес назначения', _address(report.destination_ip, getattr(report, 'destination_port', None)), False),
    ]
    if report.host:
        rows.append(('Host', report.host, False))
    if report.cve:
        rows.append(('CVE', report.cve, False))
    rows += [
        ('Средство обнаружения', report.detection_tool, False),
        ('Краткое описание', report.short_description, True),
        ('Методы атаки', report.methods, False),
        ('Протоколы и порты', report.protocols_ports, False),
        ('Критичность', report.risk_assessment, False),
        ('Потенциальные последствия', report.potential_impact, True),
        (data_label, report.data_or_payload, True),
    ]
    if payload:
        rows.append(('Payload', payload, True))
    rows.append(('Реагирование на инцидент', report.response_actions, True))
    if tags:
        rows.append(('Теги', ', '.join(tags), False))
    return rows


def build_report_pdf(report, tags: Sequence[str] = ()) -> bytes:
    """PDF-отчёт по инциденту. tags — теги инцидента отчёта (например TLP)."""
    font_name = _register_font()
    styles = getSampleStyleSheet()
    styles['Title'].fontName = font_name
    styles['Normal'].fontName = font_name
    cell = ParagraphStyle('CellStyle', fontName=font_name, fontSize=10, leading=12, wordWrap='LTR')

    data = [[_paragraph('Поле', cell), _paragraph('Значение', cell)]]
    data += [[_paragraph(label, cell), _paragraph(value, cell, multiline)]
             for label, value, multiline in report_rows(report, tags)]

    table = Table(data, colWidths=[150, 330])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f0f0f0')),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
    ]))

    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        rightMargin=40, leftMargin=40,
        topMargin=60, bottomMargin=40,
    )
    doc.build([
        _paragraph('Отчет по выявлению аномалий средствами SOC', styles['Title']),
        Spacer(1, 12),
        table,
    ])
    return buffer.getvalue()
