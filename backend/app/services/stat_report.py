from collections.abc import Sequence
from copy import copy
from io import BytesIO

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter

from app.config import STAT_TEMPLATE_PATH
from app.models import User
from app.timeutils import localtime

# Organization.name_en -> столбцы (Н = Критическая+Высокая, М = Средняя+Низкая)
ORG_COLUMNS = {
    'FIN': ('D', 'E'),   # МФ
    'GTS': ('F', 'G'),   # ГТС
    'GNS': ('H', 'I'),   # ГНС
    'GP': ('J', 'K'),    # ГП "Инфоком"
    'MID': ('L', 'M'),   # МИД
    'ADM': ('N', 'O'),   # УДП КР
}
HIGH_RISKS = ('Критическая', 'Высокая')
LOW_RISKS = ('Средняя', 'Низкая')
TEMPLATE_ROWS = 4   # строк под сотрудников в шаблоне
START_ROW = 6       # сотрудники заполняются с 7-й строки


def create_stat_report(users: Sequence[User], data, start, end) -> bytes:
    """Заполняет шаблон pattern.xlsx статистикой stats_by_user за период [start, end].

    users — сотрудники в порядке строк формы (UserRepository.list_ordered()).
    """
    workbook = load_workbook(STAT_TEMPLATE_PATH)
    ws = workbook['Лист1']

    start, end = localtime(start), localtime(end)
    ws['A2'] = (f'СТАТИСТИЧЕСКАЯ ФОРМА ОТЧЕТНОСТИ по мониторингу SOC "1" отдела КЦОКБ за период с '
                f'{start.day}.{start.month}.{end.year} по {end.day}.{end.month}.{end.year}')

    # В шаблоне столбцы ГП "Инфоком" и МИД объединены с текстовыми пометками —
    # убираем их, чтобы записать количество отчётов.
    for merged in ('J7:K10', 'L7:M10'):
        if merged in {str(rng) for rng in ws.merged_cells.ranges}:
            ws.unmerge_cells(merged)
            ws[merged.split(':')[0]] = None

    for i, usr in enumerate(users, 1):
        row = START_ROW + i

        if i > TEMPLATE_ROWS:
            ws.insert_rows(row)
            # копируем стиль со строки выше
            for col in range(1, ws.max_column + 1):
                col_letter = get_column_letter(col)
                ws[f'{col_letter}{row}']._style = copy(ws[f'{col_letter}{row - 1}']._style)

        ws[f'A{row}'] = i
        ws[f'B{row}'] = usr.display_name

        # по умолчанию нули во всех столбцах ведомств, затем — реальные значения
        for high_col, low_col in ORG_COLUMNS.values():
            ws[f'{high_col}{row}'] = 0
            ws[f'{low_col}{row}'] = 0

        for org, risks in (data.get(usr.username) or {}).items():
            if org not in ORG_COLUMNS:
                continue
            high_col, low_col = ORG_COLUMNS[org]
            ws[f'{high_col}{row}'] = sum(risks.get(level, 0) for level in HIGH_RISKS)
            ws[f'{low_col}{row}'] = sum(risks.get(level, 0) for level in LOW_RISKS)

    rows_count = max(TEMPLATE_ROWS, len(users))
    row_for_results = START_ROW + 1 + rows_count
    last_row = START_ROW + max(len(users), 1)
    for col in range(4, 21):  # столбцы с количеством отчётов
        col_letter = get_column_letter(col)
        ws.cell(row=row_for_results, column=col).value = f'=SUM({col_letter}{START_ROW + 1}:{col_letter}{last_row})'

    output = BytesIO()
    workbook.save(output)
    return output.getvalue()
