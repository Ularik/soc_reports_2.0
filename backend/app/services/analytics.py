from collections import defaultdict
from datetime import datetime, time

from app.repositories import ChartField, ReportFilter, ReportRepository, UserRepository
from app.timeutils import localdate, make_aware, to_utc

TOP_LIMIT = 10
OTHERS_LABEL = 'Прочие'
BAD_PERIOD_MESSAGE = 'Некорректный формат даты start/end'


def parse_period(start: str | None, end: str | None):
    """Превращает строки start/end (ISO) в границы периода (UTC); без дат — текущий день.

    Дата без времени в end означает конец этого дня. Некорректная строка -> ValueError.
    """
    today = localdate()
    return _parse_boundary(start, today, time.min), _parse_boundary(end, today, time.max)


def _parse_boundary(value, default_day, default_time):
    if not value:
        parsed = datetime.combine(default_day, default_time)
    else:
        parsed = datetime.fromisoformat(value)
        if len(value) <= 10:  # только дата
            parsed = datetime.combine(parsed.date(), default_time)
    return to_utc(make_aware(parsed))


def period_filter(start=None, end=None, department: int | None = None) -> ReportFilter:
    start_dt, end_dt = parse_period(start, end)
    return ReportFilter(detected_from=start_dt, detected_to=end_dt, organization_id=department)


def split_top(rows, limit=TOP_LIMIT):
    """Возвращает (топ-N строк, сумма остальных)."""
    return rows[:limit], sum(count for _, count in rows[limit:])


async def chart_data(reports: ReportRepository, flt: ReportFilter, field: ChartField, with_top=False):
    """{labels, data, total}: количество отчётов по значениям поля.

    with_top — оставить топ-10 значений, остальные свести в «Прочие» (тоже количеством).
    total — общее число отчётов, поэтому data[i] / total — доля от всех отчётов.
    """
    rows = await reports.count_by(flt, field)
    total = sum(count for _, count in rows)
    others = 0
    if with_top:
        rows, others = split_top(rows)

    labels = [label for label, _ in rows]
    data = [count for _, count in rows]
    if others:
        labels.append(OTHERS_LABEL)
        data.append(others)
    return {'labels': labels, 'data': data, 'total': total}


async def ip_counts(reports: ReportRepository, flt: ReportFilter):
    """Топ-10 пар (source_ip, страна) и число уникальных source_ip."""
    by_ip = {}
    for ip, country, n in await reports.top_source_ip_countries(flt, TOP_LIMIT):
        by_ip.setdefault(str(ip), []).append({'country': country, 'count': n})

    return {
        'items': [{'ip': ip, 'countries': countries} for ip, countries in by_ip.items()],
        'total': await reports.count_distinct_source_ips(flt),
    }


async def stats_by_user(reports: ReportRepository, start, end):
    """{username: {organization.name_en: {risk_assessment: count}}} за период."""
    result = defaultdict(lambda: defaultdict(dict))
    rows = await reports.risk_counts_by_user(ReportFilter(detected_from=start, detected_to=end))
    for username, org, risk, n in rows:
        result[username][org][risk] = n
    return result


async def stat_report_users(users: UserRepository, stats):
    """Статистика по сотрудникам для API: [{username, display_name, organizations}]."""
    names = await users.names_ru()
    return [
        {
            'username': username,
            'display_name': (names.get(username) or username) if username else None,
            'organizations': {org or '': risks for org, risks in orgs.items()},
        }
        for username, orgs in sorted(stats.items(), key=lambda item: item[0] or '')
    ]
