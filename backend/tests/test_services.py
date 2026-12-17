from datetime import date, datetime, timezone
from io import BytesIO
from types import SimpleNamespace

from openpyxl import load_workbook

from app.models import Report, ReportAttribute, User
from app.repositories import ReportRepository, UserRepository
from app.security import hash_password, verify_password
from app.services.analytics import parse_period, split_top, stats_by_user
from app.services.database_gov import format_attack_date
from app.services.monthly import build_monthly_docx, build_monthly_rows
from app.services.pdf import build_report_pdf, report_pdf_filename, report_rows
from app.services.stat_report import create_stat_report

DJANGO_HASH = 'pbkdf2_sha256$1000000$AHoRjS69kFNA2W8XSFNWvN$1EiUWrZ8wylCZ7KQj0WMxINxxGIfEZT2iiGtXy92Sqs='


def attrs(*pairs):
    """ReportAttribute из пар (тип, значение) — как после нормализации."""
    return [ReportAttribute(type=type_, value=value, value_normalized=value.lower()) for type_, value in pairs]


def make_report(**kwargs):
    defaults = dict(
        detection_date=datetime(2026, 12, 11, 8, 44, 25, tzinfo=timezone.utc),
        source_ip='10.0.0.1', destination_ip='192.168.1.10', detection_tool='WAF',
        risk_assessment='Низкая', attack_type='SQLi',
    )
    defaults.update(kwargs)
    return Report(**defaults)


def test_django_password_hash_is_accepted():
    assert verify_password('S3cret-pass', DJANGO_HASH)
    assert not verify_password('wrong', DJANGO_HASH)


def test_hash_roundtrip():
    encoded = hash_password('пароль', iterations=1000)
    assert encoded.startswith('pbkdf2_sha256$1000$')
    assert verify_password('пароль', encoded)


def test_pdf_with_special_chars_and_empty_fields():
    report = make_report(
        id=7, attributes=attrs(('hostname', 'example.kg'), ('comment', '<script>&"\'\nвторая строка')),
        organization=SimpleNamespace(name_en='FIN dept'),
    )
    pdf = build_report_pdf(report)
    assert pdf.startswith(b'%PDF')
    assert report_pdf_filename(report) == '7_FIN_dept_10.0.0.1.pdf'


def test_attack_date():
    assert format_attack_date(datetime(2026, 1, 1, 0, 0, 0, 123, tzinfo=timezone.utc)) == '2026-01-01T06:00:00'


def test_parse_period():
    start, end = parse_period('2026-01-01', '2026-01-31')
    assert start == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert end.date() == date(2026, 1, 31) and end.hour == 23
    try:
        parse_period('bad', None)
    except ValueError:
        pass
    else:
        raise AssertionError('ValueError expected')


def test_split_top():
    rows = [(str(i), 20 - i) for i in range(12)]
    top, others = split_top(rows)
    assert len(top) == 10 and others == 10 + 9


async def test_monthly_rows_pick_highest_risk(db, org):
    day = datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    db.add_all([
        make_report(organization_id=org.id, detection_date=day, risk_assessment='Средняя', attack_type='A'),
        make_report(organization_id=org.id, detection_date=day.replace(hour=11), risk_assessment='Высокая',
                    attack_type='B', destination_ip='192.168.1.11'),
        make_report(organization_id=org.id, detection_date=day.replace(hour=12), risk_assessment='Высокая',
                    attack_type='C'),
        make_report(organization_id=org.id, source_ip='10.0.0.2', detection_date=day),
        make_report(organization_id=org.id, detection_date=datetime(2026, 11, 1, tzinfo=timezone.utc)),
    ])
    await db.commit()

    rows = await build_monthly_rows(ReportRepository(db), org.id, date(2026, 12, 1), date(2026, 12, 31))
    assert [r['source_ip'] for r in rows] == ['10.0.0.1', '10.0.0.2']
    first = rows[0]
    assert (first['warning'], first['priority'], first['requests']) == ('B', 'Высокая', 3)
    assert first['destination_ips'] == ['192.168.1.10', '192.168.1.11']
    assert build_monthly_docx(rows, date(2026, 12, 1), date(2026, 12, 31)).startswith(b'PK')


async def test_stat_report_fills_template(db, org, user):
    day = datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    db.add_all([
        make_report(organization_id=org.id, user_id=user.id, detection_date=day, risk_assessment='Критическая'),
        make_report(organization_id=org.id, user_id=user.id, detection_date=day, risk_assessment='Высокая'),
        make_report(organization_id=org.id, user_id=user.id, detection_date=day, risk_assessment='Низкая'),
    ])
    for i in range(5):
        db.add(User(username=f'u{i}', password='x', is_staff=False, is_superuser=False))
    await db.commit()

    start, end = parse_period('2026-12-01', '2026-12-31')
    stats = await stats_by_user(ReportRepository(db), start, end)
    assert stats['analyst']['FIN'] == {'Критическая': 1, 'Высокая': 1, 'Низкая': 1}

    ws = load_workbook(BytesIO(create_stat_report(await UserRepository(db).list_ordered(), stats, start, end)))['Лист1']
    assert ws['B7'].value == 'Аналитик А.А.'
    assert (ws['D7'].value, ws['E7'].value) == (2, 1)
    assert ws['B12'].value == 'u4'  # шестой пользователь — вставленная строка
    assert ws['D13'].value == '=SUM(D7:D12)'


def test_database_url_uses_async_drivers():
    from app.config import normalize_database_url

    assert normalize_database_url('postgresql://u:p@h:5432/db') == 'postgresql+asyncpg://u:p@h:5432/db'
    assert normalize_database_url('postgres://u:p@h/db') == 'postgresql+asyncpg://u:p@h/db'
    assert normalize_database_url('postgresql+psycopg2://u:p@h/db') == 'postgresql+asyncpg://u:p@h/db'
    assert normalize_database_url('postgresql+asyncpg://u:p@h/db') == 'postgresql+asyncpg://u:p@h/db'
    assert normalize_database_url('sqlite://') == 'sqlite+aiosqlite://'


def test_pdf_rows_with_new_fields():
    report = make_report(detection_tool='SIEM', destination_port=443, incident_id=12,
                         attributes=attrs(('country', 'RU'), ('vulnerability', 'CVE-2021-41773'),
                                          ('vulnerability', 'CVE-2021-42013'),
                                          ('payload', 'GET /cgi-bin/.%2e/etc/passwd'),
                                          ('url', 'http://evil.example/a'), ('url', 'http://evil.example/b'),
                                          ('data', 'src=10.0.0.1 count=50'), ('comment', 'Описание'),
                                          ('comment', '1) Блок')))
    rows = {label: value for label, value, _multiline in report_rows(report, ['tlp:amber', 'scan'])}
    assert rows['Инцидент'] == '#12'
    assert rows['Страна'] == 'RU'
    assert rows['Адрес назначения'] == '192.168.1.10:443'
    assert rows['CVE'] == 'CVE-2021-41773, CVE-2021-42013'  # не только у IPS
    assert rows['Data'] == 'src=10.0.0.1 count=50'
    assert rows['Payload'] == 'GET /cgi-bin/.%2e/etc/passwd'
    assert rows['Теги'] == 'tlp:amber, scan'
    # остальные атрибуты — строкой на тип
    assert rows['URL'] == 'http://evil.example/a\nhttp://evil.example/b'
    assert rows['Комментарий'] == 'Описание\n\n1) Блок'
    assert 'Методы атаки' not in rows and 'Краткое описание' not in rows
    assert build_report_pdf(report, ['tlp:amber']).startswith(b'%PDF')


def test_pdf_rows_old_report():
    # отчёт без порта, инцидента, тегов и комментария
    report = make_report(attributes=attrs(('hostname', 'example.kg'), ('payload', "' OR 1=1")),
                         destination_ip='2001:db8::1')
    rows = {label: value for label, value, _multiline in report_rows(report)}
    assert rows['Payload'] == "' OR 1=1" and 'Data' not in rows and rows['Комментарий'] == ''
    assert rows['Адрес назначения'] == '2001:db8::1'
    assert 'Инцидент' not in rows and 'Теги' not in rows
    report.destination_port = 8443
    assert dict((label, value) for label, value, _ in report_rows(report))['Адрес назначения'] == '[2001:db8::1]:8443'
