from datetime import datetime, timezone

from app.models import Pattern, Report

REPORT = {
    'detection_date': '2026/12/11 08:44:25',
    'country': 'RU',
    'source_ip': '10.0.0.1',
    'destination_ip': '192.168.1.10',
    'detection_tool': 'IPS',
    'cve': 'CVE-2021-41773',
    'short_description': 'Попытка эксплуатации',
    'risk_assessment': 'Высокая',
    'attack_type': 'Path traversal',
    'response_actions': '1) Заблокировать IP',
}


async def test_requires_auth(client):
    assert (await client.get('/api/reports')).status_code == 401
    assert (await client.get('/api/auth/me')).status_code == 401


async def test_login_logout(client, user):
    bad = await client.post('/api/auth/login', json={'username': 'analyst', 'password': 'nope'})
    assert bad.status_code == 400
    ok = await client.post('/api/auth/login', json={'username': 'analyst', 'password': 'S3cret-pass'})
    assert ok.status_code == 200 and 'access_token' in ok.cookies
    assert (await client.get('/api/auth/me')).json()['display_name'] == 'Аналитик А.А.'
    await client.post('/api/auth/logout')
    assert (await client.get('/api/auth/me')).status_code == 401


async def test_create_report_with_new_pattern(auth_client, db, org):
    body = {**REPORT, 'organization_id': org.id, 'pattern_name': 'Новый'}
    response = await auth_client.post('/api/reports', json=body)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body['notices'][0] == {'level': 'success', 'text': 'Отчет отправлен'}
    report = body['report']
    assert report['detection_date'] == '2026-12-11T08:44:25Z'
    assert report['user']['username'] == 'analyst'
    assert report['organization']['name_en'] == 'FIN'

    pattern = await db.get(Pattern, report['pattern_id'])
    assert pattern.name == 'Новый' and pattern.attack_type == 'Path traversal'

    # тот же шаблон по имени — без дубля
    again = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id, 'pattern_name': 'Новый'})
    assert again.json()['report']['pattern_id'] == pattern.id

    pdf = await auth_client.get(f"/api/reports/{report['id']}/pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b'%PDF')
    assert 'FIN_10.0.0.1.pdf' in pdf.headers['content-disposition']

    listing = (await auth_client.get('/api/reports', params={'start': '2026-12-11', 'end': '2026-12-11'})).json()
    assert listing['total'] == 2
    empty = await auth_client.get('/api/reports', params={'start': '2026-12-12', 'end': '2026-12-13'})
    assert empty.json()['total'] == 0


async def test_create_report_validation(auth_client, org):
    response = await auth_client.post('/api/reports', json={
        **REPORT, 'organization_id': org.id, 'detection_date': '11.12.2026', 'source_ip': '999.1.1.1', 'pattern_id': 999,
    })
    assert response.status_code == 422
    fields = {err['loc'][-1] for err in response.json()['detail']}
    assert {'detection_date', 'source_ip'} <= fields

    response = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id, 'pattern_id': 999})
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'pattern_id']

    # организация обязательна
    response = await auth_client.post('/api/reports', json=REPORT)
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'organization_id']

    response = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': 999})
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'organization_id']


async def test_same_ip_today(auth_client, org):
    await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id})
    data = (await auth_client.get('/api/reports/same-ip-today', params={'ip': '10.0.0.1'})).json()
    assert len(data['reports']) == 1
    assert (await auth_client.get('/api/reports/same-ip-today', params={'ip': 'x'})).status_code == 400


async def test_analytics(auth_client, db, org):
    day = datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    for i in range(12):
        for _ in range(12 - i):
            db.add(Report(detection_date=day, source_ip=f'10.0.0.{i}', destination_ip='1.1.1.1',
                          detection_tool='WAF', short_description='d', attack_type=f'type{i}',
                          country='RU' if i % 2 else 'CN', organization_id=org.id))
    await db.commit()
    params = {'start': '2026-12-01', 'end': '2026-12-31'}

    attacks = (await auth_client.get('/api/analytics/attack-types', params=params)).json()
    assert len(attacks['labels']) == 11 and attacks['labels'][-1] == 'Прочие'
    assert attacks['data'][0] == 12 and attacks['data'][-1] == 2 + 1
    assert attacks['total'] == sum(range(1, 13))

    countries = (await auth_client.get('/api/analytics/countries', params={**params, 'department': org.id})).json()
    assert set(countries['labels']) == {'RU', 'CN'}

    ips = (await auth_client.get('/api/analytics/ip-counts', params=params)).json()
    assert ips['total'] == 12 and len(ips['items']) == 10

    assert (await auth_client.get('/api/analytics/risk-assessments', params={'start': 'bad'})).status_code == 400

    stat = (await auth_client.get('/api/analytics/stat-report', params=params)).json()
    assert stat['users'][0]['username'] is None

    xlsx = await auth_client.get('/api/analytics/stat-report/xlsx', params=params)
    assert xlsx.status_code == 200 and xlsx.content.startswith(b'PK')


async def test_monthly(auth_client, db, org):
    await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id})
    params = {'org_id': org.id, 'start': '2026-12-01', 'end': '2026-12-31'}
    rows = (await auth_client.get('/api/monthly', params=params)).json()
    assert rows[0]['priority'] == 'Высокая'

    result = (await auth_client.post('/api/monthly/priorities', json={
        'updates': [{'report_id': rows[0]['report_id'], 'risk_assessment': 'Низкая'}],
    })).json()
    assert result['updated'] == 1
    assert (await auth_client.get('/api/monthly', params=params)).json()[0]['priority'] == 'Низкая'

    docx = await auth_client.get('/api/monthly/export', params=params)
    assert docx.status_code == 200 and docx.content.startswith(b'PK')


async def test_directories(auth_client):
    created = await auth_client.post('/api/organizations', json={'name_en': 'GTS', 'name_ru': 'ГТС'})
    assert created.status_code == 201
    assert (await auth_client.post('/api/organizations', json={'name_en': 'GTS', 'name_ru': 'ГТС'})).status_code == 400

    pattern = (await auth_client.post('/api/patterns', json={'name': 'SQLi', 'detection_tool': 'WAF'})).json()
    assert pattern['risk_assessment'] == 'Низкая'
    assert (await auth_client.delete(f"/api/patterns/{pattern['id']}")).status_code == 204
    assert (await auth_client.get('/api/patterns')).json() == []


async def test_user_create_event(client):
    body = {'username': 'new', 'password': 'x', 'is_staff': False}
    response = await client.post('/api/events/user-create', json=body)
    assert response.status_code == 200
    assert (await client.post('/api/events/user-create',
                       json={'username': 'new', 'password': 'x', 'is_staff': False})).status_code == 400
