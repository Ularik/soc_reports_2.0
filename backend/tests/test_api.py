from datetime import datetime, timezone

from app.models import Report, ReportAttribute

REPORT = {
    'detection_date': '2026/12/11 08:44:25',
    'source_ip': '10.0.0.1',
    'destination_ip': '192.168.1.10',
    'detection_tool': 'IPS',
    'attributes': [{'type': 'country', 'value': 'RU'}, {'type': 'vulnerability', 'value': 'CVE-2021-41773'},
                   {'type': 'comment', 'value': 'Попытка эксплуатации\n\n1) Заблокировать IP'}],
    'risk_assessment': 'Высокая',
    'attack_type': 'Path traversal',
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


async def test_create_report(auth_client, db, org):
    body = {**REPORT, 'organization_id': org.id}
    response = await auth_client.post('/api/reports', json=body)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body['notices'][0] == {'level': 'success', 'text': 'Отчет отправлен'}
    report = body['report']
    assert report['detection_date'] == '2026-12-11T08:44:25Z'
    assert report['user']['username'] == 'analyst'
    assert report['organization']['name_en'] == 'FIN'

    again = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id})
    assert again.status_code == 201

    pdf = await auth_client.get(f"/api/reports/{report['id']}/pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b'%PDF')
    assert 'FIN_10.0.0.1.pdf' in pdf.headers['content-disposition']

    listing = (await auth_client.get('/api/reports', params={'start': '2026-12-11', 'end': '2026-12-11'})).json()
    assert listing['total'] == 2
    empty = await auth_client.get('/api/reports', params={'start': '2026-12-12', 'end': '2026-12-13'})
    assert empty.json()['total'] == 0


async def test_create_report_validation(auth_client, org):
    response = await auth_client.post('/api/reports', json={
        **REPORT, 'organization_id': org.id, 'detection_date': '11.12.2026', 'source_ip': '999.1.1.1',
    })
    assert response.status_code == 422
    fields = {err['loc'][-1] for err in response.json()['detail']}
    assert {'detection_date', 'source_ip'} <= fields

    # организация обязательна
    response = await auth_client.post('/api/reports', json=REPORT)
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'organization_id']

    response = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': 999})
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'organization_id']


async def test_prefill_by_attack_type(auth_client, org):
    assert (await auth_client.get('/api/reports/prefill', params={'attack_type': 'Path traversal'})).json() is None

    first = {**REPORT, 'organization_id': org.id, 'tags': ['tlp:amber'],
             'attributes': [{'type': 'country', 'value': 'RU'}, {'type': 'vulnerability', 'value': 'CVE-2021-41773'},
                            {'type': 'payload', 'value': 'GET /cgi-bin/.%2e/'}, {'type': 'hostname', 'value': 'a.kg'},
                            {'type': 'data', 'value': 'HTTP/80'}, {'type': 'comment', 'value': 'Описание'}]}
    report = (await auth_client.post('/api/reports', json=first)).json()['report']

    # регистр типа угрозы не важен
    data = (await auth_client.get('/api/reports/prefill', params={'attack_type': ' path traversal '})).json()
    assert data['source'] == 'report' and data['id'] == report['id']
    assert data['risk_assessment'] == 'Высокая' and data['detection_tool'] == 'IPS'
    assert data['tags'] == ['tlp:amber']
    # переносятся только атрибуты, описывающие атаку (с комментарием и Data): без страны и хоста
    assert [(a['type'], a['value']) for a in data['attributes']] == [
        ('vulnerability', 'CVE-2021-41773'), ('payload', 'GET /cgi-bin/.%2e/'), ('data', 'HTTP/80'),
        ('comment', 'Описание')]

    # инцидент, созданный позже напрямую, — свежее отчёта
    incident = await auth_client.post('/api/incidents', json={
        'organization_id': org.id, 'detection_date': '2026/12/12 10:00:00', 'source_ip': '10.0.0.9',
        'destination_ip': '192.168.1.10', 'attack_type': 'Path traversal', 'detection_tool': 'WAF',
        'severity': 'Критическая', 'attributes': [{'type': 'url', 'value': 'http://a.kg/x'}]})
    assert incident.status_code == 201, incident.text
    data = (await auth_client.get('/api/reports/prefill', params={'attack_type': 'Path traversal'})).json()
    assert data['source'] == 'incident' and data['id'] == incident.json()['incident']['id']
    assert data['detection_tool'] == 'WAF' and data['risk_assessment'] == 'Критическая'
    assert [a['type'] for a in data['attributes']] == ['url']

    assert (await auth_client.get('/api/reports/attack-types')).json() == ['Path traversal']


async def test_same_ip_today(auth_client, org):
    await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id})
    data = (await auth_client.get('/api/reports/same-ip-today', params={'ip': '10.0.0.1'})).json()
    assert len(data['reports']) == 1
    assert (await auth_client.get('/api/reports/same-ip-today', params={'ip': 'x'})).status_code == 400


async def test_analytics(auth_client, db, org):
    day = datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    for i in range(12):
        for _ in range(12 - i):
            country = 'RU' if i % 2 else 'CN'
            db.add(Report(detection_date=day, source_ip=f'10.0.0.{i}', destination_ip='1.1.1.1',
                          detection_tool='WAF', attack_type=f'type{i}',
                          organization_id=org.id, attributes=[
                              ReportAttribute(type='country', value=country, value_normalized=country.lower())]))
    # отчёт без страны — в графике стран отдельным значением null
    db.add(Report(detection_date=day, source_ip='10.0.0.0', destination_ip='1.1.1.1', detection_tool='WAF',
                  attack_type='type0', organization_id=org.id))
    await db.commit()
    params = {'start': '2026-12-01', 'end': '2026-12-31'}

    attacks = (await auth_client.get('/api/analytics/attack-types', params=params)).json()
    assert len(attacks['labels']) == 11 and attacks['labels'][-1] == 'Прочие'
    assert attacks['data'][0] == 12 + 1 and attacks['data'][-1] == 2 + 1
    assert attacks['total'] == sum(range(1, 13)) + 1

    countries = (await auth_client.get('/api/analytics/countries', params={**params, 'department': org.id})).json()
    by_country = dict(zip(countries['labels'], countries['data'], strict=True))
    assert by_country == {'CN': 12 + 10 + 8 + 6 + 4 + 2, 'RU': 11 + 9 + 7 + 5 + 3 + 1, None: 1}

    ips = (await auth_client.get('/api/analytics/ip-counts', params=params)).json()
    assert ips['total'] == 12 and len(ips['items']) == 10
    assert ips['items'][0] == {'ip': '10.0.0.0', 'countries': [{'country': 'CN', 'count': 12}]}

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
    assert (await auth_client.get('/api/patterns')).status_code == 404  # справочник шаблонов удалён (0011)


async def test_user_create_event(client):
    body = {'username': 'new', 'password': 'x', 'is_staff': False}
    response = await client.post('/api/events/user-create', json=body)
    assert response.status_code == 200
    assert (await client.post('/api/events/user-create',
                       json={'username': 'new', 'password': 'x', 'is_staff': False})).status_code == 400
