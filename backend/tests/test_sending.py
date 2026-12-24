"""Инцидент напрямую (без автоотправки) и отправка отчёта во внешние сервисы кнопкой."""
import json
from types import SimpleNamespace

import httpx
import pytest

from app.config import settings

GOV_URL = 'https://base.example.test'
CERT_URL = 'https://cert.example.test'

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


@pytest.fixture
def services(monkeypatch):
    """Подменяет оба сервиса; state.calls — [(host, path)] всех запросов к ним."""
    for name, value in {
        'database_gov_api_url': GOV_URL, 'database_gov_username': 'u', 'database_gov_password': 'p',
        'cert_gov_api_url': CERT_URL, 'cert_gov_username': 'u', 'cert_gov_password': 'p',
    }.items():
        monkeypatch.setattr(settings, name, value)

    state = SimpleNamespace(calls=[], bodies={}, fail_cert=False)

    def handle(request: httpx.Request):
        path = request.url.path
        state.calls.append((request.url.host, path))
        if request.headers.get('content-type') == 'application/json':
            state.bodies.setdefault(path, []).append(json.loads(request.content))
        if path == '/api/token/pair':
            return httpx.Response(200, json={'access': 'jwt'})
        if path == '/api/router/report-create':
            return httpx.Response(500, text='boom') if state.fail_cert else httpx.Response(201, json={})
        if path == '/api/cti/ioc-options':
            return httpx.Response(200, json={
                'ioc_types': [{'name': 'IPv4', 'value_format': 'ipv4'}, {'name': 'domain', 'value_format': 'domain'}],
                'threat_types': [{'name': 'zgrab', 'description': 'Сканер'}],
                'severities': [{'value': 'low', 'label': 'Низкая'}, {'value': 'high', 'label': 'Высокая'}],
            })
        if path.startswith('/api/cti/'):
            return httpx.Response(201, json={})
        return httpx.Response(404)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    return state


def sent_paths(state):
    return [path for _host, path in state.calls if path != '/api/token/pair']


INCIDENT = {
    'detection_date': '2026/12/11 08:44:25',
    'source_ip': '10.0.0.1',
    'destination_ip': '192.168.1.10',
    'destination_port': 443,
    'detection_tool': 'IPS',
    'attack_type': 'Path traversal',
}


async def create_incident(client, **fields):
    response = await client.post('/api/incidents', json={**INCIDENT, **fields})
    assert response.status_code == 201, response.text
    return response.json()


async def add_report(client, incident, **fields):
    """Отчёт к инциденту из его карточки: без автоотправки."""
    response = await client.post('/api/reports', json={
        **REPORT, 'organization_id': incident['organization']['id'], 'incident_id': incident['id'],
        'auto_send': False, **fields})
    assert response.status_code == 201, response.text
    return response.json()


async def test_direct_incident_has_only_key_fields(auth_client, org, services):
    created = await create_incident(auth_client, organization_id=org.id, tags=['tlp:amber'], severity='Высокая',
                                    attributes=[{'type': 'vulnerability', 'value': 'cve 2021 41773'},
                                                {'type': 'payload', 'value': 'GET /x', 'comment': 'из лога'},
                                                {'type': 'ip-src', 'value': '::ffff:10.0.0.1'}])
    incident = created['incident']
    assert incident['reports_count'] == 0 and incident['severity'] == 'Высокая'
    assert incident['title'] == 'Path traversal: 10.0.0.1 → 192.168.1.10:443'
    assert [t['name'] for t in incident['tags']] == ['tlp:amber']
    assert created['notices'] == [{'level': 'success', 'text': f"Инцидент #{incident['id']} создан"}]
    # IP стали атрибутами (порт, тип атаки и средство — только колонки), повтор ip-src не добавлен
    assert [(a['type'], a['value'], a['report_id']) for a in created['attributes']] == [
        ('ip-src', '10.0.0.1', None), ('ip-dst', '192.168.1.10', None),
        ('vulnerability', 'CVE-2021-41773', None), ('payload', 'GET /x', None)]
    assert services.calls == []

    detail = (await auth_client.get(f"/api/incidents/{incident['id']}")).json()
    assert detail['reports'] == []

    # те же ключевые поля — всё равно новый инцидент (без группировки), и он коррелирует с первым по IP
    second = await create_incident(auth_client, organization_id=org.id, title='Свой заголовок')
    assert second['incident']['id'] != incident['id'] and second['incident']['title'] == 'Свой заголовок'
    assert [c['incident']['id'] for c in second['correlations']] == [incident['id']]


async def test_report_added_to_incident_is_not_sent(auth_client, org, services):
    incident = (await create_incident(auth_client, organization_id=org.id))['incident']
    body = await add_report(auth_client, incident, attributes=[
        *REPORT['attributes'], {'type': 'payload', 'value': 'GET /cgi-bin/.%2e/etc/passwd'}])
    report = body['report']
    assert body['incident']['id'] == incident['id'] and body['incident']['reports_count'] == 1
    assert report['auto_send'] is False and report['database_gov_sent_at'] is None
    assert body['notices'][0] == {'level': 'success', 'text': 'Отчёт сохранён'}
    # скачивание PDF не отправляет отчёт в CERT
    pdf = await auth_client.get(f"/api/reports/{report['id']}/pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b'%PDF')
    assert services.calls == []
    # атрибуты отчёта добавились к инциденту
    detail = (await auth_client.get(f"/api/incidents/{incident['id']}")).json()
    assert {a['type'] for a in detail['attributes'] if a['report_id'] == report['id']} >= {
        'vulnerability', 'country', 'payload'}


async def test_direct_incident_validation(auth_client, org):
    response = await auth_client.post('/api/incidents', json={**INCIDENT, 'organization_id': 999})
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'organization_id']
    missing = await auth_client.post('/api/incidents', json={'organization_id': org.id})
    assert missing.status_code == 422
    bad = await auth_client.post('/api/incidents', json={
        **INCIDENT, 'organization_id': org.id,
        'attributes': [{'type': 'url', 'value': 'http://x'}, {'type': 'vulnerability', 'value': 'nope'}]})
    assert bad.status_code == 422
    assert bad.json()['detail'][0]['loc'] == ['body', 'attributes', 1, 'value']
    assert (await auth_client.get('/api/incidents')).json()['total'] == 0  # ничего не сохранено


async def test_send_by_button(auth_client, org, services):
    incident = (await create_incident(auth_client, organization_id=org.id))['incident']
    report = (await add_report(auth_client, incident))['report']

    gov = await auth_client.post(f"/api/reports/{report['id']}/send/database-gov")
    assert gov.status_code == 200, gov.text
    body = gov.json()
    assert sorted(sent_paths(services)) == ['/api/cti/black-list-ip', '/api/cti/threat-list']
    assert {n['level'] for n in body['notices']} == {'success'}
    assert body['report']['database_gov_sent_at'] is not None
    assert body['report']['cert_gov_sent_at'] is None

    services.calls.clear()
    cert = (await auth_client.post(f"/api/reports/{report['id']}/send/cert-gov")).json()
    assert sent_paths(services) == ['/api/router/report-create']
    assert cert['notices'] == [{'level': 'success', 'text': 'CERT: отчёт отправлен'}]
    assert cert['report']['cert_gov_sent_at'] is not None

    # ошибка сервиса: время прошлой успешной отправки не меняется
    services.fail_cert = True
    failed = (await auth_client.post(f"/api/reports/{report['id']}/send/cert-gov")).json()
    assert failed['notices'][0]['level'] == 'error'
    assert failed['report']['cert_gov_sent_at'] == cert['report']['cert_gov_sent_at']

    assert (await auth_client.post('/api/reports/999/send/cert-gov')).status_code == 404


async def test_send_by_button_not_configured(auth_client, org):
    incident = (await create_incident(auth_client, organization_id=org.id))['incident']
    report = (await add_report(auth_client, incident))['report']
    for path, text in (('database-gov', 'DATABASE_GOV_API_URL'), ('cert-gov', 'CERT_GOV_API_URL')):
        body = (await auth_client.post(f"/api/reports/{report['id']}/send/{path}")).json()
        [notice] = body['notices']
        assert notice['level'] == 'error' and text in notice['text']


async def test_regular_report_still_sent_automatically(auth_client, org, services):
    response = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id})
    assert response.status_code == 201
    report = response.json()['report']
    assert report['auto_send'] is True
    assert sorted(sent_paths(services)) == ['/api/cti/black-list-ip', '/api/cti/threat-list']
    assert report['database_gov_sent_at'] is not None

    # PDF -> фоновая отправка в CERT, время отправки сохраняется
    services.calls.clear()
    await auth_client.get(f"/api/reports/{report['id']}/pdf")
    assert sent_paths(services) == ['/api/router/report-create']
    stored = (await auth_client.get(f"/api/reports/{report['id']}")).json()
    assert stored['cert_gov_sent_at'] is not None


async def test_report_can_always_be_made_from_incident(auth_client, db, org, services):
    """Все поля отчёта, кроме ключевых, — необязательные атрибуты: отчёт собирается из любого инцидента."""
    incident = await create_incident(auth_client, organization_id=org.id, attributes=[
        {'type': 'comment', 'value': 'Сканирование\n\nРеагирование на инцидент:\n1) Блок'},
        {'type': 'data', 'value': 'sid=1'}])
    # только ключевые поля инцидента, без комментария и атрибутов
    keys = {k: INCIDENT[k] for k in ('detection_date', 'source_ip', 'destination_ip', 'detection_tool')}
    response = await auth_client.post('/api/reports', json={
        **keys, 'organization_id': org.id, 'incident_id': incident['incident']['id'], 'auto_send': False})
    assert response.status_code == 201, response.text
    assert response.json()['report']['attributes'] == []

    # организацию инцидента удалили — отчёт к нему всё равно можно сделать
    await auth_client.delete(f'/api/organizations/{org.id}')
    other = await auth_client.post('/api/organizations', json={'name_en': 'GTS', 'name_ru': 'ГТС'})
    response = await auth_client.post('/api/reports', json={
        **keys, 'organization_id': other.json()['id'], 'incident_id': incident['incident']['id'],
        'auto_send': False, 'attributes': [{'type': 'comment', 'value': 'Сканирование'}]})
    assert response.status_code == 201, response.text
    assert [a['label'] for a in response.json()['report']['attributes']] == ['Комментарий']


async def test_send_by_button_takes_abuseipdb_from_incident(auth_client, org, services):
    """Проверку AbuseIPDB добавили в карточке инцидента после отчёта — её данные уходят в black-list-ip."""
    incident = (await create_incident(auth_client, organization_id=org.id))['incident']
    report = (await add_report(auth_client, incident))['report']
    for type_, value in (('abuse-score', '87'), ('abuse-reports', '12 жалоб от 5 источников за 90 дн.')):
        response = await auth_client.post(f"/api/incidents/{incident['id']}/attributes",
                                          json={'type': type_, 'value': value})
        assert response.status_code in (200, 201), response.text

    await auth_client.post(f"/api/reports/{report['id']}/send/database-gov")
    [body] = services.bodies['/api/cti/black-list-ip']
    assert (body['country_source'], body['abuse_confidence'], body['abuse_reports']) == ('RU', 87, 12)


async def test_threat_list_entry(auth_client, services):
    entry = {'cve': ' cve 2021 41773 ', 'product': 'Apache HTTP Server', 'cvss': '7.5', 'exploitation': '',
             'description': ' Обход пути ', 'response_measures': 'Обновить'}
    response = await auth_client.post('/api/database-gov/threat-list', json=entry)
    assert response.status_code == 200, response.text
    assert response.json()['notices'][0]['level'] == 'success'
    # CVE нормализован, CVSS — числом, пустая эксплуатация не передаётся
    assert services.bodies['/api/cti/threat-list'] == [{
        'cve': 'CVE-2021-41773', 'product': 'Apache HTTP Server', 'cvss': 7.5,
        'description': 'Обход пути', 'response_measures': 'Обновить'}]


@pytest.mark.parametrize('changes', [
    {'description': '  '}, {'cvss': 11}, {'cvss': 7.55}, {'cve': 'CVE-2021-1 CVE-2021-2'}, {'response_measures': None},
])
async def test_threat_list_entry_validation(auth_client, services, changes):
    entry = {'cve': 'CVE-2021-41773', 'description': 'Обход пути', 'response_measures': 'Обновить', **changes}
    assert (await auth_client.post('/api/database-gov/threat-list', json=entry)).status_code == 422
    assert services.calls == []


async def test_threat_list_entry_not_configured(auth_client):
    body = (await auth_client.post('/api/database-gov/threat-list',
                                   json={'description': 'a', 'response_measures': 'b'})).json()
    assert body['notices'][0]['level'] == 'error' and 'DATABASE_GOV_API_URL' in body['notices'][0]['text']


async def test_ioc_options(auth_client, services):
    response = await auth_client.get('/api/database-gov/ioc-options')
    assert response.status_code == 200, response.text
    body = response.json()
    assert [t['name'] for t in body['ioc_types']] == ['IPv4', 'domain']
    assert body['threat_types'] == [{'name': 'zgrab', 'description': 'Сканер'}]


async def test_ioc_options_not_configured(auth_client):
    assert (await auth_client.get('/api/database-gov/ioc-options')).status_code == 503


async def test_ioc_entry(auth_client, services):
    response = await auth_client.post('/api/database-gov/ioc', json={
        'ioc_type': 'IPv4', 'value': ' 10.0.0.1 ', 'threat_type': '', 'severity': 'high', 'source': 'SOC',
        'comment': 'Path traversal', 'first_seen': '2026/12/11 02:44:25', 'last_seen': '2026-12-11T03:00:00Z'})
    assert response.status_code == 200, response.text
    assert response.json()['notices'][0]['level'] == 'success'
    # даты (в тестах TIME_ZONE=UTC) — по Бишкеку без пояса; пустой тип угрозы не передаётся
    assert services.bodies['/api/cti/ioc-list'] == [{
        'ioc_type': 'IPv4', 'value': '10.0.0.1', 'severity': 'high', 'source': 'SOC', 'comment': 'Path traversal',
        'first_seen': '2026-12-11T08:44:25', 'last_seen': '2026-12-11T09:00:00'}]


@pytest.mark.parametrize('changes', [
    {'severity': 'Высокая'}, {'value': '  '}, {'first_seen': 'вчера'},
    {'first_seen': '2026/12/11 10:00:00', 'last_seen': '2026/12/11 09:00:00'},
])
async def test_ioc_entry_validation(auth_client, services, changes):
    entry = {'ioc_type': 'IPv4', 'value': '10.0.0.1', 'severity': 'high', **changes}
    assert (await auth_client.post('/api/database-gov/ioc', json=entry)).status_code == 422
    assert services.calls == []
