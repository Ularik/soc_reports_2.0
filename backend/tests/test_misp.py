"""Отправка инцидента в MISP и галочки корреляции отдельного инцидента."""
import json
from types import SimpleNamespace

import httpx
import pytest

from app.config import settings

MISP_URL = 'https://misp.example.test'

REPORT = {
    'detection_date': '2026/12/11 08:44:25',
    'source_ip': '10.0.0.1',
    'destination_ip': '192.168.1.10',
    'destination_port': 443,
    'detection_tool': 'IPS',
    'attributes': [{'type': 'country', 'value': 'RU'}, {'type': 'vulnerability', 'value': 'CVE-2021-41773'}],
    'risk_assessment': 'Высокая',
    'attack_type': 'Path traversal',
}


@pytest.fixture
def misp(monkeypatch):
    """Подменённый MISP: события хранятся в state.events по uuid."""
    monkeypatch.setattr(settings, 'misp_url', MISP_URL + '/')
    monkeypatch.setattr(settings, 'misp_api_key', 'misp-key')
    state = SimpleNamespace(events={}, calls=[], auth_ok=True)

    def handle(request: httpx.Request):
        state.calls.append((request.method, request.url.path))
        if request.headers.get('Authorization') != 'misp-key' or not state.auth_ok:
            return httpx.Response(403, json={'name': 'Authentication failed.', 'message': 'Authentication failed.'})
        parts = request.url.path.strip('/').split('/')
        if parts[:2] == ['events', 'view']:
            event = state.events.get(parts[2])
            return httpx.Response(200, json={'Event': event}) if event else \
                httpx.Response(404, json={'name': 'Invalid event', 'message': 'Invalid event'})
        if parts[:2] in (['events', 'add'], ['events', 'edit']):
            event = json.loads(request.content)['Event']
            stored = state.events.setdefault(event['uuid'], {'id': str(len(state.events) + 1), 'Attribute': {}})
            stored['info'] = event['info']
            stored['Tag'] = event['Tag']
            stored['threat_level_id'] = event['threat_level_id']
            for attr in event['Attribute']:  # атрибуты с тем же uuid перезаписываются
                stored['Attribute'][attr['uuid']] = attr
            return httpx.Response(200, json={'Event': {'id': stored['id'], 'uuid': event['uuid']}})
        return httpx.Response(404)

    real_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    return state


async def create_incident(client, **fields):
    """Инцидент с отчётом: ключевые поля, затем отчёт к нему (без автоотправки)."""
    report_fields = {**REPORT, **fields}
    keys = ('organization_id', 'detection_date', 'source_ip', 'destination_ip', 'destination_port',
            'detection_tool', 'attack_type', 'tags')
    response = await client.post('/api/incidents', json={k: report_fields[k] for k in keys if k in report_fields})
    assert response.status_code == 201, response.text
    incident = response.json()['incident']
    report = await client.post('/api/reports', json={**report_fields, 'incident_id': incident['id'], 'auto_send': False,
                                                     'tags': []})
    assert report.status_code == 201, report.text
    return incident


def attributes(state):
    [event] = state.events.values()
    return {a['type']: a for a in event['Attribute'].values()}


async def test_send_incident_to_misp(auth_client, org, misp):
    incident = await create_incident(auth_client, organization_id=org.id, tags=['tlp:amber'],
                                     attributes=[{'type': 'data', 'value': 'sid=2034125'},
                                         *REPORT['attributes'],
                                         {'type': 'payload', 'value': 'GET /cgi-bin/.%2e/.%2e/etc/passwd'}])
    assert misp.calls == []  # при создании ничего не уходит

    first = await auth_client.post(f"/api/incidents/{incident['id']}/send/misp")
    assert first.status_code == 200, first.text
    body = first.json()
    assert body['notices'] == [{'level': 'success', 'text': 'MISP: событие #1 создано'}]
    assert body['incident']['misp_sent_at'] is not None
    assert ('POST', '/events/add') in misp.calls

    [event] = misp.events.values()
    assert event['info'] == incident['title'] and event['threat_level_id'] == '1'
    # тип атаки — тегом события (атрибутом его нет)
    assert event['Tag'] == [{'name': 'tlp:amber'}, {'name': 'attack-type:path traversal'}]
    assert 'Path traversal' not in {a['value'] for a in event['Attribute'].values()}
    attrs = attributes(misp)
    assert attrs['ip-src']['value'] == '10.0.0.1' and attrs['ip-src']['to_ids'] is True
    assert attrs['ip-dst']['value'] == '192.168.1.10'
    # порт — только колонка инцидента, атрибутом в MISP не уходит (миграция 0014)
    assert 'port' not in attrs
    assert attrs['vulnerability']['value'] == 'CVE-2021-41773'
    # payload — отдельный атрибут; Data и комментарий в MISP не уходят (MISP_EXCLUDED_TYPES)
    assert attrs['pattern-in-traffic']['value'] == 'GET /cgi-bin/.%2e/.%2e/etc/passwd'
    assert attrs['pattern-in-traffic']['to_ids'] is False
    assert 'sid=2034125' not in {a['value'] for a in misp.events[incident['uuid']]['Attribute'].values()}
    # общие настройки по умолчанию: IP, CVE и payload коррелируют
    assert attrs['ip-src']['disable_correlation'] is False
    assert attrs['vulnerability']['disable_correlation'] is False
    assert attrs['pattern-in-traffic']['disable_correlation'] is False

    # uuid атрибутов в MISP — uuid атрибутов инцидента
    detail = (await auth_client.get(f"/api/incidents/{incident['id']}")).json()
    sent = {a['uuid'] for a in detail['attributes'] if a['type'] not in ('data', 'comment')}
    assert sent == set(misp.events[incident['uuid']]['Attribute'])

    # выключили корреляцию CVE и добавили URL -> повторная отправка обновляет то же событие
    cve = next(a for a in detail['attributes'] if a['type'] == 'vulnerability')
    await auth_client.patch(f"/api/incidents/{incident['id']}/attributes/{cve['id']}",
                            json={'disable_correlation': True})
    await auth_client.post(f"/api/incidents/{incident['id']}/attributes",
                           json={'type': 'url', 'value': 'http://evil.example/x', 'comment': 'C2'})
    misp.calls.clear()
    second = (await auth_client.post(f"/api/incidents/{incident['id']}/send/misp")).json()
    assert second['notices'] == [{'level': 'success', 'text': 'MISP: событие #1 обновлено'}]
    assert ('POST', f"/events/edit/{incident['uuid']}") in misp.calls
    assert len(misp.events) == 1
    attrs = attributes(misp)
    # IP источника и назначения, страна, CVE, payload + URL (Data не уходит): обновлены по uuid, без дублей
    assert len(misp.events[incident['uuid']]['Attribute']) == 6
    assert attrs['vulnerability']['disable_correlation'] is True
    assert attrs['url']['value'] == 'http://evil.example/x' and attrs['url']['comment'] == 'C2'


async def test_misp_errors(auth_client, org, misp, monkeypatch):
    incident = await create_incident(auth_client, organization_id=org.id)
    misp.auth_ok = False
    body = (await auth_client.post(f"/api/incidents/{incident['id']}/send/misp")).json()
    [notice] = body['notices']
    assert notice['level'] == 'error' and 'MISP_API_KEY' in notice['text']
    assert body['incident']['misp_sent_at'] is None

    monkeypatch.setattr(settings, 'misp_url', '')
    [notice] = (await auth_client.post(f"/api/incidents/{incident['id']}/send/misp")).json()['notices']
    assert notice['level'] == 'error' and 'не настроена' in notice['text']
    assert (await auth_client.post('/api/incidents/999/send/misp')).status_code == 404


async def test_incident_attributes(auth_client, org):
    incident = await create_incident(auth_client, organization_id=org.id, attributes=[
        *REPORT['attributes'], {'type': 'hostname', 'value': '10.9.9.9'}])
    url = f"/api/incidents/{incident['id']}/attributes"
    detail = (await auth_client.get(f"/api/incidents/{incident['id']}")).json()
    by_type = {a['type']: a for a in detail['attributes']}
    # атрибуты из отчёта: хост-IP стал IP назначения
    assert {a['value'] for a in detail['attributes'] if a['type'] == 'ip-dst'} == {'192.168.1.10', '10.9.9.9'}
    assert 'hostname' not in by_type and 'port' not in by_type
    assert by_type['vulnerability']['value'] == 'CVE-2021-41773'
    # IP из ключевых полей — атрибуты самого инцидента, остальное — из отчёта
    assert by_type['ip-src']['report_id'] is None
    assert by_type['vulnerability']['report_id'] == detail['reports'][0]['id']
    assert by_type['ip-src']['label'] == 'IP источника'

    # ручное добавление: нормализация по типу, флаги по умолчанию типа
    added = await auth_client.post(url, json={'type': 'domain', 'value': 'Evil.Example.KG'})
    assert added.status_code == 201, added.text
    sha = next(a for a in added.json()['attributes'] if a['type'] == 'domain')
    assert sha['value'] == 'evil.example.kg' and sha['to_ids'] is False and sha['report_id'] is None

    # повтор того же значения (в другом регистре) — 409; неверное значение — 422
    assert (await auth_client.post(url, json={'type': 'domain', 'value': 'EVIL.example.kg'})).status_code == 409
    bad = await auth_client.post(url, json={'type': 'vulnerability', 'value': 'not-a-cve'})
    assert bad.status_code == 422 and bad.json()['detail'][0]['loc'] == ['body', 'value']
    assert (await auth_client.post(url, json={'type': 'nope', 'value': 'x'})).status_code == 422
    bad_ip = await auth_client.post(url, json={'type': 'ip-src', 'value': 'not-an-ip'})
    assert bad_ip.status_code == 422 and bad_ip.json()['detail'][0]['loc'] == ['body', 'value']
    assert (await auth_client.post(url, json={'type': 'port', 'value': '443'})).status_code == 422

    # изменение и удаление
    patched = await auth_client.patch(f"{url}/{sha['id']}", json={'comment': 'C2', 'to_ids': True})
    sha = next(a for a in patched.json()['attributes'] if a['id'] == sha['id'])
    assert sha['comment'] == 'C2' and sha['to_ids'] is True
    deleted = await auth_client.delete(f"{url}/{sha['id']}")
    assert all(a['id'] != sha['id'] for a in deleted.json()['attributes'])
    assert (await auth_client.delete(f"{url}/{sha['id']}")).status_code == 404
    assert (await auth_client.post('/api/incidents/999/attributes',
                                   json={'type': 'url', 'value': 'x'})).status_code == 404
