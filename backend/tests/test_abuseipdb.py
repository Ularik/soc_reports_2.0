"""Проверка source IP в AbuseIPDB (GET /api/ip-check/abuseipdb)."""
from types import SimpleNamespace

import httpx
import pytest

from app.config import settings

API_URL = 'https://abuseipdb.example.test/api/v2'

DATA = {
    'ipAddress': '185.220.101.1',
    'isPublic': True,
    'isWhitelisted': False,
    'abuseConfidenceScore': 100,
    'countryCode': 'DE',
    'countryName': 'Germany',
    'usageType': 'Reserved',
    'isp': 'Example ISP',
    'domain': 'example.org',
    'hostnames': ['tor-exit.example.org'],
    'isTor': True,
    'totalReports': 1234,
    'numDistinctUsers': 321,
    'lastReportedAt': '2026-12-15T10:00:00+00:00',
    # verbose: жалобы с номерами категорий (99 — неизвестная, повтор в одной жалобе считается один раз)
    'reports': [
        {'categories': [18, 22]},
        {'categories': [14, 18, 18]},
        {'categories': [22, 99]},
        {'categories': [18]},
        {'categories': None},
    ],
}


@pytest.fixture
def abuseipdb(monkeypatch):
    """Подменённый AbuseIPDB: state.status — код ответа, state.requests — полученные запросы."""
    monkeypatch.setattr(settings, 'abuseipdb_api_key', 'abuse-key')
    monkeypatch.setattr(settings, 'abuseipdb_api_url', API_URL + '/')
    state = SimpleNamespace(status=200, requests=[])

    def handle(request: httpx.Request):
        state.requests.append(request)
        if request.headers.get('Key') != 'abuse-key':
            return httpx.Response(401, json={'errors': [{'detail': 'Authentication failed', 'status': 401}]})
        if state.status != 200:
            return httpx.Response(state.status, json={'errors': [{'detail': 'Daily rate limit exceeded',
                                                                  'status': state.status}]})
        return httpx.Response(200, json={'data': {**DATA, 'ipAddress': request.url.params['ipAddress']}})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(httpx, 'AsyncClient', lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    return state


async def test_check_ip(auth_client, abuseipdb):
    response = await auth_client.get('/api/ip-check/abuseipdb', params={'ip': ' 185.220.101.1 '})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['ip'] == '185.220.101.1'
    assert body['abuse_confidence_score'] == 100
    assert body['total_reports'] == 1234
    assert body['country_code'] == 'DE'
    assert body['is_tor'] is True
    assert body['hostnames'] == ['tor-exit.example.org']
    assert body['url'] == 'https://www.abuseipdb.com/check/185.220.101.1'
    # результат отдельными атрибутами; время последней жалобы — в TIME_ZONE (в тестах UTC)
    assert [(a['type'], a['value']) for a in body['attributes']] == [
        ('abuse-score', '100'), ('abuse-reports', '1234 жалоб от 321 источников за 90 дн.'), ('country', 'DE'),
        ('isp', 'Example ISP'), ('isp-domain', 'example.org'), ('usage-type', 'Reserved'),
        ('hostname', 'tor-exit.example.org'), ('link', 'https://www.abuseipdb.com/check/185.220.101.1')]
    assert body['category_tags'] == [
        {'tag': 'abuseipdb:brute-force', 'count': 3}, {'tag': 'abuseipdb:ssh', 'count': 2},
        {'tag': 'abuseipdb:port-scan', 'count': 1}]
    comments = {a['type']: a['comment'] for a in body['attributes']}
    assert comments['abuse-score'] == 'AbuseIPDB, 185.220.101.1: Tor'
    assert comments['abuse-reports'] == 'AbuseIPDB, 185.220.101.1, последняя: 2026/12/15 10:00'

    [request] = abuseipdb.requests
    assert request.url.path == '/api/v2/check'
    assert request.url.params['ipAddress'] == '185.220.101.1'
    assert request.url.params['maxAgeInDays'] == '90'


async def test_private_ip_is_not_sent(auth_client, abuseipdb):
    for ip in ('10.0.0.1', '192.168.1.10', '127.0.0.1', '::1'):
        response = await auth_client.get('/api/ip-check/abuseipdb', params={'ip': ip})
        assert response.status_code == 400, ip
    assert abuseipdb.requests == []


async def test_invalid_ip(auth_client, abuseipdb):
    response = await auth_client.get('/api/ip-check/abuseipdb', params={'ip': 'not-an-ip'})
    assert response.status_code == 400
    assert response.json()['detail'] == 'Некорректный IP-адрес'


async def test_not_configured(auth_client, monkeypatch):
    monkeypatch.setattr(settings, 'abuseipdb_api_key', '')
    response = await auth_client.get('/api/ip-check/abuseipdb', params={'ip': '8.8.8.8'})
    assert response.status_code == 503
    assert 'ABUSEIPDB_API_KEY' in response.json()['detail']


async def test_rate_limit(auth_client, abuseipdb):
    abuseipdb.status = 429
    response = await auth_client.get('/api/ip-check/abuseipdb', params={'ip': '8.8.8.8'})
    assert response.status_code == 502
    assert 'лимит' in response.json()['detail']


async def test_bad_key(auth_client, abuseipdb, monkeypatch):
    monkeypatch.setattr(settings, 'abuseipdb_api_key', 'wrong')
    response = await auth_client.get('/api/ip-check/abuseipdb', params={'ip': '8.8.8.8'})
    assert response.status_code == 502
    assert 'ABUSEIPDB_API_KEY' in response.json()['detail']


async def test_requires_login(client, abuseipdb):
    response = await client.get('/api/ip-check/abuseipdb', params={'ip': '8.8.8.8'})
    assert response.status_code == 401
    assert abuseipdb.requests == []


async def test_incident_abuseipdb_attributes(auth_client, org, abuseipdb):
    """Кнопка «Проверить в AbuseIPDB» на странице инцидента: результат сохраняется атрибутами."""
    created = await auth_client.post('/api/incidents', json={
        'organization_id': org.id, 'detection_date': '2026/12/17 10:00:00', 'source_ip': '185.220.101.1',
        'destination_ip': '10.0.0.1', 'attack_type': 'Scan', 'detection_tool': 'WAF',
        'attributes': [{'type': 'country', 'value': 'NL'}, {'type': 'isp', 'value': 'Ручной ISP'}]})
    assert created.status_code == 201, created.text
    incident_id = created.json()['incident']['id']

    url = f'/api/incidents/{incident_id}/abuseipdb'
    first = await auth_client.post(url)
    assert first.status_code == 200, first.text
    second = await auth_client.post(url)  # повторная проверка заменяет прежние атрибуты, а не дублирует
    assert second.status_code == 200
    attributes = second.json()['attributes']
    pairs = {(a['type'], a['value']) for a in attributes}
    assert {('abuse-score', '100'), ('isp-domain', 'example.org'), ('hostname', 'tor-exit.example.org'),
            ('isp', 'Example ISP'), ('isp', 'Ручной ISP')} <= pairs
    assert [a['value'] for a in attributes if a['type'] == 'country'] == ['NL']  # страна уже была
    assert sum(a['type'] == 'abuse-score' for a in attributes) == 1
    assert next(a for a in attributes if a['type'] == 'isp-domain')['disable_correlation'] is True
    assert len(abuseipdb.requests) == 2

    abuseipdb.status = 429
    failed = await auth_client.post(url)
    assert failed.status_code == 502
    assert len((await auth_client.get(f'/api/incidents/{incident_id}')).json()['attributes']) == len(attributes)


def test_category_tags_match_migration():
    """Теги категорий из проверки совпадают с заведёнными миграцией 0016 — иначе подсказка создаст новые теги."""
    import importlib.util
    from pathlib import Path

    from app.services import abuseipdb as service

    path = Path(__file__).parents[1] / 'alembic' / 'versions' / '0016_abuseipdb_tags.py'
    spec = importlib.util.spec_from_file_location('migration_0016', path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.CATEGORIES == tuple(service.CATEGORIES[i] for i in range(1, 24))
    assert sorted(service.CATEGORIES) == list(range(1, 24))
