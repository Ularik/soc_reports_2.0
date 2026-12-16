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
