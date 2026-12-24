"""Отправка отчёта в «Единую базу киберугроз» (DATABASE_GOV_API_URL) — с подменой HTTP-транспорта."""
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest

from app.config import settings
from app.models import Report, ReportAttribute
from app.services import database_gov
from app.services.database_gov import send_black_list_ip, send_report_cti, send_threat_entry

BASE_URL = 'https://base.example.test'
TOKEN = 'jwt-token'


def make_report(country='RU', cves=('CVE-2021-41773',), payloads=(), comment='Попытка эксплуатации',
                data='GET /cgi-bin/.%2e/.%2e/etc/passwd', **overrides):
    data_ = {
        'id': 1,
        'source_ip': '10.0.0.1',
        'detection_date': datetime(2026, 12, 11, 2, 44, 25, tzinfo=timezone.utc),
    }
    pairs = [('country', country)] if country else []
    pairs += [('vulnerability', cve) for cve in cves] + [('payload', payload) for payload in payloads]
    pairs += [(type_, value) for type_, value in (('data', data), ('comment', comment)) if value]
    attributes = [ReportAttribute(type=t, value=v, value_normalized=v.lower()) for t, v in pairs]
    return Report(**{**data_, **overrides}, attributes=attributes)


@pytest.fixture
def gov(monkeypatch):
    """Подменяет сервис: handlers[path] -> функция(request) -> Response. Все запросы пишутся в calls."""
    monkeypatch.setattr(settings, 'database_gov_api_url', BASE_URL + '/')
    monkeypatch.setattr(settings, 'database_gov_username', 'soc@example.test')
    monkeypatch.setattr(settings, 'database_gov_password', 'secret')
    # справочник стран кэшируется в модуле — у каждого теста свой
    monkeypatch.setattr(database_gov, '_country_codes', None)

    state = SimpleNamespace(calls=[], handlers={
        '/api/token/pair': lambda r: httpx.Response(200, json={'access': TOKEN, 'refresh': 'r'}),
        '/api/cti/countries': lambda r: httpx.Response(200, json=[
            {'code': 'RU', 'name': 'Россия'}, {'code': 'KG', 'name': 'Киргизия'}, {'code': 'ZZ', 'name': 'Неизвестна'},
        ]),
    })

    def handle(request: httpx.Request):
        state.calls.append(request)
        handler = state.handlers.get(request.url.path)
        return handler(request) if handler else httpx.Response(404, json={'detail': 'Not Found'})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(database_gov.httpx, 'AsyncClient',
                        lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    return state


def bodies(state, path):
    return [json.loads(r.content) for r in state.calls if r.url.path == path]


async def test_black_list_ip_created(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(201, json={})
    notices = await send_black_list_ip(make_report())

    assert [n.level for n in notices] == ['success']
    assert 'добавлен' in notices[0].text
    # сначала логин, затем запрос с токеном
    assert [r.url.path for r in gov.calls] == ['/api/token/pair', '/api/cti/black-list-ip']
    assert bodies(gov, '/api/token/pair') == [{'email': 'soc@example.test', 'password': 'secret'}]
    assert gov.calls[1].headers['Authorization'] == f'Bearer {TOKEN}'
    assert str(gov.calls[1].url) == f'{BASE_URL}/api/cti/black-list-ip'
    # дата — по Бишкеку (UTC+6), без пояса
    assert bodies(gov, '/api/cti/black-list-ip') == [{
        'ip_source': '10.0.0.1', 'country_source': 'RU', 'attack_date': '2026-12-11T08:44:25',
    }]


async def test_black_list_ip_updated(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(200, json={})
    notices = await send_black_list_ip(make_report())
    assert notices[0].level == 'success' and 'обновлена' in notices[0].text


async def test_black_list_ip_without_country_is_not_sent(gov):
    notices = await send_black_list_ip(make_report(country=None))
    assert notices[0].level == 'warning'
    assert gov.calls == []


async def test_disabled_when_url_empty(gov, monkeypatch):
    monkeypatch.setattr(settings, 'database_gov_api_url', '')
    assert await send_black_list_ip(make_report()) == []
    assert await send_report_cti(make_report()) == []
    assert gov.calls == []


@pytest.mark.parametrize(('response', 'expected'), [
    (httpx.Response(401, json={'detail': 'bad credentials'}), 'ошибка авторизации'),
    (httpx.Response(301, headers={'location': 'https://other/'}), 'исправьте DATABASE_GOV_API_URL'),
    (httpx.Response(500, text='boom'), 'HTTP 500'),
    (httpx.Response(200, json={'no_access': True}), "'access'"),
])
async def test_login_errors(gov, response, expected):
    gov.handlers['/api/token/pair'] = lambda r: response
    notices = await send_black_list_ip(make_report())
    assert notices[0].level == 'error'
    assert expected in notices[0].text
    assert [r.url.path for r in gov.calls] == ['/api/token/pair']


async def test_service_unavailable(gov):
    def fail(request):
        raise httpx.ConnectError('refused', request=request)

    gov.handlers['/api/token/pair'] = fail
    notices = await send_black_list_ip(make_report())
    assert notices[0].level == 'error' and 'сервис недоступен' in notices[0].text


async def test_validation_error_detail(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(
        422, json={'detail': [{'loc': ['body', 'ip_source'], 'msg': 'invalid ip'}]})
    notices = await send_black_list_ip(make_report())
    assert notices[0].text.endswith('HTTP 422: invalid ip')


async def test_report_cti_sends_each_cve(gov):
    created = {'CVE-2021-41773'}
    gov.handlers['/api/cti/threat-list'] = lambda r: httpx.Response(
        201 if json.loads(r.content)['cve'] in created else 200, json={})

    notices = await send_report_cti(make_report(cves=('CVE-2021-41773', 'CVE-2021-42013')))

    sent = bodies(gov, '/api/cti/threat-list')
    assert sorted(b['cve'] for b in sent) == ['CVE-2021-41773', 'CVE-2021-42013']
    assert sent[0] == {
        'cve': sent[0]['cve'],
        # описание и меры реагирования — комментарий отчёта
        'description': 'Попытка эксплуатации',
        'response_measures': 'Попытка эксплуатации',
    }
    assert all(r.headers['Authorization'] == f'Bearer {TOKEN}'
               for r in gov.calls if r.url.path == '/api/cti/threat-list')
    texts = [(n.level, n.text) for n in notices]
    assert ('success', 'База CVE: созданы записи: CVE-2021-41773') in texts
    assert ('success', 'База CVE: уже были в базе, записи обновлены: CVE-2021-42013') in texts


async def test_report_cti_partial_failure(gov):
    gov.handlers['/api/cti/threat-list'] = lambda r: (
        httpx.Response(500, text='boom') if json.loads(r.content)['cve'] == 'CVE-2021-42013'
        else httpx.Response(201, json={}))

    notices = await send_report_cti(make_report(cves=('CVE-2021-41773', 'CVE-2021-42013')))
    levels = {n.text: n.level for n in notices}
    assert levels['База CVE: созданы записи: CVE-2021-41773'] == 'success'
    assert any(level == 'error' and 'CVE-2021-42013' in text for text, level in levels.items())


async def test_report_cti_without_cve_or_required_fields(gov):
    assert await send_report_cti(make_report(cves=())) == []
    notices = await send_report_cti(make_report(comment=''))
    assert notices[0].level == 'warning'
    assert gov.calls == []


async def test_report_cti_does_not_send_payload(gov):
    """Поля signature в сервисе больше нет — payload в threat-list не уходит."""
    gov.handlers['/api/cti/threat-list'] = lambda r: httpx.Response(201, json={})
    await send_report_cti(make_report(payloads=('GET /a',)))
    [body] = bodies(gov, '/api/cti/threat-list')
    assert set(body) == {'cve', 'description', 'response_measures'}


def with_attributes(report, *pairs):
    report.attributes += [ReportAttribute(type=t, value=v, value_normalized=v.lower()) for t, v in pairs]
    return report


async def test_black_list_ip_sends_abuseipdb_data(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(201, json={})
    report = with_attributes(make_report(country='kg'),
                             ('abuse-score', '87'), ('abuse-reports', '12 жалоб от 5 источников за 90 дн.'))
    await send_black_list_ip(report)
    [body] = bodies(gov, '/api/cti/black-list-ip')
    assert body['country_source'] == 'KG'
    assert body['abuse_confidence'] == 87 and body['abuse_reports'] == 12
    # код страны не ищется в справочнике
    assert '/api/cti/countries' not in [r.url.path for r in gov.calls]


async def test_black_list_ip_without_abuseipdb_data(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(201, json={})
    await send_black_list_ip(make_report())
    [body] = bodies(gov, '/api/cti/black-list-ip')
    assert 'abuse_confidence' not in body and 'abuse_reports' not in body


async def test_black_list_ip_takes_missing_values_from_incident(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(201, json={})
    incident_attributes = [SimpleNamespace(type=t, value=v) for t, v in (
        ('country', 'DE'), ('abuse-score', '100'), ('abuse-reports', '3 жалоб от 1 источников за 90 дн.'))]
    # страна отчёта важнее страны инцидента; данных AbuseIPDB в отчёте нет — берутся из инцидента
    await send_black_list_ip(make_report(country='RU'), incident_attributes)
    [body] = bodies(gov, '/api/cti/black-list-ip')
    assert (body['country_source'], body['abuse_confidence'], body['abuse_reports']) == ('RU', 100, 3)


async def test_black_list_ip_country_name_to_code(gov):
    gov.handlers['/api/cti/black-list-ip'] = lambda r: httpx.Response(201, json={})
    await send_black_list_ip(make_report(country='  россия '))
    await send_black_list_ip(make_report(country='Киргизия'))
    assert [b['country_source'] for b in bodies(gov, '/api/cti/black-list-ip')] == ['RU', 'KG']
    # справочник загружен один раз
    assert [r.url.path for r in gov.calls].count('/api/cti/countries') == 1


async def test_black_list_ip_unknown_country_is_not_sent(gov):
    notices = await send_black_list_ip(make_report(country='Атлантида'))
    assert notices[0].level == 'warning' and 'Атлантида' in notices[0].text
    assert bodies(gov, '/api/cti/black-list-ip') == []


async def test_threat_entry(gov):
    gov.handlers['/api/cti/threat-list'] = lambda r: httpx.Response(201, json={})
    entry = {'cve': 'CVE-2021-41773', 'product': 'Apache HTTP Server 2.4.49', 'cvss': 7.5,
             'exploitation': 'Активно эксплуатируется', 'description': 'Обход пути', 'response_measures': 'Обновить'}
    notice = await send_threat_entry(entry)
    assert bodies(gov, '/api/cti/threat-list') == [entry]
    assert notice.level == 'success' and 'CVE-2021-41773 / Apache HTTP Server 2.4.49 создана' in notice.text

    gov.handlers['/api/cti/threat-list'] = lambda r: httpx.Response(200, json={})
    assert 'обновлена' in (await send_threat_entry(entry)).text

    gov.handlers['/api/cti/threat-list'] = lambda r: httpx.Response(403, json={'detail': 'нет организации'})
    notice = await send_threat_entry(entry)
    assert notice.level == 'error' and 'HTTP 403: нет организации' in notice.text


async def test_ioc_options(gov):
    gov.handlers['/api/cti/ioc-options'] = lambda r: httpx.Response(200, json={
        'ioc_types': [{'name': 'IPv4', 'value_format': 'ipv4'}],
        'threat_types': [{'name': 'zgrab', 'description': ''}],
        'severities': [{'value': 'high', 'label': 'Высокая'}],
    })
    options = await database_gov.ioc_options()
    assert options['ioc_types'] == [{'name': 'IPv4', 'value_format': 'ipv4'}]
    assert gov.calls[-1].method == 'GET' and gov.calls[-1].headers['Authorization'] == f'Bearer {TOKEN}'

    gov.handlers['/api/cti/ioc-options'] = lambda r: httpx.Response(200, json={'unexpected': True})
    with pytest.raises(database_gov.DatabaseGovError, match='формат'):
        await database_gov.ioc_options()


async def test_send_ioc(gov):
    entry = {'ioc_type': 'IPv4', 'value': '10.0.0.1', 'severity': 'high', 'comment': ''}
    gov.handlers['/api/cti/ioc-list'] = lambda r: httpx.Response(201, json={})
    notice = await database_gov.send_ioc(entry)
    assert bodies(gov, '/api/cti/ioc-list') == [entry]
    assert (notice.level, notice.text) == ('success', 'База IOC: IPv4 10.0.0.1 добавлен')

    gov.handlers['/api/cti/ioc-list'] = lambda r: httpx.Response(200, json={})
    assert 'обновлена' in (await database_gov.send_ioc(entry)).text

    gov.handlers['/api/cti/ioc-list'] = lambda r: httpx.Response(
        422, json={'detail': {'value': ['Некорректный IPv4-адрес']}})
    notice = await database_gov.send_ioc(entry)
    assert notice.level == 'error' and 'value: Некорректный IPv4-адрес' in notice.text
