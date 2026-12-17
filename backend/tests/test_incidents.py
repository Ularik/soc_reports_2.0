import pytest

from app import normalize
from app.models import Organization

CVES = {'type': 'vulnerability', 'value': 'cve 2021 41773; CVE_2021_42013'}
HOST = {'type': 'hostname', 'value': 'HTTPS://Web01.Example.KG/admin'}

REPORT = {
    'detection_date': '2026/12/11 08:44:25',
    'source_ip': '10.0.0.1',
    'destination_ip': '192.168.1.10',
    'destination_port': '443/tcp',
    'detection_tool': 'IPS',
    'attributes': [CVES, HOST],
    'risk_assessment': 'Средняя',
    'attack_type': 'Path  traversal',
}


@pytest.fixture
async def other_org(db):
    org = Organization(name_en='GTS', name_ru='ГТС')
    db.add(org)
    await db.commit()
    return org


async def post_report(client, **fields):
    response = await client.post('/api/reports', json={**REPORT, **fields})
    assert response.status_code == 201, response.text
    return response.json()


# --- нормализация ---

@pytest.mark.parametrize(('value', 'expected'), [
    ('cve 2021 41773; CVE_2021_42013, cve-2021-41773', ['CVE-2021-41773', 'CVE-2021-42013']),
    ('  нет cve  ', []),
    ('', []),
])
def test_normalize_cve_ids(value, expected):
    assert normalize.cve_ids(value) == expected


@pytest.mark.parametrize(('value', 'expected'), [
    ('HTTPS://Web01.Example.KG/admin', 'web01.example.kg'),
    ('host.local.:8080', 'host.local'),
    ('[2001:DB8::1]', '2001:db8::1'),
    ('::ffff:10.0.0.1', '10.0.0.1'),
])
def test_normalize_host(value, expected):
    assert normalize.host(value) == expected


@pytest.mark.parametrize(('value', 'expected'), [
    (443, 443), ('443/tcp', 443), ('TCP/22', 22), ('', None), (None, None),
])
def test_normalize_port(value, expected):
    assert normalize.port(value) == expected


@pytest.mark.parametrize('value', ['70000', 'http', '1,2', True])
def test_normalize_port_invalid(value):
    with pytest.raises(ValueError):
        normalize.port(value)


def test_normalize_tag():
    assert normalize.tag(' TLP : Amber ') == 'tlp:amber'


# --- инциденты ---

async def test_report_normalized_and_incident_created(auth_client, org):
    body = await post_report(auth_client, organization_id=org.id, tags=['TLP : Amber', 'scan', 'scan'],
                             source_ip='::ffff:10.0.0.1')
    report = body['report']
    assert report['source_ip'] == '10.0.0.1'
    # несколько CVE в одном значении — отдельные атрибуты; значения нормализованы
    assert [(a['type'], a['value']) for a in report['attributes']] == [
        ('vulnerability', 'CVE-2021-41773'), ('vulnerability', 'CVE-2021-42013'), ('hostname', 'web01.example.kg')]
    assert report['attributes'][0]['label'] == 'CVE'
    assert 'cve' not in report and 'country' not in report and 'methods' not in report
    assert report['destination_port'] == 443
    assert report['attack_type'] == 'Path traversal'

    incident = body['incident']
    assert body['incident_created'] is True
    assert report['incident_id'] == incident['id']
    assert incident['title'] == 'Path traversal: 10.0.0.1 → 192.168.1.10:443'
    assert incident['reports_count'] == 1 and incident['status'] == 'new'
    assert len(incident['uuid']) == 36
    assert body['correlations'] == []

    detail = (await auth_client.get(f"/api/incidents/{incident['id']}")).json()
    assert [t['name'] for t in detail['tags']] == ['scan', 'tlp:amber']
    assert detail['tags'][1]['namespace'] == 'tlp'
    assert [r['id'] for r in detail['reports']] == [report['id']]


async def test_repeat_report_groups_into_open_incident(auth_client, org):
    first = await post_report(auth_client, organization_id=org.id)
    second = await post_report(auth_client, organization_id=org.id, detection_date='2026/12/11 20:00:00',
                               risk_assessment='Критическая', tags=['brute'])
    assert second['incident_created'] is False
    assert second['incident']['id'] == first['incident']['id']
    assert second['incident']['reports_count'] == 2
    assert second['incident']['severity'] == 'Критическая'
    assert {'level': 'info', 'text': f"Отчёт добавлен к инциденту #{first['incident']['id']}"} in second['notices']
    # отчёты одного инцидента сами с собой не коррелируют
    assert second['correlations'] == []

    # другой порт — другой инцидент
    other_port = await post_report(auth_client, organization_id=org.id, destination_port=80)
    assert other_port['incident_created'] is True

    # закрытый инцидент новые отчёты не принимает
    incident_id = first['incident']['id']
    patched = await auth_client.patch(f'/api/incidents/{incident_id}', json={'status': 'resolved'})
    assert patched.status_code == 200 and patched.json()['status'] == 'resolved'
    after_close = await post_report(auth_client, organization_id=org.id)
    assert after_close['incident']['id'] != incident_id

    # вне окна группировки — новый инцидент
    later = await post_report(auth_client, organization_id=org.id, detection_date='2026/12/20 08:00:00')
    assert later['incident']['id'] != after_close['incident']['id']


async def test_explicit_incident(auth_client, org, other_org):
    first = await post_report(auth_client, organization_id=org.id)
    attached = await post_report(auth_client, organization_id=org.id, source_ip='10.9.9.9',
                                 incident_id=first['incident']['id'])
    assert attached['incident']['id'] == first['incident']['id']

    for incident_id in (999, first['incident']['id']):
        response = await auth_client.post('/api/reports', json={
            **REPORT, 'organization_id': other_org.id, 'incident_id': incident_id})
        assert response.status_code == 422
        assert response.json()['detail'][0]['loc'] == ['body', 'incident_id']


async def test_explicit_incident_tags(auth_client, org):
    first = await post_report(auth_client, organization_id=org.id, tags=['tlp:green', 'scan'])
    incident_id = first['incident']['id']

    async def tag_names():
        detail = (await auth_client.get(f'/api/incidents/{incident_id}')).json()
        return [t['name'] for t in detail['tags']]

    # по умолчанию теги отчёта добавляются к тегам инцидента, пустой список их не стирает
    await post_report(auth_client, organization_id=org.id, incident_id=incident_id, tags=[])
    await post_report(auth_client, organization_id=org.id, incident_id=incident_id, tags=['mitre:t1110'])
    assert await tag_names() == ['mitre:t1110', 'scan', 'tlp:green']

    # отчёт из карточки инцидента: форма шлёт полный список и replace_tags — он заменяет теги инцидента
    await post_report(auth_client, organization_id=org.id, incident_id=incident_id, replace_tags=True,
                      tags=['tlp:green', 'abuseipdb:ssh'])
    assert await tag_names() == ['abuseipdb:ssh', 'tlp:green']

    # без явного инцидента replace_tags ничего не заменяет — теги только добавляются
    added = await post_report(auth_client, organization_id=org.id, replace_tags=True, tags=['scan'])
    assert added['incident']['id'] == incident_id
    assert await tag_names() == ['abuseipdb:ssh', 'scan', 'tlp:green']


async def test_correlation_across_organizations(auth_client, org, other_org):
    first = await post_report(auth_client, organization_id=org.id)
    # другая организация, тот же source_ip и одна общая CVE (в другом написании)
    second = await post_report(auth_client, organization_id=other_org.id, destination_ip='172.16.0.5',
                               attributes=[{'type': 'vulnerability', 'value': 'CVE-2021-41773'},
                                           {'type': 'hostname', 'value': 'other.kg'}])
    assert second['incident_created'] is True
    [corr] = second['correlations']
    assert corr['incident']['id'] == first['incident']['id']
    assert corr['incident']['organization']['name_en'] == 'FIN'
    assert {(m['type'], m['other_type'], m['value']) for m in corr['matches']} == {
        ('ip-src', 'ip-src', '10.0.0.1'), ('vulnerability', 'vulnerability', 'CVE-2021-41773')}
    assert {'level': 'warning', 'text': 'Совпадения с другими инцидентами: 1'} in second['notices']

    # корреляция видна и со стороны первого инцидента
    back = (await auth_client.get(f"/api/incidents/{first['incident']['id']}/correlations")).json()
    assert [c['incident']['id'] for c in back] == [second['incident']['id']]

    # IP источника одного инцидента совпадает с IP назначения другого (группа ip)
    third = await post_report(auth_client, organization_id=other_org.id, source_ip='172.31.0.9',
                              destination_ip='10.0.0.1', attributes=[])
    matches = {(c['incident']['id'], m['type'], m['other_type'])
               for c in third['correlations'] for m in c['matches']}
    assert (first['incident']['id'], 'ip-dst', 'ip-src') in matches


async def test_attribute_types_defaults(auth_client, org, other_org):
    types = {t['name']: t for t in (await auth_client.get('/api/attribute-types')).json()}
    assert types['vulnerability']['correlate_default'] is True and types['hostname']['correlate_default'] is False
    assert types['payload']['misp_type'] == 'pattern-in-traffic'
    assert types['ip-src']['correlate_default'] is True and types['ip-dst']['correlate_default'] is True
    # удалены миграцией 0014: порт, тип атаки и средство — только колонки
    assert not {'port', 'attack-type', 'detection-tool', 'sha256'} & set(types)

    # хост по умолчанию не коррелирует; включили — коррелируют новые атрибуты, старые не меняются
    first = await post_report(auth_client, organization_id=org.id, source_ip='10.1.1.1', attributes=[HOST])
    saved = await auth_client.put('/api/attribute-types', json={'correlate_default': {'hostname': True}})
    assert {t['name']: t['correlate_default'] for t in saved.json()}['hostname'] is True
    second = await post_report(auth_client, organization_id=other_org.id, source_ip='10.2.2.2',
                               destination_ip='172.16.0.1', attributes=[HOST])
    assert second['correlations'] == []  # у хоста первого инцидента корреляция выключена

    detail = (await auth_client.get(f"/api/incidents/{first['incident']['id']}")).json()
    host = next(a for a in detail['attributes'] if a['type'] == 'hostname')
    updated = await auth_client.patch(f"/api/incidents/{first['incident']['id']}/attributes/{host['id']}",
                                      json={'disable_correlation': False})
    [corr] = updated.json()['correlations']
    assert corr['incident']['id'] == second['incident']['id']
    assert [(m['type'], m['value']) for m in corr['matches']] == [('hostname', 'web01.example.kg')]

    # удалённый тип не принимается
    assert (await auth_client.put('/api/attribute-types', json={'correlate_default': {'port': True}})).status_code == 422

    bad = await auth_client.put('/api/attribute-types', json={'correlate_default': {'password': True}})
    assert bad.status_code == 422


async def test_incident_list_tags_and_update(auth_client, org):
    first = await post_report(auth_client, organization_id=org.id, tags=['tlp:green'])
    await post_report(auth_client, organization_id=org.id, source_ip='10.0.0.2')
    incident_id = first['incident']['id']

    listing = (await auth_client.get('/api/incidents')).json()
    assert listing['total'] == 2
    assert (await auth_client.get('/api/incidents', params={'tag': 'TLP:Green'})).json()['total'] == 1
    assert (await auth_client.get('/api/incidents', params={'source_ip': '10.0.0.2'})).json()['total'] == 1
    assert (await auth_client.get('/api/incidents', params={'source_ip': 'x'})).status_code == 400

    updated = await auth_client.put(f'/api/incidents/{incident_id}/tags', json={'tags': ['mitre:T1190', 'tlp:red']})
    assert [t['name'] for t in updated.json()['tags']] == ['mitre:t1190', 'tlp:red']
    assert [t['name'] for t in (await auth_client.get('/api/tags')).json()] == ['mitre:t1190', 'tlp:green', 'tlp:red']

    patched = await auth_client.patch(f'/api/incidents/{incident_id}', json={'title': '  Новое  имя ',
                                                                              'status': 'in_progress'})
    assert patched.json()['title'] == 'Новое имя' and patched.json()['status'] == 'in_progress'
    assert (await auth_client.patch(f'/api/incidents/{incident_id}', json={'status': 'bad'})).status_code == 422
    assert (await auth_client.get('/api/incidents/999')).status_code == 404

    meta = (await auth_client.get('/api/meta')).json()
    assert {'value': 'false_positive', 'label': 'Ложное срабатывание'} in meta['incident_statuses']


async def test_invalid_port(auth_client, org):
    response = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id,
                                                            'destination_port': '99999'})
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'destination_port']


async def test_similar_incidents_by_ip(auth_client, org, other_org):
    first = await post_report(auth_client, organization_id=org.id)
    # у другого инцидента этот IP — назначение
    second = await post_report(auth_client, organization_id=other_org.id, source_ip='172.31.0.9',
                               destination_ip='10.0.0.1')
    await post_report(auth_client, organization_id=org.id, source_ip='10.9.9.9')  # другой IP

    found = (await auth_client.get('/api/incidents/similar', params={'source_ip': '::ffff:10.0.0.1'})).json()
    assert {(f['incident']['id'], tuple(f['roles'])) for f in found} == {
        (first['incident']['id'], ('IP источника',)), (second['incident']['id'], ('IP назначения',))}
    assert found[0]['incident']['organization'] is not None and 'tags' in found[0]['incident']

    excluded = (await auth_client.get('/api/incidents/similar', params={
        'source_ip': '10.0.0.1', 'exclude': first['incident']['id']})).json()
    assert [f['incident']['id'] for f in excluded] == [second['incident']['id']]
    assert (await auth_client.get('/api/incidents/similar', params={'source_ip': 'x'})).status_code == 400


async def test_incident_correlation_by_fields(auth_client, org, other_org):
    url_attr = {'type': 'url', 'value': 'http://evil.example/x'}
    # другой IP источника у второго — совпадения только по CVE и URL
    first = await post_report(auth_client, organization_id=org.id, attributes=[CVES, HOST, url_attr])
    second = await post_report(auth_client, organization_id=other_org.id, source_ip='10.7.7.7',
                               destination_ip='172.16.0.5', attributes=[CVES, url_attr])
    incident_id = second['incident']['id']
    url = f'/api/incidents/{incident_id}/correlation-fields'

    detail = (await auth_client.get(f'/api/incidents/{incident_id}')).json()
    fields = {f['type']: f for f in detail['correlation_fields']}
    assert fields['url']['enabled'] is True and fields['url']['custom'] is False
    assert 'hostname' not in fields  # только типы, что есть у инцидента

    # выключили поле URL — совпадение осталось только по CVE
    body = (await auth_client.put(url, json={'fields': {'url': False}})).json()
    fields = {f['type']: f for f in body['correlation_fields']}
    assert fields['url'] == {'type': 'url', 'label': 'URL', 'enabled': False, 'mixed': False,
                             'custom': True, 'default': True}
    assert {m['type'] for m in body['correlations'][0]['matches']} == {'vulnerability'}

    # галочка поля действует на атрибуты из новых отчётов этого инцидента
    await auth_client.put(url, json={'fields': {'vulnerability': False}})
    await post_report(auth_client, organization_id=other_org.id, incident_id=incident_id, source_ip='10.7.7.7',
                      destination_ip='172.16.0.5', attributes=[{'type': 'vulnerability', 'value': 'CVE-2023-0001'}])
    detail = (await auth_client.get(f'/api/incidents/{incident_id}')).json()
    assert {a['value']: a['disable_correlation'] for a in detail['attributes'] if a['type'] == 'vulnerability'} == {
        'CVE-2021-41773': True, 'CVE-2021-42013': True, 'CVE-2023-0001': True}
    assert detail['correlations'] == []

    # одну CVE включили вручную -> поле «частично»
    cve = next(a for a in detail['attributes'] if a['value'] == 'CVE-2021-41773')
    patched = (await auth_client.patch(f"/api/incidents/{incident_id}/attributes/{cve['id']}",
                                       json={'disable_correlation': False})).json()
    vuln = next(f for f in patched['correlation_fields'] if f['type'] == 'vulnerability')
    assert vuln['mixed'] is True and vuln['enabled'] is False
    assert [c['incident']['id'] for c in patched['correlations']] == [first['incident']['id']]

    # сброс -> значения по умолчанию справочников для всех атрибутов
    reset = (await auth_client.put(url, json={'fields': None})).json()
    fields = {f['type']: f for f in reset['correlation_fields']}
    assert not any(f['custom'] for f in fields.values())
    assert fields['url']['enabled'] is True and fields['vulnerability']['enabled'] is True
    assert {m['type'] for m in reset['correlations'][0]['matches']} == {'url', 'vulnerability'}

    bad = await auth_client.put(url, json={'fields': {'password': True}})
    assert bad.status_code == 422


# --- атрибуты отчёта ---

async def test_report_attributes_become_incident_attributes(auth_client, org):
    body = await post_report(auth_client, organization_id=org.id, attributes=[
        {'type': 'country', 'value': ' ru '},
        {'type': 'url', 'value': 'http://evil.example/x', 'comment': 'C2'},
        {'type': 'hostname', 'value': '10.9.9.9'},            # хост-IP -> IP назначения
        {'type': 'ip-dst', 'value': '192.168.1.10'},          # повтор ключевого поля — не сохраняется
        {'type': 'vulnerability', 'value': 'CVE-2021-41773, cve-2021-41773'},  # повтор внутри значения
    ])
    report = body['report']
    assert [(a['type'], a['value'], a['comment']) for a in report['attributes']] == [
        ('country', 'RU', ''), ('url', 'http://evil.example/x', 'C2'), ('ip-dst', '10.9.9.9', ''),
        ('vulnerability', 'CVE-2021-41773', '')]

    detail = (await auth_client.get(f"/api/incidents/{body['incident']['id']}")).json()
    by_value = {a['value']: a for a in detail['attributes']}
    assert by_value['RU']['type'] == 'country' and by_value['RU']['report_id'] == report['id']
    assert by_value['http://evil.example/x']['comment'] == 'C2'
    assert {a['value'] for a in detail['attributes'] if a['type'] == 'ip-dst'} == {'192.168.1.10', '10.9.9.9'}

    # второй отчёт с той же страной: у отчёта своя копия, в инциденте — без дубля
    second = await post_report(auth_client, organization_id=org.id, attributes=[{'type': 'country', 'value': 'RU'}])
    assert second['incident']['id'] == body['incident']['id']
    assert [a['value'] for a in second['report']['attributes']] == ['RU']
    detail = (await auth_client.get(f"/api/incidents/{body['incident']['id']}")).json()
    assert [a['value'] for a in detail['attributes'] if a['type'] == 'country'] == ['RU']


async def test_report_attribute_validation(auth_client, org):
    response = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id, 'attributes': [
        {'type': 'url', 'value': 'http://x'}, {'type': 'vulnerability', 'value': 'нет cve'}]})
    assert response.status_code == 422
    assert response.json()['detail'][0]['loc'] == ['body', 'attributes', 1, 'value']
    unknown = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id,
                                                           'attributes': [{'type': 'password', 'value': 'x'}]})
    assert unknown.status_code == 422
    assert (await auth_client.get('/api/reports')).json()['total'] == 0  # ничего не сохранено


async def test_abuseipdb_attributes(auth_client, org):
    """Результат проверки AbuseIPDB — отдельными атрибутами (кнопка «Добавить атрибутами»)."""
    body = await post_report(auth_client, organization_id=org.id, attributes=[
        {'type': 'abuse-score', 'value': ' 87% ', 'comment': 'AbuseIPDB, 185.220.101.1: Tor'},
        {'type': 'abuse-reports', 'value': '12 жалоб от 5 источников за 90 дн.'},
        {'type': 'isp', 'value': 'Hetzner  Online GmbH', 'comment': 'AbuseIPDB'},
        {'type': 'isp-domain', 'value': 'Hetzner.com'},
        {'type': 'usage-type', 'value': 'Data Center/Web Hosting/Transit'},
        {'type': 'link', 'value': 'https://www.abuseipdb.com/check/185.220.101.1'},
    ])
    assert [(a['type'], a['value']) for a in body['report']['attributes']] == [
        ('abuse-score', '87'), ('abuse-reports', '12 жалоб от 5 источников за 90 дн.'),
        ('isp', 'Hetzner Online GmbH'), ('isp-domain', 'hetzner.com'), ('usage-type', 'Data Center/Web Hosting/Transit'),
        ('link', 'https://www.abuseipdb.com/check/185.220.101.1')]

    types = {t['name']: t for t in (await auth_client.get('/api/attribute-types')).json()}
    assert types['link']['misp_type'] == 'link' and types['abuse-score']['category'] == 'External analysis'
    assert types['isp-domain']['misp_type'] == 'domain'
    assert not any(types[name]['correlate_default']
                   for name in ('abuse-score', 'abuse-reports', 'isp', 'isp-domain', 'usage-type'))

    bad = await auth_client.post('/api/reports', json={**REPORT, 'organization_id': org.id,
                                                       'attributes': [{'type': 'abuse-score', 'value': '150'}]})
    assert bad.status_code == 422


# --- удаление ---

async def test_delete_report_recalculates_incident(auth_client, org):
    first = await post_report(auth_client, organization_id=org.id)
    second = await post_report(auth_client, organization_id=org.id, detection_date='2026/12/11 20:00:00')
    incident_id = first['incident']['id']
    assert second['incident']['id'] == incident_id

    response = await auth_client.delete(f"/api/reports/{second['report']['id']}")
    assert response.status_code == 204, response.text
    assert (await auth_client.get(f"/api/reports/{second['report']['id']}")).status_code == 404

    detail = (await auth_client.get(f'/api/incidents/{incident_id}')).json()
    assert detail['reports_count'] == 1
    assert [r['id'] for r in detail['reports']] == [first['report']['id']]
    assert detail['last_seen'].startswith('2026-12-11T08:44:25')
    # атрибуты из отчётов остаются у инцидента
    assert any(a['type'] == 'vulnerability' for a in detail['attributes'])

    # последний отчёт: инцидент остаётся пустым
    assert (await auth_client.delete(f"/api/reports/{first['report']['id']}")).status_code == 204
    detail = (await auth_client.get(f'/api/incidents/{incident_id}')).json()
    assert detail['reports_count'] == 0 and detail['reports'] == []

    assert (await auth_client.delete(f"/api/reports/{first['report']['id']}")).status_code == 404


async def test_delete_incident_keeps_or_deletes_reports(auth_client, org):
    kept = await post_report(auth_client, organization_id=org.id, tags=['scan'])
    response = await auth_client.delete(f"/api/incidents/{kept['incident']['id']}")
    assert response.status_code == 204, response.text
    assert (await auth_client.get(f"/api/incidents/{kept['incident']['id']}")).status_code == 404
    report = (await auth_client.get(f"/api/reports/{kept['report']['id']}")).json()
    assert report['incident_id'] is None

    removed = await post_report(auth_client, organization_id=org.id, destination_port=80)
    response = await auth_client.delete(f"/api/incidents/{removed['incident']['id']}?with_reports=true")
    assert response.status_code == 204, response.text
    assert (await auth_client.get(f"/api/reports/{removed['report']['id']}")).status_code == 404
    # тег остаётся в справочнике
    assert [t['name'] for t in (await auth_client.get('/api/tags')).json()] == ['scan']


async def test_delete_requires_staff(auth_client, org, user, db):
    body = await post_report(auth_client, organization_id=org.id)
    user.is_staff = False
    await db.commit()
    assert (await auth_client.delete(f"/api/reports/{body['report']['id']}")).status_code == 403
    assert (await auth_client.delete(f"/api/incidents/{body['incident']['id']}")).status_code == 403
