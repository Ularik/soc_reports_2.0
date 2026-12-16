import pytest

from app import normalize
from app.models import Organization

REPORT = {
    'detection_date': '2026/12/11 08:44:25',
    'source_ip': '10.0.0.1',
    'destination_ip': '192.168.1.10',
    'destination_port': '443/tcp',
    'detection_tool': 'IPS',
    'cve': 'cve 2021 41773; CVE_2021_42013',
    'host': 'HTTPS://Web01.Example.KG/admin',
    'short_description': 'Попытка эксплуатации',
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
    ('cve 2021 41773; CVE_2021_42013, cve-2021-41773', 'CVE-2021-41773, CVE-2021-42013'),
    ('  нет cve  ', 'нет cve'),
    ('', ''),
])
def test_normalize_cve(value, expected):
    assert normalize.cve(value) == expected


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
    assert report['cve'] == 'CVE-2021-41773, CVE-2021-42013'
    assert report['host'] == 'web01.example.kg'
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


async def test_correlation_across_organizations(auth_client, org, other_org):
    first = await post_report(auth_client, organization_id=org.id)
    # другая организация, тот же source_ip и одна общая CVE (в другом написании)
    second = await post_report(auth_client, organization_id=other_org.id, destination_ip='172.16.0.5',
                               cve='CVE-2021-41773', host='other.kg')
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
                              destination_ip='10.0.0.1', cve='', host='')
    matches = {(c['incident']['id'], m['type'], m['other_type'])
               for c in third['correlations'] for m in c['matches']}
    assert (first['incident']['id'], 'ip-dst', 'ip-src') in matches


async def test_attribute_types_defaults(auth_client, org, other_org):
    types = {t['name']: t for t in (await auth_client.get('/api/attribute-types')).json()}
    assert types['ip-src']['correlate_default'] is True and types['port']['correlate_default'] is False
    assert types['payload']['misp_type'] == 'pattern-in-traffic'

    # порт по умолчанию не коррелирует; включили — коррелируют новые атрибуты, старые не меняются
    first = await post_report(auth_client, organization_id=org.id, source_ip='10.1.1.1', cve='')
    saved = await auth_client.put('/api/attribute-types', json={'correlate_default': {'port': True}})
    assert {t['name']: t['correlate_default'] for t in saved.json()}['port'] is True
    second = await post_report(auth_client, organization_id=other_org.id, source_ip='10.2.2.2',
                               destination_ip='172.16.0.1', cve='')
    assert second['correlations'] == []  # у порта первого инцидента корреляция выключена

    detail = (await auth_client.get(f"/api/incidents/{first['incident']['id']}")).json()
    port = next(a for a in detail['attributes'] if a['type'] == 'port')
    updated = await auth_client.patch(f"/api/incidents/{first['incident']['id']}/attributes/{port['id']}",
                                      json={'disable_correlation': False})
    [corr] = updated.json()['correlations']
    assert corr['incident']['id'] == second['incident']['id']
    assert [(m['type'], m['value']) for m in corr['matches']] == [('port', '443')]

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
    first = await post_report(auth_client, organization_id=org.id)
    second = await post_report(auth_client, organization_id=other_org.id, destination_ip='172.16.0.5', host='')
    incident_id = second['incident']['id']
    url = f'/api/incidents/{incident_id}/correlation-fields'

    detail = (await auth_client.get(f'/api/incidents/{incident_id}')).json()
    fields = {f['type']: f for f in detail['correlation_fields']}
    assert fields['ip-src']['enabled'] is True and fields['ip-src']['custom'] is False
    assert fields['port']['enabled'] is False and 'hostname' not in fields  # только типы, что есть у инцидента

    # выключили поле ip-src — совпадение осталось только по CVE
    body = (await auth_client.put(url, json={'fields': {'ip-src': False}})).json()
    fields = {f['type']: f for f in body['correlation_fields']}
    assert fields['ip-src'] == {'type': 'ip-src', 'label': 'IP источника', 'enabled': False, 'mixed': False,
                                'custom': True, 'default': True}
    assert {m['type'] for m in body['correlations'][0]['matches']} == {'vulnerability'}

    # галочка поля действует на атрибуты из новых отчётов этого инцидента
    await auth_client.put(url, json={'fields': {'vulnerability': False}})
    await post_report(auth_client, organization_id=other_org.id, incident_id=incident_id, cve='CVE-2023-0001',
                      destination_ip='172.16.0.5', host='')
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
    assert fields['ip-src']['enabled'] is True and fields['vulnerability']['enabled'] is True
    assert {m['type'] for m in reset['correlations'][0]['matches']} == {'ip-src', 'vulnerability'}

    bad = await auth_client.put(url, json={'fields': {'password': True}})
    assert bad.status_code == 422
