"""Outside sources: real answers when they can be had, `no_key` when they cannot.

The rule this file defends is the one the whole platform rests on: a source with no
credential says so, and nothing invents an answer to fill the gap.
"""
import json
import os
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case import intel
from soc_case.app import create_app


def test_a_vendor_without_a_key_says_which_variable_would_turn_it_on(monkeypatch):
    for source, (variable, _label) in intel.VENDORS.items():
        monkeypatch.delenv(variable, raising=False)
        answer = intel.vendor(source, 'domain', 'example.test')
        assert answer['state'] == 'no_key', source
        assert answer['body']['variable'] == variable
        assert 'reason' not in answer['body']


def test_a_vendor_with_a_key_is_not_reported_as_missing(monkeypatch):
    monkeypatch.setenv('VT_API_KEY', 'test-key')

    def fake(target, headers=None):
        assert target.url.startswith('https://www.virustotal.com/api/v3/domains/')
        assert headers and headers.get('x-apikey') == 'test-key'
        return 200, {}, json.dumps({'data': {'id': 'example.test'}}).encode()

    answer = intel.vendor('virustotal', 'domain', 'example.test', requester=fake)
    assert answer['state'] == 'ok' and answer['body']['answered'] is True


def test_rdap_reads_the_registration_date_and_its_age():
    body = {'ldhName': 'EXAMPLE.TEST', 'handle': 'X1',
            'events': [{'eventAction': 'registration', 'eventDate': '2026-12-01T00:00:00Z'},
                       {'eventAction': 'last changed', 'eventDate': '2026-12-02T00:00:00Z'}],
            'nameservers': [{'ldhName': 'NS1.EXAMPLE.TEST'}]}

    def fake(target, headers=None):
        assert target.url.startswith('https://rdap.org/domain/')
        return 200, {}, json.dumps(body).encode()

    answer = intel.rdap('domain', 'example.test', requester=fake)
    assert answer['state'] == 'ok'
    assert answer['body']['registered'] == '2026-12-01T00:00:00Z'
    assert answer['body']['nameservers'] == ['NS1.EXAMPLE.TEST']
    assert answer['body']['age_days'] >= 0


def test_a_subdomain_is_asked_about_the_name_its_registration_is_filed_under():
    seen = []

    def fake(target, headers=None):
        seen.append(target.url)
        if target.url.endswith('/domain/contentdelivery.mashreqbank.com'):
            return 404, {}, b'{}'
        return 200, {}, json.dumps({'ldhName': 'MASHREQBANK.COM',
                                    'events': [{'eventAction': 'registration',
                                                'eventDate': '2001-05-01T00:00:00Z'}]}).encode()

    answer = intel.rdap('domain', 'contentdelivery.mashreqbank.com', requester=fake)
    assert answer['state'] == 'ok'
    assert answer['body']['asked'] == 'mashreqbank.com'
    assert answer['body']['from'] == 'contentdelivery.mashreqbank.com'
    assert len(seen) == 2


def test_a_multi_label_suffix_is_never_mistaken_for_a_registration():
    assert intel.registration_name('xyz.co.in') == 'xyz.co.in'
    assert intel.registration_name('mail.xyz.co.in') == 'xyz.co.in'
    assert intel.registration_name('a.b.example.com') == 'example.com'
    assert intel.registration_name('example.com') == 'example.com'


def test_rdap_refuses_a_value_it_cannot_answer_for():
    assert intel.rdap('url', 'https://example.test/x')['state'] == 'error'


def test_dns_answers_addresses_and_says_when_there_are_none():
    def resolver(host, port):
        return [(2, 1, 6, '', ('93.184.216.34', 0)), (2, 1, 6, '', ('93.184.216.34', 0))]

    answer = intel.dns('domain', 'example.test', resolver=resolver)
    assert answer['state'] == 'ok' and answer['body']['addresses'] == ['93.184.216.34']

    import socket

    def broken(host, port):
        raise socket.gaierror('no such host')

    assert intel.dns('domain', 'nope.test', resolver=broken)['state'] == 'not_found'


def test_reverse_dns_answers_an_address_and_states_when_there_is_no_record():
    import socket

    answer = intel.dns('ip', '5.188.10.180', resolver=lambda value: ('example-host.test', [], ['5.188.10.180']))
    assert answer['state'] == 'ok' and answer['body']['names'] == ['example-host.test']

    def no_record(value):
        raise socket.herror('Unknown host')

    assert intel.dns('ip', '203.0.113.9', resolver=no_record)['state'] == 'not_found'


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime
    a, outsider = uuid4(), uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Intel A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Intel B') returning id").fetchone()
        for user, workspace, name in [(a, wid, 'QA One'), (outsider, other, 'QA Separate')]:
            conn.execute('insert into auth.users(id) values (%s)', (user,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace, user, name))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    for variable, _label in intel.VENDORS.values():
        monkeypatch.delenv(variable, raising=False)
    app = create_app()
    tokens = {'qa-valid-a': a, 'qa-outsider': outsider}

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-valid-a', 'expires_in': 3600,
                                             'user': {'id': str(a)}})
        token = request.headers.get('authorization', '').removeprefix('Bearer ')
        return (httpx.Response(200, json={'id': str(tokens[token])}) if token in tokens
                else httpx.Response(401))

    try:
        with TestClient(app, base_url='https://service.example.test') as client:
            app.state.auth._transport = httpx.MockTransport(auth)
            yield client, wid, other, a, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.intel_cache where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (a, outsider))


def test_the_route_caches_the_answer_and_never_invents_one(system, monkeypatch):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    client.headers['Authorization'] = 'Bearer qa-valid-a'
    calls = []

    def fake_lookup(kind, value, sources=None, requester=None, resolver=None):
        calls.append(list(sources or []))
        answers = []
        for source in sources or []:
            if source == 'rdap':
                answers.append({'source': 'rdap', 'kind': kind, 'state': 'ok',
                                'body': {'registered': '2026-12-01T00:00:00Z', 'age_days': 24}})
            elif source == 'dns':
                answers.append({'source': 'dns', 'kind': kind, 'state': 'ok',
                                'body': {'addresses': ['93.184.216.34']}})
            else:
                answers.append(intel.vendor(source, kind, value))
        return answers

    monkeypatch.setattr(intel, 'lookup', fake_lookup)
    first = client.post(f'/api/workspaces/{wid}/intel', headers=origin,
                        json={'kind': 'domain', 'value': 'example.test'})
    assert first.status_code == 200, first.text
    results = {item['source']: item for item in first.json()['results']}
    assert results['rdap']['state'] == 'ok' and results['rdap']['cached'] is False
    assert results['dns']['body']['addresses'] == ['93.184.216.34']
    for vendor in ('virustotal', 'abuseipdb', 'urlhaus'):
        assert results[vendor]['state'] == 'no_key', vendor
    assert len(calls) == 1

    second = client.post(f'/api/workspaces/{wid}/intel', headers=origin,
                         json={'kind': 'domain', 'value': 'example.test'})
    assert second.status_code == 200
    again = {item['source']: item for item in second.json()['results']}
    assert again['rdap']['cached'] and again['dns']['cached'], 'a real answer is reused'
    assert all(not again[name]['cached'] for name in ('virustotal', 'abuseipdb', 'urlhaus'))
    assert calls[-1] == ['virustotal', 'abuseipdb', 'urlhaus'], (
        'a no_key answer is a statement about configuration, so it is asked again rather than replayed')
    with psycopg.connect(owner) as conn:
        cached_states = {row[0] for row in conn.execute(
            'select distinct state from soc.intel_cache where workspace_id=%s', (wid,)).fetchall()}
    assert 'no_key' not in cached_states, 'a no_key answer must never be cached'

    # The moment a key exists the next lookup answers, with no code change and no wait.
    monkeypatch.setenv('VT_API_KEY', 'test-key')

    def with_key(kind, value, sources=None, requester=None, resolver=None):
        calls.append(list(sources or []))
        answers = []
        for name in sources or []:
            if name in ('virustotal', 'rdap', 'dns'):
                answers.append({'source': name, 'kind': kind, 'state': 'ok', 'body': {'status': 200}})
            else:
                answers.append(intel.vendor(name, kind, value))
        return answers

    monkeypatch.setattr(intel, 'lookup', with_key)
    third = client.post(f'/api/workspaces/{wid}/intel', headers=origin,
                        json={'kind': 'domain', 'value': 'example.test'})
    assert third.status_code == 200
    flipped = {item['source']: item for item in third.json()['results']}
    assert flipped['virustotal']['state'] == 'ok' and flipped['virustotal']['cached'] is False
    assert flipped['abuseipdb']['state'] == 'no_key'
    monkeypatch.delenv('VT_API_KEY', raising=False)

    before = len(calls)
    refreshed = client.post(f'/api/workspaces/{wid}/intel', headers=origin,
                            json={'kind': 'domain', 'value': 'example.test', 'refresh': True})
    assert refreshed.status_code == 200 and len(calls) == before + 1
    assert all(not item['cached'] for item in refreshed.json()['results'])

    with psycopg.connect(owner) as conn:
        actions = [row[0] for row in conn.execute(
            "select action from soc.audit_chain where workspace_id=%s order by seq", (wid,)).fetchall()]
    assert 'intel.lookup' in actions

    client.headers['Authorization'] = 'Bearer qa-outsider'
    assert client.post(f'/api/workspaces/{wid}/intel', headers=origin,
                       json={'kind': 'domain', 'value': 'example.test'}).status_code == 404
    client.headers['Authorization'] = 'Bearer qa-valid-a'
    assert client.post(f'/api/workspaces/{wid}/intel', headers=origin,
                       json={'kind': 'planet', 'value': 'x'}).status_code == 422
