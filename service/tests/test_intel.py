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
    kinds = {'virustotal': 'domain', 'abuseipdb': 'ip', 'urlhaus': 'domain'}
    for source, (variable, _label) in intel.VENDORS.items():
        monkeypatch.delenv(variable, raising=False)
        answer = intel.vendor(source, kinds[source], 'example.test')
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
    assert answer['state'] == 'ok'
    assert answer['body']['link'] == 'https://www.virustotal.com/gui/domains/example.test'


def test_the_query_string_reaches_the_request_it_belongs_to():
    from soc_case.netguard import validate

    target = validate('https://api.abuseipdb.com/api/v2/check?ipAddress=5.188.10.180&maxAgeInDays=90')
    assert target.path == '/api/v2/check?ipAddress=5.188.10.180&maxAgeInDays=90'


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


def test_a_source_that_does_not_answer_for_this_kind_says_so_plainly():
    assert intel.rdap('url', 'https://example.test/x')['state'] == 'not_applicable'
    assert intel.dns('url', 'https://example.test/x')['state'] == 'not_applicable'
    assert intel.vendor('abuseipdb', 'url', 'https://example.test/x')['state'] == 'not_applicable'
    assert 'addresses' in intel.vendor('abuseipdb', 'url', 'https://example.test/x')['body']['reason']


def test_a_rate_limit_reads_as_a_limit_and_carries_what_the_vendor_said(monkeypatch):
    monkeypatch.setenv('VT_API_KEY', 'k')

    def fake(target, headers=None):
        return 429, {'Retry-After': '60'}, b'{}'

    answer = intel.vendor('virustotal', 'domain', 'example.test', requester=fake)
    assert answer['state'] == 'rate_limited'
    assert '4 lookups a minute' in answer['body']['reason']
    assert answer['body']['retry_after'] == '60'
    assert 'rate_limited' in intel.UNCACHED_STATES


def test_virustotal_answers_are_read_for_what_they_say(monkeypatch):
    monkeypatch.setenv('VT_API_KEY', 'k')
    payload = {'data': {'attributes': {
        'last_analysis_stats': {'malicious': 3, 'suspicious': 1, 'harmless': 60, 'undetected': 5},
        'reputation': -12, 'categories': {'Forcepoint': 'phishing'},
        'last_analysis_date': 1766000000, 'registrar': 'Example Registrar'}}}

    def fake(target, headers=None):
        assert headers['x-apikey'] == 'k'
        return 200, {}, json.dumps(payload).encode()

    answer = intel.vendor('virustotal', 'domain', 'example.test', requester=fake)
    assert answer['state'] == 'ok'
    assert answer['body']['verdict'] == {'malicious': 3, 'suspicious': 1, 'harmless': 60, 'undetected': 5}
    assert answer['body']['categories'] == {'Forcepoint': 'phishing'}
    assert answer['body']['reputation'] == -12
    assert answer['body']['last_analysis'].startswith('2025-12-17')


def test_abuseipdb_checks_the_address_a_name_resolves_to_and_names_it(monkeypatch):
    monkeypatch.setenv('ABUSEIPDB_API_KEY', 'k')
    asked = []

    def fake(target, headers=None):
        asked.append(target.url)
        return 200, {}, json.dumps({'data': {'abuseConfidenceScore': 12, 'totalReports': 6,
                                             'numDistinctUsers': 3, 'countryCode': 'US',
                                             'usageType': 'Data Center/Web Hosting/Transit',
                                             'isp': 'Example Hosting'}}).encode()

    answer = intel.vendor('abuseipdb', 'domain', 'example.test', requester=fake,
                          resolver=lambda host, port: [(2, 1, 6, '', ('93.184.216.34', 0))])
    assert 'ipAddress=93.184.216.34' in asked[0]
    assert answer['state'] == 'ok'
    assert answer['body']['checked'] == '93.184.216.34'
    assert answer['body']['resolved_from'] == 'example.test'
    assert answer['body']['abuse_confidence'] == 12
    assert answer['body']['reports'] == 6


def test_abuseipdb_says_it_has_nothing_to_check_when_a_name_does_not_resolve(monkeypatch):
    import socket

    monkeypatch.setenv('ABUSEIPDB_API_KEY', 'k')

    def broken(host, port):
        raise socket.gaierror('no such host')

    answer = intel.vendor('abuseipdb', 'domain', 'nope.test', requester=lambda *a, **k: (500, {}, b'{}'),
                          resolver=broken)
    assert answer['state'] == 'not_applicable'
    assert 'did not resolve' in answer['body']['reason']


def test_urlhaus_asks_about_a_host_with_a_post_and_reads_what_it_returns(monkeypatch):
    monkeypatch.setenv('URLHAUS_API_KEY', 'k')
    seen = {}

    def fake(target, headers=None, method='GET', body=None):
        seen.update({'url': target.url, 'method': method, 'body': body,
                     'key': headers.get('Auth-Key'), 'type': headers.get('Content-Type')})
        return 200, {}, json.dumps({'query_status': 'ok', 'urls': [
            {'url_status': 'online', 'threat': 'malware_download', 'tags': ['elf'],
             'date_added': '2026-12-01 10:00:00',
             'urlhaus_reference': 'https://urlhaus.abuse.ch/url/1/'}]}).encode()

    answer = intel.vendor('urlhaus', 'domain', 'example.test', requester=fake)
    assert seen['method'] == 'POST'
    assert seen['url'] == 'https://urlhaus-api.abuse.ch/v1/host/'
    assert seen['body'] == b'host=example.test'
    assert seen['key'] == 'k' and 'form-urlencoded' in seen['type']
    assert answer['state'] == 'ok'
    assert answer['body']['url_count'] == 1 and answer['body']['online_count'] == 1
    assert answer['body']['threat'] == 'malware_download'
    assert answer['body']['link'] == 'https://urlhaus.abuse.ch/url/1/'


def test_urlhaus_answering_no_results_is_an_answer_not_a_failure(monkeypatch):
    monkeypatch.setenv('URLHAUS_API_KEY', 'k')

    def fake(target, headers=None, method='GET', body=None):
        return 200, {}, json.dumps({'query_status': 'no_results'}).encode()

    answer = intel.vendor('urlhaus', 'ip', '203.0.113.9', requester=fake)
    assert answer['state'] == 'not_found'
    assert 'no record' in answer['body']['reason']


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
                variable, label = intel.VENDORS[source]
                answers.append({'source': source, 'kind': kind, 'state': 'no_key',
                                'body': {'variable': variable, 'label': label}})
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
    assert not cached_states & {'no_key', 'not_applicable', 'rate_limited', 'error'}, (
        'only an answer about the value itself may be cached')

    # The moment a key exists the next lookup answers, with no code change and no wait.
    monkeypatch.setenv('VT_API_KEY', 'test-key')

    def with_key(kind, value, sources=None, requester=None, resolver=None):
        calls.append(list(sources or []))
        answers = []
        for name in sources or []:
            if name in ('virustotal', 'rdap', 'dns'):
                answers.append({'source': name, 'kind': kind, 'state': 'ok', 'body': {'status': 200}})
            else:
                variable, label = intel.VENDORS[name]
                answers.append({'source': name, 'kind': kind, 'state': 'no_key',
                                'body': {'variable': variable, 'label': label}})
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


def test_virustotal_carries_the_count_of_engines_its_numbers_are_out_of(monkeypatch):
    monkeypatch.setenv('VT_API_KEY', 'k')
    stats = {'malicious': 2, 'suspicious': 1, 'harmless': 60, 'undetected': 30, 'timeout': 0}

    def fake(target, headers=None):
        return 200, {}, json.dumps({'data': {'attributes': {'last_analysis_stats': stats}}}).encode()

    answer = intel.vendor('virustotal', 'ip', '8.8.8.8', requester=fake)
    assert answer['state'] == 'ok'
    assert answer['body']['engines'] == 93
    assert answer['body']['flagged'] == 3
    assert answer['body']['verdict']['harmless'] == 60


def test_abuseipdb_drops_the_confidence_score_when_no_report_stands_behind_it(monkeypatch):
    monkeypatch.setenv('ABUSEIPDB_API_KEY', 'k')

    def none_at_all(target, headers=None):
        return 200, {}, json.dumps({'data': {'abuseConfidenceScore': 0, 'totalReports': 0,
                                             'numDistinctUsers': 0}}).encode()

    answer = intel.vendor('abuseipdb', 'ip', '8.8.8.8', requester=none_at_all)
    assert answer['state'] == 'ok'
    assert 'abuse_confidence' not in answer['body'], 'a rate over no reports is not printed'
    assert answer['body']['reports_window_days'] == 90
    assert 'no abuse reports' in answer['body']['reason']

    def three_reports(target, headers=None):
        return 200, {}, json.dumps({'data': {'abuseConfidenceScore': 9, 'totalReports': 3,
                                             'numDistinctUsers': 3}}).encode()

    thin = intel.vendor('abuseipdb', 'ip', '8.8.8.8', requester=three_reports)
    assert 'abuse_confidence' not in thin['body'], 'three reports cannot carry a rate'
    assert thin['body']['reports'] == 3
    assert thin['body']['reporters'] == 3
    assert 'below the 5 a rate needs' in thin['body']['reason']

    def enough_reports(target, headers=None):
        return 200, {}, json.dumps({'data': {'abuseConfidenceScore': 9, 'totalReports': 5,
                                             'numDistinctUsers': 5}}).encode()

    kept = intel.vendor('abuseipdb', 'ip', '8.8.8.8', requester=enough_reports)
    assert kept['body']['abuse_confidence'] == 9
    assert kept['body']['reports'] == 5
    assert 'reason' not in kept['body']
