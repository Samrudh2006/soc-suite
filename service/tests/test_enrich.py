"""Enrichment on ingest: the sources are asked for the alert, not for a click.

The promises, each held by a test that reads the stored result rather than the response:

    the alert lands first        a vendor that raises still leaves a 201 and an open case
    a refusal is outstanding     no key or a failure is recorded against the row, not cached
    the record says who asked    the cache row says asked_by = ingest and the audit entry
                                 carries trigger = ingest with no actor
    the panel reads it back      the case detail counts what answered and names what is owed
"""
import json
import os
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case import audit_text, intel
from soc_case.app import create_app

ORIGIN = 'https://service.example.test'
REVISION = 'c' * 40
VALUE = '203.0.113.9'


def report(alert_id='LH-ENRICH-1'):
    return {
        'alerts': [{'alert_id': alert_id, 'rule_id': 'LH-AUTH-001', 'title': 'repeated SSH auth failures',
                    'severity': 'high', 'priority': 'P2', 'risk': 72, 'count': 12,
                    'entities': {'src_ip': VALUE, 'user': 'deploy'}}],
        'incidents': [],
        'stats': {'alerts': 1, 'incidents': 0, 'events': 300},
        'meta': {'engine': 'loghawk'},
    }


def make_system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    user = uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Enrich') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (user,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, user, 'QA Enrich'))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', ORIGIN)
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-valid', 'expires_in': 3600,
                                             'user': {'id': str(user)}})
        return (httpx.Response(200, json={'id': str(user)})
                if request.headers.get('authorization') == 'Bearer qa-valid' else httpx.Response(401))

    client = TestClient(app, base_url=ORIGIN)
    client.__enter__()
    app.state.auth._transport = httpx.MockTransport(auth)
    client.headers['Authorization'] = 'Bearer qa-valid'
    return client, wid, user, owner


def cleanup(owner, wid, user):
    with psycopg.connect(owner) as conn:
        conn.execute('delete from soc.ingest_receipts where workspace_id=%s', (wid,))
        conn.execute('delete from soc.ingest_tokens where workspace_id=%s', (wid,))
        conn.execute('delete from soc.cases where workspace_id=%s', (wid,))
        conn.execute('delete from soc.members where workspace_id=%s', (wid,))
        conn.execute('delete from soc.workspaces where id=%s', (wid,))
        conn.execute('delete from auth.users where id=%s', (user,))


@pytest.fixture
def system(monkeypatch):
    client, wid, user, owner = make_system(monkeypatch)
    try:
        yield client, wid, owner
    finally:
        client.__exit__(None, None, None)
        cleanup(owner, wid, user)


def mint(client, wid):
    made = client.post(f'/api/workspaces/{wid}/ingest-tokens', headers={'Origin': ORIGIN},
                       json={'label': 'loghawk on the sensor host'})
    assert made.status_code == 201, made.text
    return made.json()['token']


def post_alert(client, token, report_body):
    envelope = {'engine': 'loghawk', 'alert_id': report_body['alerts'][0]['alert_id'],
                'revision': REVISION, 'report': report_body}
    return client.post('/api/ingest', headers={'Authorization': f'Bearer {token}'},
                       content=json.dumps(envelope).encode())


def test_a_vendor_that_raises_still_lands_the_alert(system, monkeypatch):
    client, wid, owner = system
    token = mint(client, wid)

    def broken(kind, value, sources=None, requester=None, resolver=None):
        raise RuntimeError('the vendor is down')

    monkeypatch.setattr(intel, 'lookup', broken)
    made = post_alert(client, token, report())
    assert made.status_code == 201, made.text
    case_id = made.json()['case_id']

    detail = client.get(f'/api/cases/{case_id}').json()
    assert detail['case']['status'] == 'open'
    assert detail['enrichment']['asked'] == 5, 'one row per source for the one address'
    assert detail['enrichment']['answered'] == 0
    assert {o['state'] for o in detail['enrichment']['outstanding']} == {'error'}
    with psycopg.connect(owner) as conn:
        cached, = conn.execute('select count(*) from soc.intel_cache where workspace_id=%s', (wid,)).fetchone()
    assert cached == 0, 'a failure is not cached'


def test_a_keyless_source_is_outstanding_and_not_invented(system, monkeypatch):
    client, wid, owner = system
    token = mint(client, wid)

    def no_key(kind, value, sources=None, requester=None, resolver=None):
        return [{'source': (sources or ['virustotal'])[0], 'kind': kind, 'state': 'no_key',
                 'body': {'variable': 'VT_API_KEY', 'label': 'VirusTotal'}}]

    monkeypatch.setattr(intel, 'lookup', no_key)
    made = post_alert(client, token, report('LH-ENRICH-2'))
    assert made.status_code == 201
    detail = client.get(f"/api/cases/{made.json()['case_id']}").json()
    assert detail['enrichment']['answered'] == 0
    assert {o['state'] for o in detail['enrichment']['outstanding']} == {'no_key'}
    with psycopg.connect(owner) as conn:
        cached, = conn.execute('select count(*) from soc.intel_cache where workspace_id=%s', (wid,)).fetchone()
        states = {r[0] for r in conn.execute('select distinct state from soc.enrichment where workspace_id=%s',
                                             (wid,)).fetchall()}
    assert cached == 0
    assert states == {'no_key'}


def test_the_answer_is_stored_with_the_ingest_trigger_and_no_actor(system, monkeypatch):
    client, wid, owner = system
    token = mint(client, wid)

    def answers(kind, value, sources=None, requester=None, resolver=None):
        source = (sources or ['rdap'])[0]
        return [{'source': source, 'kind': kind, 'state': 'ok',
                 'body': {'asked': value, 'engines': 92, 'flagged': 0}}]

    monkeypatch.setattr(intel, 'lookup', answers)
    made = post_alert(client, token, report('LH-ENRICH-3'))
    assert made.status_code == 201
    case_id = made.json()['case_id']

    detail = client.get(f'/api/cases/{case_id}').json()
    assert detail['enrichment']['asked'] == 5
    assert detail['enrichment']['answered'] == 5
    assert detail['enrichment']['outstanding'] == []

    with psycopg.connect(owner) as conn:
        asked_by = {r[0] for r in conn.execute('select distinct asked_by from soc.intel_cache where workspace_id=%s',
                                               (wid,)).fetchall()}
        rows = conn.execute("""select actor, payload->>'trigger', payload->>'source'
                                 from soc.audit_chain
                                where workspace_id=%s and action='intel.lookup'""", (wid,)).fetchall()
    assert asked_by == {'ingest'}, 'the cache says the pipeline asked'
    assert len(rows) == 5
    assert {row[1] for row in rows} == {'ingest'}, 'the audit entry names the trigger'
    assert {row[0] for row in rows} == {None}, 'no person is credited with asking'
    assert {row[2] for row in rows} == {'rdap', 'dns', 'virustotal', 'abuseipdb', 'urlhaus'}


def test_a_repeated_alert_does_not_ask_again(system, monkeypatch):
    client, wid, owner = system
    token = mint(client, wid)
    calls = []

    def counted(kind, value, sources=None, requester=None, resolver=None):
        calls.append((kind, value, sources))
        return [{'source': (sources or ['rdap'])[0], 'kind': kind, 'state': 'ok', 'body': {}}]

    monkeypatch.setattr(intel, 'lookup', counted)
    first = post_alert(client, token, report('LH-ENRICH-4'))
    assert first.status_code == 201
    after_first = len(calls)
    again = post_alert(client, token, report('LH-ENRICH-4'))
    assert again.status_code == 200
    assert again.json()['duplicate'] is True
    assert len(calls) == after_first, 'a duplicate alert is not a second round of lookups'


def test_the_history_does_not_credit_a_person_who_did_not_ask(system, monkeypatch):
    client, wid, owner = system
    token = mint(client, wid)

    def answers(kind, value, sources=None, requester=None, resolver=None):
        return [{'source': (sources or ['rdap'])[0], 'kind': kind, 'state': 'ok', 'body': {}}]

    monkeypatch.setattr(intel, 'lookup', answers)
    made = post_alert(client, token, report('LH-ENRICH-5'))
    assert made.status_code == 201
    query = ("select payload from soc.audit_chain "
             "where workspace_id=%s and action='intel.lookup'")
    with psycopg.connect(owner) as conn:
        rows = conn.execute(query, (wid,)).fetchall()
    summaries = [audit_text.describe('intel.lookup', row[0])['summary'] for row in rows]
    assert len(summaries) == 5
    assert all(text.startswith('the ingest pipeline asked') for text in summaries), summaries

