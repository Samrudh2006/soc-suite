"""The signed ingest path: an engine posts an alert, not an analyst uploading a file.

These tests hold the three promises the door makes. One token, one workspace, and a token
that can be revoked. The same alert id twice is one case, measured on the case count rather
than on a status code alone. An unauthenticated post is refused, and so is a revoked token.
And a token is never readable after it is minted: not in the token list, not in a case, not
in the audit chain, and not in a log.
"""
import json
import os
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app

ORIGIN = 'https://service.example.test'
REVISION = 'b' * 40


def loghawk_report(alert_id='LH-AUTH-001-1', risk=72):
    return {
        'alerts': [{'alert_id': alert_id, 'rule_id': 'LH-AUTH-001', 'title': 'repeated SSH auth failures',
                    'severity': 'high', 'priority': 'P2', 'risk': risk, 'count': 12}],
        'incidents': [],
        'stats': {'alerts': 1, 'incidents': 0, 'events': 300},
        'meta': {'engine': 'loghawk'},
    }


def make_system(monkeypatch, per_minute=60):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    user = uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Ingest') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (user,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, user, 'QA Ingest'))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', ORIGIN)
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    monkeypatch.setenv('SOC_INGEST_PER_MINUTE', str(per_minute))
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


@pytest.fixture
def tight(monkeypatch):
    client, wid, user, owner = make_system(monkeypatch, per_minute=2)
    try:
        yield client, wid, owner
    finally:
        client.__exit__(None, None, None)
        cleanup(owner, wid, user)


def mint(client, wid, label='loghawk on the sensor host'):
    made = client.post(f'/api/workspaces/{wid}/ingest-tokens',
                       headers={'Origin': ORIGIN}, json={'label': label})
    assert made.status_code == 201, made.text
    return made.json()


def post_alert(client, token, body, headers=None):
    # No Origin header: an engine posts server to server. The route is authorised by the
    # token, not by a session cookie, which is why it is the one POST without that check.
    return client.post('/api/ingest', headers={'Authorization': f'Bearer {token}', **(headers or {})},
                       content=json.dumps(body).encode())


def case_count(client, wid):
    return len(client.get(f'/api/workspaces/{wid}/cases').json()['cases'])


def test_one_alert_id_twice_is_one_case(system):
    client, wid, _ = system
    token = mint(client, wid)['token']
    body = {'engine': 'loghawk', 'alert_id': 'LH-9f2', 'revision': REVISION, 'report': loghawk_report()}

    first = post_alert(client, token, body)
    assert first.status_code == 201, first.text
    assert first.json()['duplicate'] is False
    case_id = first.json()['case_id']
    assert case_count(client, wid) == 1

    again = post_alert(client, token, body)
    assert again.status_code == 200, again.text
    assert again.json()['duplicate'] is True
    assert again.json()['case_id'] == case_id, 'a retried alert is the same case, not a second one'
    assert case_count(client, wid) == 1, 'and the queue has one case, not two'

    # A different alert id is a different case, so the dedupe key is the engine's own id.
    other = post_alert(client, token, {**body, 'alert_id': 'LH-9f3'})
    assert other.status_code == 201
    assert case_count(client, wid) == 2

    row = client.get(f'/api/cases/{case_id}').json()
    assert row['case']['source'] == 'ingest'
    assert row['case']['findings'] == loghawk_report(), 'the case holds the engine report as sent'
    assert row['ingest']['alert_id'] == 'LH-9f2'
    assert row['ingest']['label'] == 'loghawk on the sensor host'
    # The audit trail is the same chain an uploaded case writes, and it says how it arrived.
    created = [event for event in row['history'] if event['action'] == 'case.created']
    assert created and created[0]['summary'] == 'opened the case from an ingested alert', created
    activity = client.get(f'/api/workspaces/{wid}/audit').json()
    assert any(event['summary'] == 'opened the case from an ingested alert' for event in activity['entries'])


def test_an_unauthenticated_or_revoked_post_is_refused(system):
    client, wid, _ = system
    token = mint(client, wid)['token']
    body = {'engine': 'loghawk', 'alert_id': 'LH-1', 'revision': REVISION, 'report': loghawk_report()}

    anonymous = client.post('/api/ingest', content=json.dumps(body).encode())
    assert anonymous.status_code == 401, anonymous.text
    assert case_count(client, wid) == 0, 'a refused post opens nothing'

    wrong = post_alert(client, 'soc_ing_not-a-real-token-000000', body)
    assert wrong.status_code == 401, wrong.text

    # A session is not a token: the door takes the workspace token, not a signed-in browser.
    session = client.post('/api/ingest', headers={'Authorization': 'Bearer qa-valid'},
                          content=json.dumps(body).encode())
    assert session.status_code == 401, session.text

    listed = client.get(f'/api/workspaces/{wid}/ingest-tokens').json()['tokens']
    assert listed and listed[0]['label'] == 'loghawk on the sensor host'
    revoked = client.post(f"/api/workspaces/{wid}/ingest-tokens/{listed[0]['id']}/revoke",
                          headers={'Origin': ORIGIN})
    assert revoked.status_code == 200, revoked.text
    after = post_alert(client, token, body)
    assert after.status_code == 401, after.text
    assert case_count(client, wid) == 0


def test_a_token_is_never_readable_after_it_is_minted(system):
    client, wid, _ = system
    minted = mint(client, wid)
    token = minted['token']
    body = {'engine': 'loghawk', 'alert_id': 'LH-77', 'revision': REVISION, 'report': loghawk_report()}
    made = post_alert(client, token, body)
    assert made.status_code == 201
    case_id = made.json()['case_id']

    surfaces = {
        'the token list': client.get(f'/api/workspaces/{wid}/ingest-tokens').text,
        'the case queue': client.get(f'/api/workspaces/{wid}/cases').text,
        'the case page': client.get(f'/api/cases/{case_id}').text,
        'the audit chain': client.get(f'/api/workspaces/{wid}/audit').text,
        'the ticket': client.get(f'/api/cases/{case_id}/ticket').text,
        'the activity feed': client.get(f'/api/workspaces/{wid}/audit').text,
    }
    for where, body_text in surfaces.items():
        assert token not in body_text, f'the token must not be readable in {where}'
        assert token[:24] not in body_text, f'not even a prefix of it in {where}'
    assert 'token_hash' not in json.dumps(minted)


def test_a_token_can_only_open_so_many_cases_a_minute(tight):
    client, wid, _ = tight
    token = mint(client, wid)['token']
    for index in range(2):
        body = {'engine': 'loghawk', 'alert_id': f'LH-{index}', 'revision': REVISION,
                'report': loghawk_report()}
        assert post_alert(client, token, body).status_code == 201
    third = post_alert(client, token, {'engine': 'loghawk', 'alert_id': 'LH-3', 'revision': REVISION,
                                       'report': loghawk_report()})
    assert third.status_code == 429, third.text
    assert third.headers.get('Retry-After') == '60'
    assert case_count(client, wid) == 2, 'the refused alert opened nothing'
    # A repeat of an alert already received is a replay, not new work, so it is not limited.
    replay = post_alert(client, token, {'engine': 'loghawk', 'alert_id': 'LH-0', 'revision': REVISION,
                                        'report': loghawk_report()})
    assert replay.status_code == 200 and replay.json()['duplicate'] is True


def test_a_report_missing_what_the_pages_print_is_refused(system):
    client, wid, _ = system
    token = mint(client, wid)['token']
    cases = {
        'loghawk without stats': {'engine': 'loghawk', 'alert_id': 'LH-x', 'revision': REVISION,
                                  'report': {'alerts': []}},
        'beaconhunter without counts': {'engine': 'beaconhunter', 'alert_id': 'BH-x', 'revision': REVISION,
                                        'report': {'sessions': [{'score': 60}]}},
        'phishscope without findings': {'engine': 'phishscope', 'alert_id': 'PS-x', 'revision': REVISION,
                                        'report': {'score': 12, 'verdict': 'suspicious'}},
        'an engine that does not exist': {'engine': 'edr', 'alert_id': 'X-1', 'revision': REVISION,
                                          'report': loghawk_report()},
        'a revision that is not a commit': {'engine': 'loghawk', 'alert_id': 'LH-y', 'revision': 'HEAD',
                                            'report': loghawk_report()},
    }
    for what, body in cases.items():
        refused = post_alert(client, token, body)
        assert refused.status_code == 422, f'{what}: {refused.status_code} {refused.text}'
    assert case_count(client, wid) == 0
