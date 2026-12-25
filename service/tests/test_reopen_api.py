"""Reopening a closed case, from the panel and from the BeaconHunter console.

A reopen is a decision too, so it carries its own reason, and the disposition and
close reason it replaced stay on the record instead of being cleared away. Both
front doors have to do that: the panel's status change and the console's mark.
"""
import os
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app

CLOSE = 'Sender domain and link both point at the same spoof kit; four staff received it.'
WHY = 'The domain owner confirmed the kit was theirs, so this was a real campaign test.'


@pytest.fixture(scope='module')
def sample():
    path = os.getenv('PHISHSCOPE_PUBLIC_FIXTURE')
    if not path:
        pytest.skip('Set PHISHSCOPE_PUBLIC_FIXTURE to the pinned repo fixture')
    return Path(path).read_bytes()


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    a = uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Reopen API') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (a,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, a, 'QA Reopen'))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token': 'qa-valid-a', 'expires_in': 3600,
                                             'user': {'id': str(a)}})
        return (httpx.Response(200, json={'id': str(a)})
                if request.headers.get('authorization') == 'Bearer qa-valid-a' else httpx.Response(401))

    try:
        with TestClient(app, base_url='https://service.example.test') as client:
            app.state.auth._transport = httpx.MockTransport(auth)
            client.headers['Authorization'] = 'Bearer qa-valid-a'
            yield client, wid, a, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id=%s', (wid,))
            conn.execute('delete from soc.members where workspace_id=%s', (wid,))
            conn.execute('delete from soc.workspaces where id=%s', (wid,))
            conn.execute('delete from auth.users where id=%s', (a,))


def close_case(client, wid, sample):
    origin = {'Origin': 'https://service.example.test'}
    case_id = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                          headers={**origin, 'Content-Type': 'message/rfc822'}, content=sample).json()['id']
    closed = client.patch(f'/api/cases/{case_id}', headers=origin,
                          json={'revision': 1, 'status': 'closed', 'disposition': 'false_positive',
                                'close_reason': CLOSE})
    assert closed.status_code == 200, closed.text
    return case_id, closed.json()['revision']


def test_a_reopen_keeps_the_close_it_replaced_and_both_views_say_the_same_thing(system, sample):
    client, wid, _, _ = system
    origin = {'Origin': 'https://service.example.test'}
    case_id, revision = close_case(client, wid, sample)

    reopened = client.patch(f'/api/cases/{case_id}', headers=origin,
                            json={'revision': revision, 'status': 'open', 'reopen_reason': WHY})
    assert reopened.status_code == 200, reopened.text

    row = client.get(f'/api/cases/{case_id}').json()['case']
    assert row['status'] == 'open'
    assert row['disposition'] is None and row['close_reason'] is None
    assert row['previous_disposition'] == 'false_positive'
    assert row['previous_close_reason'] == CLOSE
    assert row['reopen_reason'] == WHY

    # The case's own History and the workspace Audit are one event described once.
    history = client.get(f'/api/cases/{case_id}').json()['history']
    mine = next(event for event in history if event['detail'] and 'false positive' in event['detail'])
    assert WHY in mine['summary'] and mine['detail'] == 'the close it replaced was a false positive'
    audit = client.get(f'/api/workspaces/{wid}/audit').json()['entries']
    same = next(event for event in audit if event['seq'] == mine['seq'])
    assert (same['summary'], same['detail']) == (mine['summary'], mine['detail'])


def test_a_reopen_without_a_real_reason_is_refused_before_the_database_sees_it(system, sample):
    client, wid, _, _ = system
    origin = {'Origin': 'https://service.example.test'}
    case_id, revision = close_case(client, wid, sample)

    for bad in (None, 'too short'):
        body = {'revision': revision, 'status': 'open'}
        if bad is not None:
            body['reopen_reason'] = bad
        refused = client.patch(f'/api/cases/{case_id}', headers=origin, json=body)
        assert refused.status_code == 422, refused.text
        assert 'needs a written reason' in refused.json()['detail']

    # A refusal leaves the case exactly as it was.
    row = client.get(f'/api/cases/{case_id}').json()['case']
    assert row['status'] == 'closed' and row['disposition'] == 'false_positive'
    assert row['revision'] == revision


def test_the_console_moving_a_closed_case_back_records_why_and_who(system):
    client, wid, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    key = 'bh-console-reopen-1'
    assert client.post('/api/cases/open', headers=origin, json={
        'id': key, 'sensor': 'dns', 'client': '10.0.0.5', 'server': 'tunnel.example', 'server_port': 53,
        'score': 82, 'by': 'console', 'reason': 'dns tunnel signature'}).status_code == 200
    marked = client.post('/api/cases/mark', headers=origin, json={
        'id': key, 'state': 'benign', 'reason': 'Known internal resolver test.', 'by': 'console'})
    assert marked.status_code == 200 and marked.json()['case']['state'] == 'benign'

    reopened = client.post('/api/cases/mark', headers=origin, json={
        'id': key, 'state': 'triaged', 'reason': 'Second host on the same query name.', 'by': 'console'})
    assert reopened.status_code == 200 and reopened.json()['case']['state'] == 'triaged'

    with psycopg.connect(owner) as conn:
        row = conn.execute("select status, reopen_reason, previous_disposition from soc.cases "
                           'where workspace_id=%s and external_key=%s', (wid, key)).fetchone()
    assert row[0] == 'in_review'
    assert row[1] and 'BeaconHunter console' in row[1] and 'Second host on the same query name.' in row[1]
    assert row[2] == 'benign', 'the dismissal it replaced is still readable'
