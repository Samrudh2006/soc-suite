"""A run can be dropped and a case can be closed without pretending.

The rule this file defends: a case is never closable only by writing notes the analyst
does not mean. Closing needs a disposition and a reason, which is the record a reviewer
reads; an unfinished run is not a wall, and a dropped run is recorded rather than erased.
"""
import os
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app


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
    a, outsider = uuid4(), uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Workflow A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Workflow B') returning id").fetchone()
        for user, workspace, name in [(a, wid, 'QA One'), (outsider, other, 'QA Separate')]:
            conn.execute('insert into auth.users(id) values (%s)', (user,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace, user, name))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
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
            client.headers['Authorization'] = 'Bearer qa-valid-a'
            yield client, wid, other, a, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (a, outsider))


ORIGIN = {'Origin': 'https://service.example.test'}
REASON = 'Sender domain and the link host both belong to the same spoof kit, so this is real.'


def make_case(client, wid, sample):
    case = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                       headers={**ORIGIN, 'Content-Type': 'message/rfc822'}, content=sample).json()
    client.post(f'/api/cases/{case["id"]}/playbook', headers=ORIGIN, json={'playbook_id': 'phishing-triage'})
    return case['id']


def audit_entries(owner, wid, action):
    with psycopg.connect(owner) as conn:
        return conn.execute('select payload from soc.audit_chain where workspace_id=%s and action=%s '
                            'order by seq', (wid, action)).fetchall()


def test_closing_with_open_steps_is_allowed_and_records_which_ones(system, sample):
    client, wid, other, actor, owner = system
    case_id = make_case(client, wid, sample)
    client.post(f'/api/cases/{case_id}/playbook/steps', headers=ORIGIN,
                json={'step_id': 'sender', 'note': 'From domain b.example, Return-Path elsewhere.'})

    closed = client.patch(f'/api/cases/{case_id}', headers=ORIGIN,
                          json={'revision': 1, 'status': 'closed', 'disposition': 'true_positive',
                                'close_reason': REASON})
    assert closed.status_code == 200, closed.text

    entry = audit_entries(owner, wid, 'case.closed')[-1][0]
    assert entry['disposition'] == 'true_positive' and entry['reason'] == REASON
    assert 'sender' not in entry['open_steps'], 'a recorded step is not an open step'
    assert len(entry['open_steps']) == 5, entry['open_steps']
    assert 'authentication' in entry['open_steps']
    assert entry['playbook_canceled'] is False


def test_cancelling_a_run_names_the_step_it_stopped_at_and_keeps_the_note(system, sample):
    client, wid, other, actor, owner = system
    case_id = make_case(client, wid, sample)
    client.post(f'/api/cases/{case_id}/playbook/steps', headers=ORIGIN,
                json={'step_id': 'sender', 'note': 'From domain b.example, Return-Path elsewhere.'})

    short = client.post(f'/api/cases/{case_id}/playbook/cancel', headers=ORIGIN, json={'note': 'nope'})
    assert short.status_code == 422

    cancelled = client.post(f'/api/cases/{case_id}/playbook/cancel', headers=ORIGIN,
                            json={'note': 'The engine already scored every link; the rest adds nothing.'})
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()['stopped_at'] == 'authentication'

    state = client.get(f'/api/cases/{case_id}/playbook').json()
    assert state['run']['canceled_at'] and state['run']['canceled_by_name'] == 'QA One'
    assert state['run']['canceled_at_step'] == 'authentication'
    assert 'adds nothing' in state['run']['cancel_note']

    entry = audit_entries(owner, wid, 'playbook.canceled')[-1][0]
    assert entry['stopped_at'] == 'authentication' and 'adds nothing' in entry['note']
    assert entry['case'] == case_id

    again = client.post(f'/api/cases/{case_id}/playbook/cancel', headers=ORIGIN,
                        json={'note': 'Trying to cancel a run that is already cancelled.'})
    assert again.status_code == 422


def test_a_cancelled_run_can_be_closed_and_the_close_says_so(system, sample):
    client, wid, other, actor, owner = system
    case_id = make_case(client, wid, sample)
    client.post(f'/api/cases/{case_id}/playbook/cancel', headers=ORIGIN,
                json={'note': 'Started by mistake; the report was enough for this one.'})

    closed = client.patch(f'/api/cases/{case_id}', headers=ORIGIN,
                          json={'revision': 1, 'status': 'closed', 'disposition': 'false_positive',
                                'close_reason': REASON})
    assert closed.status_code == 200, closed.text
    entry = audit_entries(owner, wid, 'case.closed')[-1][0]
    assert entry['playbook_canceled'] is True
    assert len(entry['open_steps']) == 6


def test_a_stranger_cannot_cancel_a_run_in_a_workspace_they_are_not_in(system, sample):
    client, wid, other, actor, owner = system
    case_id = make_case(client, wid, sample)
    client.headers['Authorization'] = 'Bearer qa-outsider'
    assert client.post(f'/api/cases/{case_id}/playbook/cancel', headers=ORIGIN,
                       json={'note': 'Not my workspace, not my run.'}).status_code == 404


def test_both_views_of_one_close_say_the_same_words(system, sample):
    """The case History and the workspace activity feed must not be able to disagree.

    They read the same audit chain and describe it with the same function, and this test
    reads the event back from both endpoints to prove it.
    """
    client, wid, other, actor, owner = system
    case_id = make_case(client, wid, sample)
    client.post(f'/api/cases/{case_id}/playbook/cancel', headers=ORIGIN,
                json={'note': 'Cancelled so the close below is the only decision on record.'})
    closed = client.patch(f'/api/cases/{case_id}', headers=ORIGIN,
                          json={'revision': 1, 'status': 'closed', 'disposition': 'true_positive',
                                'close_reason': REASON})
    assert closed.status_code == 200, closed.text

    case_history = client.get(f'/api/cases/{case_id}').json()['history']
    activity = client.get(f'/api/workspaces/{wid}/audit').json()['entries']
    from_case = next(entry for entry in case_history if entry['action'] == 'case.closed')
    from_activity = next(entry for entry in activity
                         if entry['action'] == 'case.closed' and entry['payload']['case'] == case_id)

    assert from_case['summary'] == from_activity['summary']
    assert from_case['detail'] == from_activity['detail'] == REASON
    assert 'true positive' in from_case['summary']
    assert 'cancelled' in from_case['summary'], 'the close names the cancelled run'
    assert from_case['payload']['open_steps'] == from_activity['payload']['open_steps']

    feed = {entry['seq']: entry for entry in activity}
    for entry in case_history:
        assert entry['seq'] in feed, entry['seq']
        assert entry['summary'] == feed[entry['seq']]['summary']
