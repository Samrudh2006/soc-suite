"""Playbooks: the definitions, the step rules, and closing a case with a reason.

The definitions are checked here because a playbook is data that the panel and
the database both trust: a duplicate step id, a decision with no answers, or a
step that shows the analyst nothing would all pass silently otherwise. The
workflow tests use a real case made by the pinned PhishScope engine, so the
evidence a step records is the engine's own report rather than a fixture.
"""
import os
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case import playbooks
from soc_case.app import create_app
from soc_case.engine import SCANNERS


def test_definitions_are_well_formed():
    assert set(playbooks.PLAYBOOKS) == {'phishing-triage', 'beacon-triage', 'brute-force-triage'}
    for book in playbooks.PLAYBOOKS.values():
        assert book['tool'] in SCANNERS, book['tool']
        assert book['name'] and book['purpose']
        ids = [step['id'] for step in book['steps']]
        assert len(ids) == len(set(ids)), 'step ids must be unique within a playbook'
        assert len(book['steps']) >= 5
        for step in book['steps']:
            assert step['kind'] in playbooks.KINDS
            assert step['title'] and step['prompt']
            assert step['evidence'], f"{book['id']}/{step['id']} shows the analyst nothing"
            assert step['id'].replace('-', '').isalnum() and step['id'].islower()
            if step['kind'] == 'decision':
                assert len(step['options']) >= 2, f"{book['id']}/{step['id']} offers no real choice"
        assert any(step['kind'] == 'decision' for step in book['steps'])
        assert any(step['kind'] == 'action' for step in book['steps'])


def test_one_playbook_per_analyzer():
    for tool in SCANNERS:
        offered = playbooks.for_tool(tool)
        assert len(offered) == 1, tool
        assert offered[0]['tool'] == tool
        assert playbooks.for_tool('nmap') == []


def test_evidence_is_taken_from_the_stored_report():
    report = {
        'verdict': 'malicious',
        'score': 100,
        'email': {'from_address': 'a@b.example', 'from_domain': 'b.example',
                  'reply_to': ['x@c.example'], 'received_hops': 5},
        'authentication': {'spf': {'result': 'none', 'domain': 'b.example'},
                           'dkim': [{'result': 'fail', 'domain': 'b.example'}],
                           'dmarc': {'result': 'none'}},
        'urls': [{'host': 'b.example', 'flags': ['open_redirect']},
                 {'host': 'b.example', 'flags': []},
                 {'host': 'c.example', 'flags': []}],
        'findings': [{'code': 'spf_none'}, {'code': 'risky_url'}],
    }
    step = next(s for s in playbooks.PHISHING['steps'] if s['id'] == 'authentication')
    evidence = playbooks.collect(report, step)
    assert evidence['SPF result'] == 'none'
    assert evidence['DKIM results'] == ['fail']
    assert evidence['Authentication findings'] == ['spf_none', 'risky_url']
    links = playbooks.collect(report, next(s for s in playbooks.PHISHING['steps'] if s['id'] == 'links'))
    assert links['Link hosts'] == ['b.example', 'c.example']


def test_missing_fields_are_recorded_as_missing_not_invented():
    step = next(s for s in playbooks.BEACON['steps'] if s['id'] == 'scope')
    evidence = playbooks.collect({'packets_parsed': 434}, step)
    assert evidence['Packets parsed'] == 434
    assert evidence['Hosts'] is None
    assert evidence['Monitored hosts'] is None


def test_progress_counts_only_required_steps():
    specs = [{'id': 'a', 'required': True}, {'id': 'b', 'required': True}, {'id': 'c', 'required': False}]
    assert playbooks.progress(specs, []) == {'required_total': 2, 'required_done': 0,
                                             'recorded_total': 0, 'step_total': 3}
    rows = [{'step_id': 'a', 'outcome': 'done'}, {'step_id': 'c', 'outcome': 'skipped'}]
    assert playbooks.progress(specs, rows)['required_done'] == 1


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
        wid, = conn.execute("insert into soc.workspaces(name) values ('Playbook A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Playbook B') returning id").fetchone()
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
            yield client, wid, other, a, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (a, outsider))


def sign_in(client, token='qa-valid-a'):
    client.headers['Authorization'] = f'Bearer {token}'


def test_close_needs_a_disposition_and_a_reason(system, sample):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    case = client.post(f'/api/workspaces/{wid}/cases/phishscope', headers={**origin, 'Content-Type': 'message/rfc822'},
                       content=sample).json()
    case_id = case['id']

    state = client.get(f'/api/cases/{case_id}/playbook').json()
    assert state['run'] is None
    assert [book['id'] for book in state['available']] == ['phishing-triage']

    # A playbook for another analyzer is refused rather than quietly accepted.
    wrong = client.post(f'/api/cases/{case_id}/playbook', headers=origin,
                        json={'playbook_id': 'beacon-triage'})
    assert wrong.status_code == 422 and 'beaconhunter' in wrong.json()['detail']

    started = client.post(f'/api/cases/{case_id}/playbook', headers=origin,
                          json={'playbook_id': 'phishing-triage'})
    assert started.status_code == 201
    body = started.json()
    assert body['progress'] == {'required_total': 6, 'required_done': 0, 'recorded_total': 0, 'step_total': 6}

    # Starting twice is refused: one case, one run.
    assert client.post(f'/api/cases/{case_id}/playbook', headers=origin,
                       json={'playbook_id': 'phishing-triage'}).status_code == 422

    # A note is required, and a decision needs one of its answers.
    assert client.post(f'/api/cases/{case_id}/playbook/steps', headers=origin,
                       json={'step_id': 'sender', 'note': 'too short'}).status_code == 422
    no_choice = client.post(f'/api/cases/{case_id}/playbook/steps', headers=origin,
                            json={'step_id': 'verdict', 'note': 'Read the sender and the links above.'})
    assert no_choice.status_code == 422 and 'Choose one of the answers' in no_choice.json()['detail']

    # Closing with required steps still open is allowed, because a case must never be
    # closable only by writing notes the analyst does not mean. The open steps become
    # part of the close record instead.
    early = client.patch(f'/api/cases/{case_id}', headers=origin,
                         json={'revision': 1, 'status': 'closed', 'disposition': 'true_positive',
                               'close_reason': 'Sender domain and link both point at the same spoof kit.'})
    assert early.status_code == 200, early.text
    # A reopen needs a reason of its own, and the close it replaced stays on the record.
    refused = client.patch(f'/api/cases/{case_id}', headers=origin,
                           json={'revision': early.json()['revision'], 'status': 'open'})
    assert refused.status_code == 422 and 'needs a written reason' in refused.json()['detail']
    reopened = client.patch(f'/api/cases/{case_id}', headers=origin,
                            json={'revision': early.json()['revision'], 'status': 'open',
                                  'reopen_reason': 'The sender turned out to be a real vendor on a new domain.'})
    assert reopened.status_code == 200, reopened.text
    kept = client.get(f'/api/cases/{case_id}').json()['case']
    assert kept['disposition'] is None and kept['close_reason'] is None
    assert kept['previous_disposition'] == 'true_positive'
    assert kept['previous_close_reason'].startswith('Sender domain')

    notes = {'sender': 'From domain b.example, Return-Path on a different domain.',
             'authentication': 'SPF none, DKIM fail, DMARC none on the From domain.',
             'links': 'Two hosts, one carrying a redirect parameter.',
             'content': 'Asks the recipient to update KYC through a link.',
             'verdict': 'Sender, authentication and links agree.',
             'response': 'Would report to the security team.'}
    answers = {'verdict': 'phishing', 'response': 'report to the security team'}
    for step_id, note in notes.items():
        payload = {'step_id': step_id, 'note': note}
        if step_id in answers:
            payload['choice'] = answers[step_id]
        recorded = client.post(f'/api/cases/{case_id}/playbook/steps', headers=origin, json=payload)
        assert recorded.status_code == 200, recorded.text
    final = client.get(f'/api/cases/{case_id}/playbook').json()
    assert final['progress']['required_done'] == final['progress']['required_total'] == 6
    sender = next(step for step in final['steps'] if step['id'] == 'sender')
    detail = client.get(f'/api/cases/{case_id}').json()['case']
    assert sender['recorded']['evidence']['From domain'] == detail['findings']['email']['from_domain']
    assert sender['recorded']['actor'] == 'QA One'

    # A close without a disposition, then with a reason that says nothing.
    revision = client.get(f'/api/cases/{case_id}').json()['case']['revision']
    assert client.patch(f'/api/cases/{case_id}', headers=origin,
                        json={'revision': revision, 'status': 'closed',
                              'close_reason': 'Confirmed phishing from the sender and the link.'}).status_code == 422
    assert client.patch(f'/api/cases/{case_id}', headers=origin,
                        json={'revision': revision, 'status': 'closed', 'disposition': 'true_positive',
                              'close_reason': 'too short'}).status_code == 422

    closed = client.patch(f'/api/cases/{case_id}', headers=origin,
                          json={'revision': revision, 'status': 'closed', 'disposition': 'true_positive',
                                'close_reason': 'Sender domain and link both point at the same spoof kit.'})
    assert closed.status_code == 200, closed.text
    detail = client.get(f'/api/cases/{case_id}').json()['case']
    assert detail['disposition'] == 'true_positive'
    assert detail['close_reason'].startswith('Sender domain')

    audit = client.get(f'/api/workspaces/{wid}/audit').json()['entries']
    closed_entry = next(entry for entry in audit if entry['action'] == 'case.closed')
    assert closed_entry['payload']['disposition'] == 'true_positive'
    assert closed_entry['payload']['reason'].startswith('Sender domain')
    assert any(entry['action'] == 'playbook.started' for entry in audit)
    assert sum(1 for entry in audit if entry['action'] == 'playbook.step') == 6
    assert client.get(f'/api/workspaces/{wid}/audit/verify').json()['ok'] is True

    # Reopening clears the closing record instead of leaving a stale one.
    reopened = client.patch(f'/api/cases/{case_id}', headers=origin,
                            json={'revision': closed.json()['revision'], 'status': 'in_review',
                                  'reopen_reason': 'A second report names the same host, so it is not settled.'})
    assert reopened.status_code == 200
    detail = client.get(f'/api/cases/{case_id}').json()['case']
    assert detail['disposition'] is None and detail['close_reason'] is None

    # Another workspace cannot see the case or its playbook.
    sign_in(client, 'qa-outsider')
    assert client.get(f'/api/cases/{case_id}/playbook').status_code == 404
    assert client.get(f'/api/cases/{case_id}').status_code == 404
    sign_in(client)


def test_the_database_refuses_a_bare_close_even_without_the_app(system, sample):
    client, wid, other, actor, owner = system
    origin = {'Origin': 'https://service.example.test'}
    sign_in(client)
    case = client.post(f'/api/workspaces/{wid}/cases/phishscope', headers={**origin, 'Content-Type': 'message/rfc822'},
                       content=sample).json()
    with psycopg.connect(owner) as conn:
        with pytest.raises(psycopg.errors.InvalidParameterValue) as caught:
            conn.execute("update soc.cases set status='closed' where id=%s", (case['id'],))
        assert 'disposition' in str(caught.value)
    with psycopg.connect(owner) as conn:
        with pytest.raises(psycopg.errors.InvalidParameterValue) as caught:
            conn.execute("update soc.cases set status='closed', disposition='true_positive', close_reason='x' "
                         "where id=%s", (case['id'],))
        assert 'reason' in str(caught.value)
