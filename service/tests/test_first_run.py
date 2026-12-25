"""The first-run page: one sample case, run through the real analyzer and marked as a sample.

The page can explain the workflow, but a case is what shows it. This proves the case is
the engine's own output from the bundled email rather than invented findings, that it is
marked as a sample in the stored report so every view can say so, and that pressing the
button twice does not fill the queue with duplicates.
"""
import os
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app
from soc_case.engine import SCANNERS


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    a, outsider = uuid4(), uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('First run') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Not mine') returning id").fetchone()
        for user, workspace, name in [(a, wid, 'QA First'), (outsider, other, 'QA Other')]:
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
            yield client, wid, other, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid, other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid, other))
            conn.execute('delete from auth.users where id in (%s,%s)', (a, outsider))


def case_count(owner, wid):
    with psycopg.connect(owner) as conn:
        return conn.execute('select count(*) from soc.cases where workspace_id=%s', (wid,)).fetchone()[0]


def test_the_sample_case_is_real_engine_output_and_says_it_is_a_sample(system):
    client, wid, _, owner = system
    origin = {'Origin': 'https://service.example.test'}
    assert case_count(owner, wid) == 0, 'the first-run page is for a workspace with no cases'

    made = client.post(f'/api/workspaces/{wid}/demo-case', headers=origin)
    assert made.status_code == 201, made.text
    case_id = made.json()['id']
    assert case_count(owner, wid) == 1

    row = client.get(f'/api/cases/{case_id}').json()['case']
    report = row['findings']
    # The engine's own report, not a fixture: same tool name, same pinned revision, and the
    # fields the real PhishScope report carries.
    assert report['tool']['name'] == 'phishscope'
    assert row['engine_revision'] == SCANNERS['phishscope'].revision
    assert isinstance(report['score'], int) and 0 <= report['score'] <= 100
    assert report['verdict'] in {'malicious', 'suspicious', 'clean'}
    assert report['email']['from_address']
    assert report['authentication']['spf']['result'] in {'pass', 'fail', 'none', 'softfail', 'neutral'}
    # And it is marked, in the stored report, so every view can label it.
    assert report['sample'] is True
    assert row['title'].startswith('Sample: ')


def test_pressing_it_twice_does_not_fill_the_queue(system):
    client, wid, _, owner = system
    origin = {'Origin': 'https://service.example.test'}
    first = client.post(f'/api/workspaces/{wid}/demo-case', headers=origin)
    assert first.status_code == 201
    again = client.post(f'/api/workspaces/{wid}/demo-case', headers=origin)
    assert again.status_code == 200, 'the existing sample is returned, not a second one'
    assert again.json()['id'] == first.json()['id']
    assert case_count(owner, wid) == 1


def test_a_workspace_you_are_not_in_gets_no_sample(system):
    client, wid, other, owner = system
    origin = {'Origin': 'https://service.example.test'}
    refused = client.post(f'/api/workspaces/{other}/demo-case', headers=origin)
    assert refused.status_code == 404
    assert case_count(owner, other) == 0


SAMPLE = (Path(__file__).resolve().parents[1] / 'soc_case' / 'samples' / 'phishscope-sample.eml').read_bytes()


def test_the_queue_row_carries_the_sample_flag(system):
    """The list is what draws the queue, so the flag has to survive the list query."""
    client, wid, _, _ = system
    origin = {'Origin': 'https://service.example.test'}
    demo = client.post(f'/api/workspaces/{wid}/demo-case', headers=origin)
    uploaded = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                           headers={**origin, 'Content-Type': 'message/rfc822'}, content=SAMPLE)
    assert uploaded.status_code == 201, uploaded.text
    rows = {row['id']: row for row in client.get(f'/api/workspaces/{wid}/cases').json()['cases']}
    assert rows[demo.json()['id']]['sample'] is True
    assert rows[uploaded.json()['id']]['sample'] is False
