"""Integration tests: real PostgreSQL and pinned PhishScope, test-only Auth responses."""
from pathlib import Path
import os
import subprocess
import sys
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app
from soc_case.engine import MAX_EMAIL, PHISHSCOPE_REVISION, run_phishscope


@pytest.fixture(scope='module')
def sample():
    path = os.getenv('PHISHSCOPE_PUBLIC_FIXTURE')
    if not path:
        pytest.skip('Set PHISHSCOPE_PUBLIC_FIXTURE to the pinned repo fixture')
    return Path(path).read_bytes()


def test_engine_matches_upstream_cli(sample):
    import json
    upstream = subprocess.check_output([sys.executable, '-m', 'phishscope', 'scan', '-', '--format', 'json'], input=sample)
    left, right = json.loads(upstream), run_phishscope(sample)
    for report in (left, right):
        del report['elapsed_ms']
    assert left == right


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    a, b, unrelated = [uuid4() for _ in range(3)]
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Integration A') returning id").fetchone()
        other, = conn.execute("insert into soc.workspaces(name) values ('Integration B') returning id").fetchone()
        for user, workspace, name in [(a,wid,'QA One'),(b,wid,'QA Two'),(unrelated,other,'QA Separate')]:
            conn.execute('insert into auth.users(id) values (%s)', (user,))
            conn.execute('insert into soc.members values (%s,%s,%s)', (workspace,user,name))
    monkeypatch.setenv('SOC_DATABASE_DSN', runtime)
    monkeypatch.setenv('APP_ORIGIN', 'https://service.example.test')
    monkeypatch.setenv('SUPABASE_URL', 'https://auth.example.test')
    monkeypatch.setenv('SUPABASE_PUBLISHABLE_KEY', 'transport-test')
    app = create_app()
    fake_tokens = {'qa-valid-a':a,'qa-valid-b':b,'qa-valid-other':unrelated}

    async def auth(request):
        if request.url.path == '/auth/v1/token':
            return httpx.Response(200, json={'access_token':'qa-valid-a','expires_in':3600,'user':{'id':str(a)}})
        token = request.headers.get('authorization','').removeprefix('Bearer ')
        return httpx.Response(200, json={'id':str(fake_tokens[token])}) if token in fake_tokens else httpx.Response(401)

    try:
        with TestClient(app, base_url='https://service.example.test') as client:
            app.state.auth._transport = httpx.MockTransport(auth)
            yield client, wid, other, b, unrelated
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id in (%s,%s)', (wid,other))
            conn.execute('delete from soc.members where workspace_id in (%s,%s)', (wid,other))
            conn.execute('delete from soc.workspaces where id in (%s,%s)', (wid,other))
            conn.execute('delete from auth.users where id in (%s,%s,%s)', (a,b,unrelated))


def test_case_workflow_and_isolation(system, sample):
    client,wid,other,b,unrelated = system
    origin = {'Origin':'https://service.example.test'}
    assert client.get('/api/workspaces').status_code == 401
    assert client.post('/api/sign-in',json={'email':'qa@example.test','password':'test-password'}).status_code == 403
    sign_in = client.post('/api/sign-in',headers=origin,json={'email':'qa@example.test','password':'test-password'})
    assert sign_in.status_code == 200
    cookie = sign_in.headers['set-cookie'].lower()
    assert 'secure' in cookie and 'httponly' in cookie and 'samesite=strict' in cookie
    assert client.get('/api/workspaces').json() == [{'id':str(wid),'name':'Integration A'}]
    route = f'/api/workspaces/{wid}/cases/phishscope'
    headers = {**origin,'Content-Type':'message/rfc822'}
    assert client.post(route,headers=headers,content=b'not an email').status_code == 422
    assert client.post(route,headers=headers,content=b'x'*(MAX_EMAIL+1)).status_code == 413
    assert client.post(f'/api/workspaces/{other}/cases/phishscope',headers=headers,content=sample).status_code == 404
    queue = client.get(f'/api/workspaces/{wid}/cases').json()
    assert queue['cases'] == []
    created = client.post(route, headers=headers, content=sample)
    assert created.status_code == 201, created.text
    case = f'/api/cases/{created.json()["id"]}'
    queue = client.get(f'/api/workspaces/{wid}/cases').json()
    assert len(queue['cases']) == 1
    detail = client.get(case).json()
    assert detail['case']['engine_revision'] == PHISHSCOPE_REVISION
    assert detail['case']['findings']['verdict'] == run_phishscope(sample)['verdict']
    assert [e['kind'] for e in detail['history']] == ['created']
    assert client.patch(case,headers=origin,json={'revision':1,'status':'in_review','assignee_id':str(unrelated)}).status_code == 422
    assert client.patch(case,headers=origin,json={'revision':1,'status':'in_review','assignee_id':str(b)}).json() == {'revision':2}
    assert client.patch(case,headers=origin,json={'revision':1,'status':'closed','assignee_id':None}).status_code == 409
    assert client.patch(case,headers=origin,json={'revision':2,'status':'in_review','assignee_id':str(b)}).json() == {'revision':2}
    download = client.get(case+'/ticket')
    assert download.headers['Content-Disposition'].startswith('attachment;')
    assert download.json()['format'] == 'soc-ticket-v1'
    assert [e['kind'] for e in download.json()['history']] == ['updated','created']
    other_auth = {'Authorization':'Bearer qa-valid-other'}
    assert client.get(case,headers=other_auth).status_code == 404
    assert client.get(case+'/ticket',headers=other_auth).status_code == 404
    assert client.patch(case,headers={**other_auth,**origin},json={'revision':2,'status':'closed'}).status_code == 404
    assert client.post('/api/sign-out',headers=origin).status_code == 200
    assert client.get(case).status_code == 401
