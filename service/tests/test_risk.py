"""The number in the queue is traceable on the case page.

The page prints, for each analyzer, what the score is out of, which findings produced it
and how they add up. These tests hold the page's arithmetic to the engine's own report, so
the sentence cannot drift from the number it explains.
"""
import os
from pathlib import Path
from uuid import uuid4

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient

from soc_case.app import create_app

SAMPLE = (Path(__file__).resolve().parents[1] / 'soc_case' / 'samples' / 'phishscope-sample.eml').read_bytes()


@pytest.fixture
def system(monkeypatch):
    owner = os.getenv('SOC_TEST_OWNER_DSN')
    runtime = os.getenv('SOC_TEST_RUNTIME_DSN')
    if not owner or not runtime:
        pytest.skip('Set disposable Postgres test DSNs')
    assert '127.0.0.1' in owner and '127.0.0.1' in runtime, 'Use a local disposable database'
    a = uuid4()
    with psycopg.connect(owner) as conn:
        wid, = conn.execute("insert into soc.workspaces(name) values ('Risk trace') returning id").fetchone()
        conn.execute('insert into auth.users(id) values (%s)', (a,))
        conn.execute('insert into soc.members values (%s,%s,%s)', (wid, a, 'QA Risk'))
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
            yield client, wid, owner
    finally:
        with psycopg.connect(owner) as conn:
            conn.execute('delete from soc.cases where workspace_id=%s', (wid,))
            conn.execute('delete from soc.members where workspace_id=%s', (wid,))
            conn.execute('delete from soc.workspaces where id=%s', (wid,))
            conn.execute('delete from auth.users where id=%s', (a,))


def test_the_phishscope_score_is_the_sum_of_what_the_page_lists(system):
    client, wid, _ = system
    origin = {'Origin': 'https://service.example.test'}
    made = client.post(f'/api/workspaces/{wid}/cases/phishscope',
                       headers={**origin, 'Content-Type': 'message/rfc822'}, content=SAMPLE)
    assert made.status_code == 201, made.text
    row = client.get(f"/api/cases/{made.json()['id']}").json()['case']
    report = row['findings']
    detail = report['score_detail']

    # What the page prints: score out of 100, the verdict, the contributions and their total.
    assert isinstance(report['score'], int) and 0 <= report['score'] <= 100
    assert detail['score'] == report['score'] and detail['verdict'] == report['verdict']
    assert detail['model'], 'the page names the model, so the report has to carry it'
    contributions = [float(item.get('contribution') or 0) for item in report['findings']]
    assert contributions and all(value == value for value in contributions), 'the page lists a contribution per finding'
    # The page prints raw_points = intercept + contributions_total, so that identity has to
    # hold in the report, and the contributions it lists have to be that same total.
    assert abs(sum(contributions) - float(detail['contributions_total'])) <= 0.02
    assert abs((float(detail['intercept']) + float(detail['contributions_total']))
               - float(detail['raw_points'])) <= 0.02
    # The page prints the model digest and says DNS is off, so both have to be true of the report.
    import re
    assert re.fullmatch(r'[0-9a-f]{12}', str(detail.get('model_digest'))), detail.get('model_digest')
    assert not [item for item in report['findings'] if str(item.get('code', '')).startswith('dns_')], (
        'this service runs PhishScope offline, so a dns_* finding would mean DNS ran when it should not have')

    # And the queue shows the same number the case page explains.
    listed = {r['id']: r for r in client.get(f'/api/workspaces/{wid}/cases').json()['cases']}
    assert round(float(listed[row['id']]['risk'])) == report['score']


def test_the_loghawk_risk_is_the_highest_alert_risk_the_page_names(system):
    path = os.getenv('LOGHAWK_PUBLIC_FIXTURE')
    if not path:
        pytest.skip('Set LOGHAWK_PUBLIC_FIXTURE to the pinned repo sample')
    client, wid, _ = system
    origin = {'Origin': 'https://service.example.test'}
    made = client.post(f'/api/workspaces/{wid}/cases/loghawk',
                       headers={**origin, 'Content-Type': 'text/plain'}, content=Path(path).read_bytes())
    assert made.status_code == 201, made.text
    row = client.get(f"/api/cases/{made.json()['id']}").json()['case']
    alerts = row['findings']['alerts']
    assert alerts, 'this sample carries alerts, so the page has a risk to explain'
    highest = max(float(alert['risk']) for alert in alerts)
    listed = {r['id']: r for r in client.get(f'/api/workspaces/{wid}/cases').json()['cases']}
    assert round(float(listed[row['id']]['risk'])) == round(highest)
    assert all(0 <= float(alert['risk']) <= 100 for alert in alerts), 'the page says out of 100'
